"""Zaman pencereli korelasyon, alarm tekilleştirme ve açıklanabilir risk."""
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path

from .ingest import parse_ts, normalize_timestamp, load_all_events

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 10
MULTI_SOURCE_WINDOW = 5
DEDUP_WINDOW = 10
RISK_WEIGHTS = {"failed_login": 5, "high_severity": 15, "extra_source": 10, "alert": 25}


def deduplicate_alerts(raw_alerts, window_minutes=DEDUP_WINDOW):
    """Aynı kural/IP için ilk alarm zamanından itibaren sabit tekrar penceresi."""
    if window_minutes < 0:
        raise ValueError("Tekrar penceresi negatif olamaz")
    window = timedelta(minutes=window_minutes)
    deduped, last = [], {}
    for raw in sorted(raw_alerts, key=lambda a: (parse_ts(a["timestamp"]), a["entity"], a["rule_id"])):
        alert = dict(raw)
        timestamp = parse_ts(alert["timestamp"])
        alert["timestamp"] = normalize_timestamp(alert["timestamp"])
        key = (alert["rule_id"], alert["entity"])
        previous = last.get(key)
        if previous is not None and timestamp - parse_ts(previous["timestamp"]) <= window:
            previous["repeat_count"] += 1
            previous["last_seen"] = alert["timestamp"]
        else:
            alert.update(repeat_count=1, last_seen=alert["timestamp"])
            deduped.append(alert)
            last[key] = alert
    return deduped


def correlate_events(events, brute_force_threshold=BRUTE_FORCE_THRESHOLD,
                     brute_force_window_min=BRUTE_FORCE_WINDOW,
                     multi_source_window_min=MULTI_SOURCE_WINDOW,
                     dedup_window_min=DEDUP_WINDOW):
    """Her IP bağımsız değerlendirilir. Pencereler sınır dahil kayar."""
    if brute_force_threshold < 1 or min(brute_force_window_min, multi_source_window_min, dedup_window_min) < 0:
        raise ValueError("Geçersiz eşik/pencere")
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["entity"]].append(event)

    bf_window = timedelta(minutes=brute_force_window_min)
    ms_window = timedelta(minutes=multi_source_window_min)
    alerts = []
    for ip, ip_events in sorted(by_ip.items()):
        failed = deque()
        recent_auth = deque()
        recent_web = deque()
        for event in sorted(ip_events, key=lambda e: (parse_ts(e["timestamp"]), e["source"], e["event_type"])):
            now = parse_ts(event["timestamp"])
            ts = now.isoformat()
            is_failed = event["source"] == "AUTH" and event["event_type"] == "FAILED_LOGIN"
            is_web_attack = event["source"] == "WEB" and event["event_type"] == "WEB_ATTACK"
            while failed and now - failed[0] > bf_window:
                failed.popleft()
            while recent_auth and now - recent_auth[0] > ms_window:
                recent_auth.popleft()
            while recent_web and now - recent_web[0] > ms_window:
                recent_web.popleft()

            if is_failed:
                failed.append(now)
                if len(failed) >= brute_force_threshold:
                    alerts.append({
                        "rule_id": "BRUTE_FORCE", "entity": ip, "timestamp": ts, "severity": "high",
                        "event_types": ["FAILED_LOGIN"], "sources": ["AUTH"],
                        "window_minutes": brute_force_window_min, "threshold": brute_force_threshold,
                        "reason": f"{brute_force_window_min} dk içinde {len(failed)} başarısız AUTH girişi.",
                    })
            # Her yeni olay yalnızca karşı kaynakta en az bir uygun yakın olay varsa aday alarm üretir.
            if (is_failed and recent_web) or (is_web_attack and recent_auth):
                alerts.append({
                    "rule_id": "MULTI_SOURCE_ATTACK", "entity": ip, "timestamp": ts, "severity": "high",
                    "event_types": ["FAILED_LOGIN", "WEB_ATTACK"], "sources": ["AUTH", "WEB"],
                    "window_minutes": multi_source_window_min, "threshold": 2,
                    "reason": f"{multi_source_window_min} dk içinde aynı IP için AUTH başarısız giriş ve WEB saldırı belirtisi.",
                })
            if is_failed:
                recent_auth.append(now)
            if is_web_attack:
                recent_web.append(now)
    return deduplicate_alerts(alerts, dedup_window_min)


def calculate_risk_scores(events, alerts):
    by_ip, alerts_by_ip = defaultdict(list), defaultdict(list)
    for event in events:
        by_ip[event["entity"]].append(event)
    for alert in alerts:
        alerts_by_ip[alert["entity"]].append(alert)
    results = []
    for ip, rows in by_ip.items():
        failed_count = sum(e["event_type"] == "FAILED_LOGIN" for e in rows)
        high_count = sum(e["severity"] == "high" for e in rows)
        sources = sorted({e["source"] for e in rows})
        n_alerts = len(alerts_by_ip[ip])
        components = {
            "failed_login": failed_count * RISK_WEIGHTS["failed_login"],
            "high_severity": high_count * RISK_WEIGHTS["high_severity"],
            "extra_source": max(0, len(sources) - 1) * RISK_WEIGHTS["extra_source"],
            "alert": n_alerts * RISK_WEIGHTS["alert"],
        }
        raw_score = sum(components.values())
        reasons = [
            f"{failed_count} başarısız giriş × 5 = {components['failed_login']}",
            f"{high_count} yüksek önem dereceli olay × 15 = {components['high_severity']}",
            f"{max(0, len(sources)-1)} ek kaynak × 10 = {components['extra_source']}",
            f"{n_alerts} tekil alarm × 25 = {components['alert']}",
            f"Toplam {raw_score}; 0–100 sınırı uygulandı.",
        ]
        results.append({
            "entity": ip, "risk_score": min(100, raw_score),
            "event_count": len(rows), "failed_login_count": failed_count,
            "high_severity_count": high_count, "sources": sources, "alert_count": n_alerts,
            "reasons": reasons,
        })
    return sorted(results, key=lambda x: (-x["risk_score"], x["entity"]))


if __name__ == "__main__":
    events, _ = load_all_events(Path(__file__).resolve().parent.parent / "data")
    alerts = correlate_events(events)
    print("Tekil alarm sayısı:", len(alerts))
    print("En riskli varlıklar:", calculate_risk_scores(events, alerts)[:3])
