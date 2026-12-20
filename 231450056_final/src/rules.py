from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def deduplicate_alerts(raw_alerts: List[Dict[str, Any]], window_minutes: int = 10) -> List[Dict[str, Any]]:
    raw_alerts.sort(key=lambda a: parse_ts(a["timestamp"]))
    deduped: List[Dict[str, Any]] = []
    last_seen: Dict[tuple, Dict[str, Any]] = {}
    window = timedelta(minutes=window_minutes)

    for alert in raw_alerts:
        key = (alert["rule_id"], alert["entity"])
        current_ts = parse_ts(alert["timestamp"])

        if key in last_seen:
            prev = last_seen[key]
            prev_ts = parse_ts(prev["timestamp"])
            if current_ts - prev_ts <= window:
                prev["repeat_count"] += 1
                prev["last_seen"] = alert["timestamp"]
                continue

        alert["repeat_count"] = 1
        alert["last_seen"] = alert["timestamp"]
        deduped.append(alert)
        last_seen[key] = alert

    return deduped


def correlate_events(
    events: List[Dict[str, Any]],
    brute_force_threshold: int = 5,
    brute_force_window_min: int = 10,
    multi_source_window_min: int = 5,
    dedup_window_min: int = 10,
) -> List[Dict[str, Any]]:
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_ip[ev["entity"]].append(ev)

    raw_alerts: List[Dict[str, Any]] = []
    bf_window = timedelta(minutes=brute_force_window_min)
    ms_window = timedelta(minutes=multi_source_window_min)

    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda x: parse_ts(x["timestamp"]))

        # Kural 1: Brute Force Tespiti (10 dk içinde 5+ FAILED_LOGIN)
        failed_logins = [e for e in ip_events if e["event_type"] == "FAILED_LOGIN"]
        for i in range(len(failed_logins)):
            start_ts = parse_ts(failed_logins[i]["timestamp"])
            window_events = [
                e for e in failed_logins[i:]
                if parse_ts(e["timestamp"]) - start_ts <= bf_window
            ]
            if len(window_events) >= brute_force_threshold:
                raw_alerts.append({
                    "rule_id": "BRUTE_FORCE",
                    "entity": ip,
                    "timestamp": window_events[-1]["timestamp"],
                    "severity": "high",
                    "event_types": ["FAILED_LOGIN"],
                    "window_minutes": brute_force_window_min,
                    "threshold": brute_force_threshold,
                    "reason": f"{brute_force_window_min} dk içinde {len(window_events)} başarısız giriş denemesi tespit edildi.",
                })
                break

        # Kural 2: Çok Kaynaklı Şüpheli Aktivite (5 dk içinde WEB_ATTACK + FAILED_LOGIN)
        web_attacks = [e for e in ip_events if e["event_type"] == "WEB_ATTACK"]
        for fl in failed_logins:
            fl_ts = parse_ts(fl["timestamp"])
            for wa in web_attacks:
                wa_ts = parse_ts(wa["timestamp"])
                if abs(fl_ts - wa_ts) <= ms_window:
                    raw_alerts.append({
                        "rule_id": "MULTI_SOURCE_ATTACK",
                        "entity": ip,
                        "timestamp": max(fl["timestamp"], wa["timestamp"]),
                        "severity": "high",
                        "event_types": ["FAILED_LOGIN", "WEB_ATTACK"],
                        "window_minutes": multi_source_window_min,
                        "threshold": 2,
                        "reason": f"{multi_source_window_min} dk içinde aynı IP'den hem FAILED_LOGIN hem WEB_ATTACK görüldü.",
                    })
                    break

    return deduplicate_alerts(raw_alerts, window_minutes=dedup_window_min)


def calculate_risk_scores(events: List[Dict[str, Any]], alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_ip[ev["entity"]].append(ev)

    alerts_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for al in alerts:
        alerts_by_ip[al["entity"]].append(al)

    # Ağırlıklar (açıklanabilir ve deterministik)
    w_failed = 5
    w_high_sev = 15
    w_multi_source = 10
    w_alert = 25

    results: List[Dict[str, Any]] = []
    for ip, ip_events in by_ip.items():
        failed_count = sum(1 for e in ip_events if e["event_type"] == "FAILED_LOGIN")
        high_sev_count = sum(1 for e in ip_events if e["severity"] == "high")
        sources = sorted({e["source"] for e in ip_events})
        ip_alerts = alerts_by_ip.get(ip, [])
        alert_count = len(ip_alerts)

        score_failed = failed_count * w_failed
        score_high = high_sev_count * w_high_sev
        score_sources = (len(sources) - 1) * w_multi_source if len(sources) > 1 else 0
        score_alerts = alert_count * w_alert

        total = min(100, score_failed + score_high + score_sources + score_alerts)

        reasons = []
        if failed_count > 0:
            reasons.append(f"{failed_count} başarısız giriş (+{score_failed})")
        if high_sev_count > 0:
            reasons.append(f"{high_sev_count} yüksek önem dereceli olay (+{score_high})")
        if len(sources) > 1:
            reasons.append(f"{len(sources)} farklı kaynak: {', '.join(sources)} (+{score_sources})")
        if alert_count > 0:
            reasons.append(f"{alert_count} korelasyon alarmı (+{score_alerts})")
        if not reasons:
            reasons.append("Normal aktivite (+0)")

        results.append({
            "entity": ip,
            "risk_score": total,
            "event_count": len(ip_events),
            "failed_login_count": failed_count,
            "high_severity_count": high_sev_count,
            "sources": sources,
            "alert_count": alert_count,
            "reasons": reasons,
        })

    results.sort(key=lambda x: (-x["risk_score"], x["entity"]))
    return results


if __name__ == "__main__":
    from pathlib import Path
    from ingest import load_all_events

    data_path = Path(__file__).resolve().parent.parent / "data"
    events, _ = load_all_events(data_path)
    alerts = correlate_events(events)
    risks = calculate_risk_scores(events, alerts)

    print(f"Üretilen alarm sayısı: {len(alerts)}")
    for a in alerts:
        print("ALARM:", a)
    print("\nEn riskli ilk 3 IP:")
    for r in risks[:3]:
        print(r)
