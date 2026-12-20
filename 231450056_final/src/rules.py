"""IP ve zaman ilişkilerine göre alarm ve açıklanabilir risk üretir."""
from collections import defaultdict, deque
from datetime import timedelta

from .ingest import timestamp

BRUTE_WINDOW = timedelta(minutes=10)
MULTI_WINDOW = timedelta(minutes=5)
DEDUP_WINDOW = timedelta(minutes=10)
BRUTE_THRESHOLD = 5


def correlate(events):
    failures = defaultdict(deque)
    latest = {}
    last_alert = {}
    alerts = []

    def emit(rule, ip, now, severity, reason):
        previous = last_alert.get((rule, ip))
        if previous and now - timestamp(previous["timestamp"]) < DEDUP_WINDOW:
            previous["repeat_count"] += 1
            return
        alert = {
            "rule_id": rule, "entity": ip, "timestamp": now.isoformat(),
            "severity": severity, "reason": reason, "repeat_count": 0,
        }
        alerts.append(alert)
        last_alert[rule, ip] = alert

    for record in sorted(events, key=lambda e: (
        timestamp(e["timestamp"]), e["src_ip"], e["source"], e["event_type"]
    )):
        ip = record["src_ip"]
        now = timestamp(record["timestamp"])
        kind = record["event_type"]

        if (record["source"], kind) == ("AUTH", "FAILED_LOGIN"):
            queue = failures[ip]
            queue.append(now)
            while now - queue[0] > BRUTE_WINDOW:
                queue.popleft()
            if len(queue) >= BRUTE_THRESHOLD:
                emit("BRUTE_FORCE", ip, now, "high",
                     f"Aynı IP 10 dakika içinde {len(queue)} başarısız giriş yaptı.")
            opposite = "WEB_ATTACK"
        elif (record["source"], kind) == ("WEB", "WEB_ATTACK"):
            opposite = "FAILED_LOGIN"
        else:
            continue

        previous = latest.get((ip, opposite))
        if previous is not None and now - previous <= MULTI_WINDOW:
            emit("MULTI_SOURCE_ATTACK", ip, now, "high",
                 "Aynı IP için AUTH başarısız girişi ve WEB uyarısı 5 dakika içinde görüldü.")
        latest[ip, kind] = now

    return alerts


def risk_scores(events, alerts):
    by_ip = defaultdict(list)
    by_rule = defaultdict(set)
    for record in events:
        by_ip[record["src_ip"]].append(record)
    for alert in alerts:
        by_rule[alert["entity"]].add(alert["rule_id"])

    results = []
    for ip, records in sorted(by_ip.items()):
        sources = {record["source"] for record in records}
        counts = [
            ("Başarısız giriş", sum(r["event_type"] == "FAILED_LOGIN" for r in records), 4),
            ("Yüksek önem olayı", sum(r["severity"] == "high" for r in records), 12),
            ("Ek kaynak", max(0, len(sources) - 1), 8),
            ("Farklı korelasyon kuralı", len(by_rule[ip]), 20),
        ]
        reasons = [
            {"factor": factor, "count": count, "weight": weight, "points": count * weight}
            for factor, count, weight in counts
        ]
        raw = sum(reason["points"] for reason in reasons)
        results.append({"entity": ip, "risk_score": min(raw, 100),
                        "raw_score": raw, "reasons": reasons})
    return sorted(results, key=lambda row: (-row["risk_score"], row["entity"]))
