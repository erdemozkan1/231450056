from datetime import datetime, timedelta, timezone
from ipaddress import ip_address


def parse_auth(line):
    """Bir giriş kaydını ortak olay biçimine dönüştürür."""
    parts = line.split()
    if not parts:
        raise ValueError("Boş giriş kaydı.")

    raw_time, *raw_fields = parts
    fields = dict(field.split("=", 1) for field in raw_fields)

    if fields.get("event") != "LOGIN":
        raise ValueError("Olay türü LOGIN olmalı.")

    status = fields.get("status")
    if status not in {"FAILED", "SUCCESS"}:
        raise ValueError("Giriş durumu FAILED veya SUCCESS olmalı.")

    if not fields.get("user") or not fields.get("src_ip"):
        raise ValueError("Kullanıcı veya kaynak IP eksik.")

    source_ip = str(ip_address(fields["src_ip"]))
    event_time = datetime.fromisoformat(raw_time)

    # Saat dilimi belirtilmemişse ders logunu Türkiye saati kabul et.
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone(timedelta(hours=3)))

    return {
        "timestamp": event_time.astimezone(timezone.utc).isoformat(),
        "source": "AUTH",
        "src_ip": source_ip,
        "entity": source_ip,
        "user": fields["user"],
        "event_type": "FAILED_LOGIN" if status == "FAILED" else "SUCCESS_LOGIN",
        "severity": "medium" if status == "FAILED" else "low",
    }
def read_auth_log(path):
    events = []
    counts = {"total": 0, "processed": 0, "skipped": 0, "invalid": 0}

    with open(path, encoding="utf-8") as log_file:
        for line in log_file:
            counts["total"] += 1

            if not line.strip():
                counts["skipped"] += 1
                continue

            try:
                event = parse_auth(line)
            except ValueError:
                counts["invalid"] += 1
                continue

            events.append(event)
            counts["processed"] += 1

    return events, counts