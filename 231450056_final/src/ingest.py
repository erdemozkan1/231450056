import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

AUTH_LINE_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+src_ip=(?P<src_ip>\S+)\s+user=(?P<user>\S+)\s+event=(?P<event>\S+)\s+status=(?P<status>\S+)$"
)

WEB_ATTACK_PATTERNS = ("'or", "or 1=1", "<script", "../", "etc/passwd", "union select")


def is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def is_valid_timestamp(ts_str: str) -> bool:
    try:
        datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def normalize_auth_event(ts: str, src_ip: str, user: str, status: str) -> Dict[str, Any]:
    status_upper = status.upper()
    if status_upper in ("FAILED", "FAIL"):
        event_type = "FAILED_LOGIN"
        severity = "medium"
    elif status_upper in ("SUCCESS", "OK"):
        event_type = "SUCCESS_LOGIN"
        severity = "low"
    else:
        event_type = f"AUTH_{status_upper}"
        severity = "low"

    return {
        "timestamp": ts,
        "source": "AUTH",
        "src_ip": src_ip,
        "entity": src_ip,
        "user": user,
        "event_type": event_type,
        "severity": severity,
    }


def parse_auth_log(file_path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    events: List[Dict[str, Any]] = []
    stats = {"processed": 0, "skipped": 0, "invalid": 0}

    if not file_path.exists():
        return events, stats

    with file_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                stats["skipped"] += 1
                continue

            match = AUTH_LINE_RE.match(line)
            if not match:
                stats["invalid"] += 1
                continue

            data = match.groupdict()
            if not is_valid_timestamp(data["timestamp"]) or not is_valid_ip(data["src_ip"]):
                stats["invalid"] += 1
                continue

            events.append(
                normalize_auth_event(
                    data["timestamp"], data["src_ip"], data["user"], data["status"]
                )
            )
            stats["processed"] += 1

    return events, stats


def parse_events_jsonl(file_path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    events: List[Dict[str, Any]] = []
    stats = {"processed": 0, "skipped": 0, "invalid": 0}

    if not file_path.exists():
        return events, stats

    with file_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                stats["skipped"] += 1
                continue

            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                stats["invalid"] += 1
                continue

            ts = raw.get("timestamp")
            src_ip = raw.get("src_ip")
            if not ts or not src_ip or not is_valid_timestamp(ts) or not is_valid_ip(src_ip):
                stats["invalid"] += 1
                continue

            source = str(raw.get("source", "UNKNOWN")).upper()
            user = str(raw.get("user", "unknown"))
            status = str(raw.get("status", "UNKNOWN"))

            if source == "AUTH":
                event = normalize_auth_event(ts, src_ip, user, status)
            else:
                event_type = str(raw.get("event_type", status.upper()))
                severity = str(raw.get("severity", "low")).lower()
                if severity not in ("low", "medium", "high"):
                    severity = "low"
                event = {
                    "timestamp": ts,
                    "source": source,
                    "src_ip": src_ip,
                    "entity": src_ip,
                    "user": user,
                    "event_type": event_type,
                    "severity": severity,
                }

            events.append(event)
            stats["processed"] += 1

    return events, stats


def load_all_events(data_dir: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, int]]]:
    all_events: List[Dict[str, Any]] = []
    report: Dict[str, Dict[str, int]] = {}

    auth_events, auth_stats = parse_auth_log(data_dir / "auth.log")
    all_events.extend(auth_events)
    report["auth.log"] = auth_stats

    jsonl_events, jsonl_stats = parse_events_jsonl(data_dir / "events.jsonl")
    all_events.extend(jsonl_events)
    report["events.jsonl"] = jsonl_stats

    all_events.sort(key=lambda x: x["timestamp"])
    return all_events, report


if __name__ == "__main__":
    data_path = Path(__file__).resolve().parent.parent / "data"
    events, stats = load_all_events(data_path)
    print("Rapor:", stats)
    print(f"Toplam olay: {len(events)}")
    if events:
        print("İlk olay:", events[0])

# Not: İleride web_access.log eklenirse buraya ayrıştırıcı dahil edilebilir.
