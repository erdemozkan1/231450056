"""Farklı kaynakları doğrula ve ortak olay şemasına dönüştür."""
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

AUTH_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+src_ip=(?P<src_ip>\S+)\s+user=(?P<user>\S+)\s+event=(?P<event>\S+)\s+status=(?P<status>\S+)$"
)
WEB_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+src_ip=(?P<src_ip>\S+)\s+(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<request>\S.*)$",
    re.IGNORECASE,
)
WEB_ATTACK_PATTERNS = (
    re.compile(r"'\s*or\b|\bor\s+1\s*=\s*1\b", re.I),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    re.compile(r"<\s*script\b", re.I),
    re.compile(r"\.\./|etc/passwd", re.I),
)
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$")


def parse_ts(value: str) -> datetime:
    """ISO 8601; ofsetli zamanı UTC'ye çevir. Ofsetsiz ders verisi UTC kabul edilir."""
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise ValueError("Geçersiz timestamp")
    ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def normalize_timestamp(value: str) -> str:
    return parse_ts(value).isoformat()


def normalize_ip(value: str) -> str:
    """IPv4/IPv6 metnini doğrula ve kanonikleştir."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Geçersiz IP")
    return str(ipaddress.ip_address(value))


def is_valid_ip(value: str) -> bool:
    try:
        normalize_ip(value)
        return True
    except ValueError:
        return False


def is_valid_timestamp(value: str) -> bool:
    try:
        parse_ts(value)
        return True
    except (ValueError, OverflowError):
        return False


def normalize_event(ts, source, src_ip, event_type, severity, user=None):
    if not all(isinstance(x, str) and x.strip() for x in (source, event_type, severity)):
        raise ValueError("Eksik veya geçersiz olay alanı")
    source, event_type, severity = source.upper(), event_type.upper(), severity.lower()
    if severity not in {"low", "medium", "high"}:
        raise ValueError("Geçersiz önem derecesi")
    if user is not None and not isinstance(user, str):
        raise ValueError("Geçersiz kullanıcı")
    ip = normalize_ip(src_ip)
    event = {
        "timestamp": normalize_timestamp(ts), "source": source,
        "src_ip": ip, "entity": ip, "event_type": event_type, "severity": severity,
    }
    if user is not None:
        event["user"] = user
    return event


def normalize_auth_event(ts, src_ip, user, status):
    if not isinstance(status, str):
        raise ValueError("Geçersiz giriş durumu")
    status = status.upper()
    if status in {"FAILED", "FAIL"}:
        kind, severity = "FAILED_LOGIN", "medium"
    elif status in {"SUCCESS", "OK"}:
        kind, severity = "SUCCESS_LOGIN", "low"
    else:
        raise ValueError("Tanımsız giriş durumu")
    return normalize_event(ts, "AUTH", src_ip, kind, severity, user)


def parse_auth_line(line):
    match = AUTH_RE.fullmatch(line)
    if not match:
        raise ValueError("Geçersiz AUTH kaydı")
    fields = match.groupdict()
    if fields["event"].upper() != "LOGIN":
        raise ValueError("Desteklenmeyen AUTH olay türü")
    return normalize_auth_event(fields["timestamp"], fields["src_ip"], fields["user"], fields["status"])


def parse_jsonl_line(line):
    raw = json.loads(line)
    if not isinstance(raw, dict):
        raise ValueError("JSON kaydı nesne olmalıdır")
    source = raw.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("Eksik kaynak")
    if source.upper() == "AUTH":
        return normalize_auth_event(raw.get("timestamp"), raw.get("src_ip"), raw.get("user"), raw.get("status"))
    # JSONL'de AUTH dışı kaynak önceden tanımlanmış olay türü/önem derecesi taşımalıdır.
    return normalize_event(raw.get("timestamp"), source, raw.get("src_ip"),
                           raw.get("event_type"), raw.get("severity"), raw.get("user"))


def parse_web_line(line):
    match = WEB_RE.fullmatch(line)
    if not match:
        raise ValueError("Geçersiz WEB kaydı")
    data = match.groupdict()
    request = unquote(data["request"])
    suspicious = any(pattern.search(request) for pattern in WEB_ATTACK_PATTERNS)
    kind, severity = ("WEB_ATTACK", "high") if suspicious else ("WEB_ACCESS", "low")
    # Kaynakta olmayan kullanıcı bilgisi uydurulmaz.
    return normalize_event(data["timestamp"], "WEB", data["src_ip"], kind, severity)


def read_records(file_path: Path, parser):
    events = []
    stats = {"processed": 0, "skipped": 0, "invalid": 0}
    if not file_path.exists():
        return events, stats
    # Satır bazında UTF-8 doğrulama, tek bir hatalı bayt tüm dosyayı durdurmaz.
    with file_path.open("rb") as file:
        for raw in file:
            try:
                line = raw.decode("utf-8").strip()
                if not line:
                    stats["skipped"] += 1
                    continue
                event = parser(line)
            except (ValueError, TypeError, UnicodeError, OverflowError):
                stats["invalid"] += 1
                continue
            events.append(event)
            stats["processed"] += 1
    return events, stats


def parse_auth_log(file_path):
    return read_records(file_path, parse_auth_line)


def parse_events_jsonl(file_path):
    return read_records(file_path, parse_jsonl_line)


def parse_web_log(file_path):
    return read_records(file_path, parse_web_line)


def load_all_events(data_dir):
    events, report = [], {}
    for name, parser in (("auth.log", parse_auth_log), ("events.jsonl", parse_events_jsonl),
                         ("web_access.log", parse_web_log)):
        rows, counts = parser(data_dir / name)
        events.extend(rows)
        report[name] = counts
    events.sort(key=lambda e: (parse_ts(e["timestamp"]), e["entity"], e["source"], e["event_type"]))
    return events, report


if __name__ == "__main__":
    data_dir = Path(__file__).resolve().parent.parent / "data"
    events, report = load_all_events(data_dir)
    print("Okuma raporu:", report)
    print("Toplam olay:", len(events))
