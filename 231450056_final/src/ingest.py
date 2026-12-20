"""Ders loglarını ortak olay biçimine dönüştürür."""
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
import json
import re
from urllib.parse import unquote_plus

LOCAL_TIME = timezone(timedelta(hours=3))
WEB_LINE = re.compile(r'^(\S+) (\S+) "([A-Z]+) (.+) HTTP/[\d.]+" ([1-5]\d{2})(?: .*)?$')
WEB_RULES = (
    ("SQLI", re.compile(r"\bor\s+1\s*=\s*1\b|\bunion\s+select\b")),
    ("XSS", re.compile(r"<script\b|javascript:")),
    ("TRAVERSAL", re.compile(r"\.\.[/\\]")),
)
LEVELS = {"low", "medium", "high"}
SOURCES = {"AUTH", "WEB"}


def timestamp(value):
    if not isinstance(value, str) or "T" not in value:
        raise ValueError("Geçersiz zaman")
    date = datetime.fromisoformat(value)
    if date.tzinfo is None:
        date = date.replace(tzinfo=LOCAL_TIME)
    return date.astimezone(timezone.utc)


def event(time, source, ip, kind, severity, **details):
    if source not in SOURCES or severity not in LEVELS:
        raise ValueError("Geçersiz kaynak veya önem seviyesi")
    if not isinstance(ip, str):
        raise ValueError("IP metin olmalıdır")
    ip = str(ip_address(ip))
    return {
        "timestamp": timestamp(time).isoformat(),
        "source": source, "src_ip": ip, "entity": ip,
        "event_type": kind, "severity": severity, **details,
    }


def parse_auth(line):
    time, *tokens = line.split()
    fields = dict(token.split("=", 1) for token in tokens)
    if fields["event"] != "LOGIN" or fields["status"] not in {"FAILED", "SUCCESS"}:
        raise ValueError("Desteklenmeyen kimlik doğrulama kaydı")
    if not fields["user"]:
        raise ValueError("Eksik kullanıcı")
    failed = fields["status"] == "FAILED"
    return event(time, "AUTH", fields["src_ip"],
                 "FAILED_LOGIN" if failed else "SUCCESS_LOGIN",
                 "medium" if failed else "low", user=fields["user"])


def parse_web(line):
    match = WEB_LINE.fullmatch(line)
    if not match:
        raise ValueError("Geçersiz web kaydı")
    time, ip, method, target, status = match.groups()
    normalized = " ".join(unquote_plus(target).lower().split())
    signature = next((name for name, rule in WEB_RULES if rule.search(normalized)), None)
    return event(time, "WEB", ip, "WEB_ATTACK" if signature else "WEB_REQUEST",
                 "high" if signature else "low",
                 method=method, status=int(status), signature=signature)


def parse_json_event(line):
    """Sentetik senaryodaki log/uyarı kaydını doğrular."""
    item = json.loads(line)
    if not isinstance(item, dict):
        raise ValueError("Nesne bekleniyor")
    kinds = {
        ("AUTH", "FAILED_LOGIN"): "medium",
        ("AUTH", "SUCCESS_LOGIN"): "low",
        ("WEB", "WEB_ATTACK"): "high",
        ("WEB", "WEB_REQUEST"): "low",
    }
    source, kind = item["source"], item["event_type"]
    return event(item["timestamp"], source, item["src_ip"], kind, kinds[source, kind])


def read_events(path, parser):
    events = []
    counts = {"total": 0, "processed": 0, "skipped": 0, "invalid": 0}
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            counts["total"] += 1
            if not line.strip():
                counts["skipped"] += 1
                continue
            try:
                if "\ufffd" in line:
                    raise ValueError("Geçersiz UTF-8")
                events.append(parser(line.strip()))
            except (ValueError, KeyError, TypeError):
                counts["invalid"] += 1
            else:
                counts["processed"] += 1
    return events, counts
