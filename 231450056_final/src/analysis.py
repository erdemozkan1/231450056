"""Dört Pandas özeti ve dosyalardan üretilen API verileri."""
from pathlib import Path

import pandas as pd

from .ingest import parse_auth, parse_web, read_events
from .rules import correlate, risk_scores

ROOT = Path(__file__).resolve().parents[1]


def get_stats(events, alerts, sources):
    df = pd.DataFrame(events, columns=["src_ip", "timestamp", "event_type", "severity"])

    def distribution(column):
        return {str(key): int(n) for key, n in df[column].value_counts().items()}

    hourly = pd.to_datetime(df["timestamp"], utc=True).dt.floor("h").value_counts().sort_index()
    top = (df.groupby("src_ip").size().rename("count").reset_index()
           .sort_values(["count", "src_ip"], ascending=[False, True]).head(10))
    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "sources": sources,
        "top_source_ips": top.to_dict("records"),
        "event_types": distribution("event_type"),
        "severities": distribution("severity"),
        "events_by_hour_utc": {hour.isoformat(): int(n) for hour, n in hourly.items()},
    }


def analyze(data_dir=ROOT / "data"):
    events = []
    counts = {}
    for source, filename, parser in (
        ("AUTH", "auth.log", parse_auth), ("WEB", "web_access.log", parse_web)
    ):
        records, counts[source] = read_events(data_dir / filename, parser)
        events.extend(records)
    alerts = correlate(events)
    return {
        "alerts": alerts,
        "stats": get_stats(events, alerts, counts),
        "risky-entities": risk_scores(events, alerts),
    }
