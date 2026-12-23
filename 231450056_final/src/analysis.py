"""Pandas ile şartnamedeki dört analizi üret."""
import json
from pathlib import Path
import pandas as pd


def run_pandas_analysis(events):
    empty = {"total_events": 0, "top_source_ips": {}, "event_type_distribution": {},
             "severity_distribution": {}, "events_per_10min": {}}
    if not events:
        return empty
    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], format="ISO8601", utc=True, errors="coerce")
    time_series = df.dropna(subset=["timestamp"]).set_index("timestamp").resample("10min").size()
    # Eşit sayılarda IP sırasına göre kararlı sonuç.
    counts = df["src_ip"].value_counts()
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:5]
    return {
        "total_events": int(len(df)),
        "top_source_ips": {ip: int(n) for ip, n in top},
        "event_type_distribution": {str(k): int(v) for k, v in df["event_type"].value_counts().sort_index().items()},
        "severity_distribution": {str(k): int(v) for k, v in df["severity"].value_counts().sort_index().items()},
        "events_per_10min": {t.isoformat(): int(n) for t, n in time_series.items()},
    }


def save_analysis_report(analysis, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    file = output_dir / "pandas_analysis.json"
    file.write_text(json.dumps(analysis, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return file


if __name__ == "__main__":
    from .api import get_pipeline_results
    root = Path(__file__).resolve().parent.parent
    result = get_pipeline_results()["stats"]
    print("Rapor:", save_analysis_report(result, root / "output"))
