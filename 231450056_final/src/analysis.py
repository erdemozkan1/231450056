from pathlib import Path
from typing import Any, Dict, List

import pandas as pd


def run_pandas_analysis(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not events:
        return {
            "total_events": 0,
            "top_source_ips": {},
            "event_type_distribution": {},
            "severity_distribution": {},
            "events_per_10min": {},
        }

    df = pd.DataFrame(events)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    # 1. Top Source IP (en çok olay üreten ilk 5 IP)
    top_ips = df["src_ip"].value_counts().head(5).to_dict()

    # 2. Event Type dağılımı
    event_type_dist = df["event_type"].value_counts().to_dict()

    # 3. Severity dağılımı
    severity_dist = df["severity"].value_counts().to_dict()

    # 4. Zaman bazlı olay sayısı (10 dakikalık dilimler)
    time_series = (
        df.dropna(subset=["timestamp"])
        .set_index("timestamp")
        .resample("10min")
        .size()
    )
    events_per_10min = {k.isoformat(): int(v) for k, v in time_series.items()}

    return {
        "total_events": int(len(df)),
        "top_source_ips": {str(k): int(v) for k, v in top_ips.items()},
        "event_type_distribution": {str(k): int(v) for k, v in event_type_dist.items()},
        "severity_distribution": {str(k): int(v) for k, v in severity_dist.items()},
        "events_per_10min": events_per_10min,
    }


def save_analysis_report(analysis: Dict[str, Any], output_dir: Path) -> Path:
    import json

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "pandas_analysis.json"
    with report_path.open("w", encoding="utf-8") as f:
        json.dump(analysis, f, ensure_ascii=False, indent=2)
    return report_path


if __name__ == "__main__":
    from ingest import load_all_events

    base_dir = Path(__file__).resolve().parent.parent
    events, _ = load_all_events(base_dir / "data")
    result = run_pandas_analysis(events)
    out_file = save_analysis_report(result, base_dir / "output")

    print("Pandas Analiz Özeti:")
    print("Toplam olay:", result["total_events"])
    print("Top IP'ler:", result["top_source_ips"])
    print("Olay türleri:", result["event_type_distribution"])
    print("Önem dereceleri:", result["severity_distribution"])
    print("Rapor kaydedildi:", out_file)
