"""Sadece şartnamede istenen üç GET uç noktası."""
from pathlib import Path
from fastapi import FastAPI, HTTPException

from .ingest import load_all_events
from .rules import correlate_events, calculate_risk_scores
from .analysis import run_pandas_analysis

app = FastAPI(title="Mini SIEM ve Risk Analitiği API")
VERI_KLASORU = Path(__file__).resolve().parent.parent / "data"


def get_pipeline_results():
    try:
        events, ingest_report = load_all_events(VERI_KLASORU)
        alerts = correlate_events(events)
        risks = calculate_risk_scores(events, alerts)
        stats = run_pandas_analysis(events)
        stats.update(total_alerts=len(alerts), ingest_report=ingest_report)
        return {"events": events, "alerts": alerts, "risks": risks, "stats": stats}
    except OSError:
        # Dosya yolları ya da özel sistem ayrıntıları istemciye sızdırılmaz.
        raise HTTPException(status_code=503, detail="Veri kaynağı okunamadı.") from None


@app.get("/api/alerts")
def get_alerts():
    return get_pipeline_results()["alerts"]


@app.get("/api/stats")
def get_stats():
    return get_pipeline_results()["stats"]


@app.get("/api/risky-entities")
def get_risky_entities():
    return get_pipeline_results()["risks"]
