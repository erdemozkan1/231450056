from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI

from analysis import run_pandas_analysis
from ingest import load_all_events
from rules import calculate_risk_scores, correlate_events

app = FastAPI(title="Mini SIEM ve Risk Analitiği API")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


def get_pipeline_results() -> Dict[str, Any]:
    events, ingest_report = load_all_events(DATA_DIR)
    alerts = correlate_events(events)
    risks = calculate_risk_scores(events, alerts)
    stats = run_pandas_analysis(events)
    stats["total_alerts"] = len(alerts)
    stats["ingest_report"] = ingest_report
    return {
        "events": events,
        "alerts": alerts,
        "risks": risks,
        "stats": stats,
    }


@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "service": "Mini SIEM API",
        "endpoints": ["/api/alerts", "/api/stats", "/api/risky-entities"],
    }


@app.get("/api/alerts")
def get_alerts() -> List[Dict[str, Any]]:
    results = get_pipeline_results()
    return results["alerts"]


@app.get("/api/stats")
def get_stats() -> Dict[str, Any]:
    results = get_pipeline_results()
    return results["stats"]


@app.get("/api/risky-entities")
def get_risky_entities() -> List[Dict[str, Any]]:
    results = get_pipeline_results()
    return results["risks"]


@app.get("/api/health")
def health_check() -> Dict[str, str]:
    return {"status": "ok"}
