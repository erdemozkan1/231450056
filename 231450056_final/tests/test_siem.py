import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
sys.path.insert(0, str(SRC_DIR))

from analysis import run_pandas_analysis
from api import get_alerts, get_risky_entities, get_stats
from ingest import parse_auth_log, parse_events_jsonl
from rules import calculate_risk_scores, correlate_events, deduplicate_alerts


def test_parse_auth_log_handles_invalid_lines(tmp_path: Path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "2026-09-21T09:00:00 src_ip=10.10.1.12 user=ali event=LOGIN status=FAILED",
                "",
                "BOZUK_SATIR",
                "2026-09-21T09:01:00 src_ip=999.999.1.1 user=ali event=LOGIN status=FAILED",
            ]
        ),
        encoding="utf-8",
    )

    events, stats = parse_auth_log(log_file)
    assert len(events) == 1
    assert events[0]["event_type"] == "FAILED_LOGIN"
    assert stats["processed"] == 1
    assert stats["invalid"] == 2
    assert stats["skipped"] == 1



def test_parse_events_jsonl_handles_invalid_json(tmp_path: Path):
    jsonl_file = tmp_path / "events.jsonl"
    jsonl_file.write_text(
        "\n".join(
            [
                '{"timestamp": "2026-09-21T09:00:00", "source": "auth", "src_ip": "10.10.1.10", "user": "veli", "status": "SUCCESS"}',
                "{bozuk_json",
            ]
        ),
        encoding="utf-8",
    )

    events, stats = parse_events_jsonl(jsonl_file)
    assert len(events) == 1
    assert events[0]["event_type"] == "SUCCESS_LOGIN"
    assert stats["processed"] == 1
    assert stats["invalid"] == 1


def test_brute_force_threshold():
    base_events = [
        {
            "timestamp": f"2026-09-21T10:0{i}:00",
            "source": "AUTH",
            "src_ip": "10.10.1.50",
            "entity": "10.10.1.50",
            "user": "admin",
            "event_type": "FAILED_LOGIN",
            "severity": "medium",
        }
        for i in range(4)
    ]

    # 4 başarısız giriş -> alarm üretmemeli
    assert len(correlate_events(base_events)) == 0

    # 5. başarısız giriş -> BRUTE_FORCE alarmı üretmeli
    base_events.append(
        {
            "timestamp": "2026-09-21T10:04:30",
            "source": "AUTH",
            "src_ip": "10.10.1.50",
            "entity": "10.10.1.50",
            "user": "admin",
            "event_type": "FAILED_LOGIN",
            "severity": "medium",
        }
    )
    alerts = correlate_events(base_events)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "BRUTE_FORCE"


def test_deduplicate_alerts():
    raw = [
        {"rule_id": "BRUTE_FORCE", "entity": "10.0.0.1", "timestamp": "2026-09-21T10:00:00"},
        {"rule_id": "BRUTE_FORCE", "entity": "10.0.0.1", "timestamp": "2026-09-21T10:05:00"},
    ]
    deduped = deduplicate_alerts(raw, window_minutes=10)
    assert len(deduped) == 1
    assert deduped[0]["repeat_count"] == 2


def test_risk_score_bounds_and_reasons():
    events = [
        {
            "timestamp": "2026-09-21T10:00:00",
            "source": "AUTH",
            "src_ip": "10.0.0.2",
            "entity": "10.0.0.2",
            "user": "root",
            "event_type": "FAILED_LOGIN",
            "severity": "medium",
        }
    ]
    risks = calculate_risk_scores(events, [])
    assert len(risks) == 1
    assert 0 <= risks[0]["risk_score"] <= 100
    assert len(risks[0]["reasons"]) > 0


def test_pandas_analysis_keys():
    events = [
        {
            "timestamp": "2026-09-21T10:00:00",
            "source": "AUTH",
            "src_ip": "10.0.0.3",
            "entity": "10.0.0.3",
            "user": "ali",
            "event_type": "SUCCESS_LOGIN",
            "severity": "low",
        }
    ]
    result = run_pandas_analysis(events)
    assert result["total_events"] == 1
    assert "top_source_ips" in result
    assert "event_type_distribution" in result
    assert "severity_distribution" in result
    assert "events_per_10min" in result


def test_api_endpoints_return_data():
    alerts = get_alerts()
    stats = get_stats()
    risks = get_risky_entities()

    assert isinstance(alerts, list)
    assert isinstance(risks, list)
    assert "total_events" in stats
    assert "total_alerts" in stats


def test_ml_artifacts_exist():
    assert (ROOT_DIR / "data" / "synthetic_ml_dataset.csv").exists()
    assert (ROOT_DIR / "models" / "random_forest.joblib").exists()
    assert (ROOT_DIR / "output" / "ml_report.json").exists()


def test_api_health():
    from api import health_check
    assert health_check() == {"status": "ok"}
