import json
from datetime import datetime, timedelta, timezone
from threading import Thread
from urllib.error import HTTPError
from urllib.request import urlopen

import joblib
import pandas as pd
import pytest

from src.analysis import ROOT, analyze
from src.api import create_server
from src.ingest import event, parse_json_event, parse_web, read_events
from src.ml import FEATURES, evaluate, metrics
from src.rules import correlate, risk_scores
from src.synthetic import generate

IP = "192.0.2.10"
OTHER = "192.0.2.20"
START = datetime(2026, 10, 12, tzinfo=timezone.utc)


def make(minute, ip=IP, web=False):
    return event((START + timedelta(minutes=minute)).isoformat(),
                 "WEB" if web else "AUTH", ip,
                 "WEB_ATTACK" if web else "FAILED_LOGIN",
                 "high" if web else "medium")


@pytest.mark.parametrize("minutes, expected", [
    ([0, 2, 4, 6], 0), ([0, 2, 4, 6, 10], 1),
    ([0, 2, 4, 6, 10.01], 0),
    ([8, 9, 10, 11, 12], 1),
])
def test_brute_force_sliding_boundary(minutes, expected):
    assert len(correlate([make(m) for m in reversed(minutes)])) == expected


def test_other_ip_is_not_combined():
    assert not correlate([make(i) for i in range(4)] + [make(4, OTHER)])
    assert not correlate([make(0), make(1, OTHER, web=True)])


@pytest.mark.parametrize("web_minute, auth_minute, alarm", [
    (0, 5, True), (5, 0, True), (2, 2, True), (5.01, 0, False)
])
def test_cross_source(web_minute, auth_minute, alarm):
    records = [make(web_minute, web=True), make(auth_minute)]
    results = correlate(records)
    assert bool(results) == alarm
    if alarm:
        assert results[0]["rule_id"] == "MULTI_SOURCE_ATTACK"
        assert results[0]["entity"] == IP
    assert results == correlate(list(reversed(records)))


def test_dedup_expires_and_preserves_repeat_count():
    alarms = correlate([make(i) for i in [0, 1, 2, 3, 4, 5, 13, 13.5, 14]])
    assert len(alarms) == 2
    assert [a["repeat_count"] for a in alarms] == [1, 0]
    assert [a["timestamp"] for a in alarms] == [make(4)["timestamp"], make(14)["timestamp"]]


def test_risk_is_explainable_and_capped():
    records = [make(0), make(1, web=True)]
    result = risk_scores(records, correlate(records))[0]
    assert result["risk_score"] == 44
    assert [r["points"] for r in result["reasons"]] == [4, 12, 8, 20]
    assert result["raw_score"] == sum(r["points"] for r in result["reasons"])
    assert risk_scores(records[::-1], correlate(records)) == [result]
    many = [make(i) for i in range(30)]
    capped = risk_scores(many, correlate(many))[0]
    assert capped["risk_score"] == 100 and capped["raw_score"] > 100


def test_malformed_json_and_missing_timestamp(tmp_path):
    path = tmp_path / "events.jsonl"
    valid = {"timestamp": START.isoformat(), "source": "AUTH",
             "event_type": "FAILED_LOGIN", "src_ip": IP}
    no_time = {key: val for key, val in valid.items() if key != "timestamp"}
    path.write_text("\n".join(["", "{broken", json.dumps(no_time),
                               json.dumps(dict(valid, src_ip="bad-ip")),
                               json.dumps(dict(valid, src_ip=15)),
                               json.dumps(valid)]) + "\n", encoding="utf-8")
    records, counts = read_events(path, parse_json_event)
    assert records[0]["entity"] == IP
    assert counts == {"total": 6, "processed": 1, "skipped": 1, "invalid": 4}


def test_http_error_alone_is_ordinary_and_time_is_utc():
    row = parse_web(f'2026-09-21T09:00:00 {IP} "GET /missing HTTP/1.1" 404')
    assert row["event_type"] == "WEB_REQUEST"
    assert row["timestamp"] == "2026-09-21T06:00:00+00:00"


def test_course_statistics():
    result = analyze()
    stats = result["stats"]
    assert stats["total_events"] == 160
    assert stats["event_types"] == {
        "WEB_REQUEST": 94, "SUCCESS_LOGIN": 39, "FAILED_LOGIN": 21, "WEB_ATTACK": 6
    }
    assert sum(stats["severities"].values()) == 160
    assert sum(stats["events_by_hour_utc"].values()) == 160
    assert len(result["alerts"]) == stats["total_alerts"] == 1


def test_live_demo_data():
    result = analyze(ROOT / "data" / "demo")
    assert result["stats"]["total_events"] == 7
    assert {a["rule_id"] for a in result["alerts"]} == {"BRUTE_FORCE", "MULTI_SOURCE_ATTACK"}
    assert [(r["entity"], r["risk_score"]) for r in result["risky-entities"]] == [
        (IP, 80), (OTHER, 0)
    ]


@pytest.mark.parametrize("empty", [True, False])
def test_real_http_endpoints(tmp_path, empty):
    directory = ROOT / "data"
    if empty:
        directory = tmp_path
        for name in ("auth.log", "web_access.log"):
            (directory / name).touch()
    with create_server(directory, port=0) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}/api/"
            expected = analyze(directory)
            for key, value in expected.items():
                with urlopen(base + key, timeout=3) as response:
                    assert response.status == 200
                    assert response.headers.get_content_type() == "application/json"
                    assert json.load(response) == value
            with pytest.raises(HTTPError) as problem:
                urlopen(base + "missing", timeout=3)
            with problem.value as response:
                assert response.code == 404
                assert json.load(response)["error"]
            if empty:
                assert expected["alerts"] == [] and expected["risky-entities"] == []
        finally:
            server.shutdown()
            worker.join()


def test_alert_severity_filter_over_http():
    with create_server(ROOT / "data" / "demo", port=0) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}/api/alerts"
            with urlopen(base + "?severity=high", timeout=3) as response:
                alerts = json.load(response)
                assert len(alerts) == 2
                assert all(alert["severity"] == "high" for alert in alerts)
            with urlopen(base + "?severity=low", timeout=3) as response:
                assert json.load(response) == []
            for query in ("severity=unknown", "severity=", "severity=high&severity=low"):
                with pytest.raises(HTTPError) as problem:
                    urlopen(base + "?" + query, timeout=3)
                with problem.value as response:
                    assert response.code == 400
                    assert "severity" in json.load(response)["error"]
            with urlopen(base, timeout=3) as response:
                assert json.load(response) == alerts
        finally:
            server.shutdown()
            worker.join()


def test_reproducible_ml_and_saved_predictions(tmp_path):
    generate(tmp_path)
    for name in ("synthetic_events.jsonl", "synthetic_labels.csv"):
        assert (tmp_path / name).read_bytes().splitlines() == (ROOT / "data" / name).read_bytes().splitlines()
    report = evaluate(tmp_path, tmp_path)
    expected = json.loads((ROOT / "output/ml_report.json").read_text(encoding="utf-8"))
    assert report == expected
    splits = pd.read_csv(tmp_path / "synthetic_labels.csv")
    assert set(splits.loc[splits["split"] == "train", "entity"]).isdisjoint(
        splits.loc[splits["split"] == "test", "entity"]
    )
    table = pd.read_csv(ROOT / "output/test_predictions.csv")
    model = joblib.load(ROOT / "output/random_forest.joblib")
    predicted = model.predict(table[FEATURES])
    assert list(predicted) == list(table["ml"])
    assert report["ml"] == metrics(table["label"], predicted)
    assert report["rules"] == metrics(table["label"], table["rules"])
    assert report["disagreements"] > 0
