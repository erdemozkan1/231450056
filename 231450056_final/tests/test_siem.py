import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import joblib

from src import api
from src.ingest import (load_all_events, normalize_event, parse_auth_log, parse_events_jsonl,
                        parse_web_log, normalize_timestamp)
from src.rules import correlate_events, deduplicate_alerts, calculate_risk_scores
from src.analysis import run_pandas_analysis
from src.ml import extract_features, group_windows, train_and_evaluate

ROOT = Path(__file__).resolve().parent.parent
BASE = datetime(2026, 9, 21, 10, 0, tzinfo=timezone.utc)


def event(minute=0, ip="10.0.0.1", kind="FAILED_LOGIN", source="AUTH", severity=None):
    if severity is None:
        severity = "high" if kind == "WEB_ATTACK" else ("medium" if kind == "FAILED_LOGIN" else "low")
    return normalize_event((BASE + timedelta(minutes=minute)).isoformat(), source, ip, kind, severity)


class IngestTests(unittest.TestCase):
    def test_auth_valid_invalid_blank_and_ip(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "auth.log"
            p.write_text("\n".join([
                "2026-09-21T10:00:00 src_ip=10.0.0.1 user=ali event=LOGIN status=FAILED",
                "", "BOZUK",
                "2026-09-21T10:00:00 src_ip=999.1.1.1 user=ali event=LOGIN status=SUCCESS",
            ]), encoding="utf-8")
            rows, counts = parse_auth_log(p)
            self.assertEqual(counts, {"processed": 1, "invalid": 2, "skipped": 1})
            self.assertEqual(rows[0]["event_type"], "FAILED_LOGIN")

    def test_json_bad_and_missing_timestamp(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "events.jsonl"
            valid = {"timestamp": "2026-09-21T10:00:00", "source": "AUTH",
                     "src_ip": "10.0.0.1", "status": "SUCCESS"}
            missing = dict(valid)
            missing.pop("timestamp")
            p.write_text("\n".join([json.dumps(valid), "{bad", json.dumps(missing),
                         "[]", "null", json.dumps({**valid, "timestamp": 123}),
                         json.dumps({**valid, "src_ip": 123})]), encoding="utf-8")
            rows, counts = parse_events_jsonl(p)
            self.assertEqual(counts, {"processed": 1, "invalid": 6, "skipped": 0})
            self.assertEqual(rows[0]["event_type"], "SUCCESS_LOGIN")

    def test_bad_utf8_does_not_stop_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "auth.log"
            p.write_bytes(b"\xff\n2026-09-21T10:00:00 src_ip=10.0.0.1 user=ali event=LOGIN status=SUCCESS\n")
            rows, counts = parse_auth_log(p)
            self.assertEqual(counts["invalid"], 1)
            self.assertEqual(len(rows), 1)

    def test_timezone_normalization(self):
        self.assertEqual(normalize_timestamp("2026-09-21T13:00:00+03:00"), BASE.isoformat())
        self.assertEqual(normalize_timestamp("2026-09-21T10:00:00Z"), BASE.isoformat())
        self.assertEqual(normalize_timestamp("2026-09-21T10:00:00"), BASE.isoformat())

    def test_web_normal_and_suspicious(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "web_access.log"
            p.write_text("2026-09-21T10:00:00 src_ip=10.0.0.1 GET /missing HTTP/1.1 404\n"
                         "2026-09-21T10:01:00 src_ip=10.0.0.1 GET /search?q=%3Cscript%3E\n"
                         "bozuk\n", encoding="utf-8")
            rows, counts = parse_web_log(p)
            self.assertEqual(counts["invalid"], 1)
            self.assertEqual([r["event_type"] for r in rows], ["WEB_ACCESS", "WEB_ATTACK"])
            self.assertNotIn("user", rows[0])

    def test_pipeline_two_sources(self):
        rows, report = load_all_events(ROOT / "data")
        self.assertEqual({r["source"] for r in rows}, {"AUTH", "WEB"})
        self.assertEqual(sum(v["processed"] for v in report.values()), len(rows))
        self.assertTrue(all({"timestamp","src_ip","entity","event_type","severity","source"} <= set(r) for r in rows))


class RuleTests(unittest.TestCase):
    def test_below_threshold_no_alert(self):
        self.assertEqual(correlate_events([event(i) for i in range(4)]), [])

    def test_at_threshold_and_above(self):
        for n in (5, 6):
            alerts = correlate_events([event(i) for i in range(n)])
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["rule_id"], "BRUTE_FORCE")
            self.assertEqual(alerts[0]["repeat_count"], n - 4)

    def test_inclusive_time_boundary(self):
        self.assertEqual(len(correlate_events([event(i) for i in (0,2,4,6,10)])), 1)
        self.assertEqual(correlate_events([event(i) for i in (0,2,4,6,11)]), [])

    def test_two_separate_bruteforce_windows(self):
        alerts = correlate_events([event(i) for i in range(5)] + [event(60+i) for i in range(5)])
        self.assertEqual(len(alerts), 2)

    def test_distinct_ips_do_not_mix(self):
        self.assertEqual(correlate_events([event(i, ip=f"10.0.0.{i+1}") for i in range(5)]), [])
        self.assertEqual(correlate_events([event(), event(1, ip="10.0.0.2", source="WEB", kind="WEB_ATTACK")]), [])

    def test_cross_source_and_reverse_order(self):
        rows = [event(5, source="WEB", kind="WEB_ATTACK"), event(0)]
        expected = correlate_events(rows)
        self.assertEqual(expected, correlate_events(list(reversed(rows))))
        self.assertEqual(expected[0]["rule_id"], "MULTI_SOURCE_ATTACK")
        self.assertEqual(expected[0]["sources"], ["AUTH", "WEB"])
        self.assertEqual(correlate_events([event(), event(6, source="WEB", kind="WEB_ATTACK")]), [])

    def test_same_source_not_multisource(self):
        self.assertEqual(correlate_events([event(), event(1, source="AUTH", kind="WEB_ATTACK")]), [])

    def test_normal_events_no_alert(self):
        self.assertEqual(correlate_events([event(0, kind="SUCCESS_LOGIN"),
                          event(1, kind="WEB_ACCESS", source="WEB")]), [])

    def test_dedup_same_rule_and_ip(self):
        raw = [{"rule_id": "BRUTE_FORCE", "entity": "10.0.0.1", "timestamp": event(i)["timestamp"]} for i in (0,5,11)]
        result = deduplicate_alerts(raw)
        self.assertEqual([a["repeat_count"] for a in result], [2,1])
        self.assertEqual(result[0]["last_seen"], event(5)["timestamp"])
        self.assertNotIn("repeat_count", raw[0])

    def test_risk_exact_weights_and_cap(self):
        rows = [event(), event(1, source="WEB", kind="WEB_ATTACK")]
        result = calculate_risk_scores(rows, correlate_events(rows))[0]
        self.assertEqual(result["risk_score"], 55)
        self.assertEqual(result["sources"], ["AUTH", "WEB"])
        self.assertEqual(result["alert_count"], 1)
        self.assertTrue(any("= 25" in reason for reason in result["reasons"]))
        many = [event(i) for i in range(22)]
        self.assertEqual(calculate_risk_scores(many, correlate_events(many))[0]["risk_score"], 100)

    def test_deterministic_risk(self):
        rows = [event(1), event(2, source="WEB", kind="WEB_ATTACK")]
        self.assertEqual(calculate_risk_scores(rows, correlate_events(rows)),
                         calculate_risk_scores(list(reversed(rows)), correlate_events(list(reversed(rows)))))


class AnalysisApiTests(unittest.TestCase):
    def test_four_analyses(self):
        result = run_pandas_analysis([event(), event(2, source="WEB", kind="WEB_ATTACK")])
        self.assertEqual(result["total_events"], 2)
        self.assertEqual(result["event_type_distribution"], {"FAILED_LOGIN": 1, "WEB_ATTACK": 1})
        self.assertEqual(result["top_source_ips"], {"10.0.0.1": 2})
        self.assertEqual(result["severity_distribution"], {"high": 1, "medium": 1})
        self.assertEqual(sum(result["events_per_10min"].values()), 2)

    def test_api_actual_data(self):
        expected = api.get_pipeline_results()
        with TestClient(api.app) as client:
            for path, key in [("/api/alerts", "alerts"), ("/api/stats", "stats"), ("/api/risky-entities", "risks")]:
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), expected[key])

    def test_api_empty_result(self):
        with tempfile.TemporaryDirectory() as d, patch.object(api, "VERI_KLASORU", Path(d)):
            with TestClient(api.app) as client:
                for route in ("/api/alerts", "/api/risky-entities"):
                    self.assertEqual(client.get(route).json(), [])
                stats = client.get("/api/stats")
                self.assertEqual(stats.status_code, 200)
                self.assertEqual(stats.json()["total_events"], 0)
                self.assertEqual(stats.json()["total_alerts"], 0)


class MLTests(unittest.TestCase):
    def test_features_from_raw_events(self):
        rows = [event(), event(1, source="WEB", kind="WEB_ATTACK"), event(2, kind="SUCCESS_LOGIN")]
        self.assertEqual(extract_features(rows), {"failed_login_count": 1, "web_alert_count": 1,
                         "event_count": 3, "high_severity_count": 1})
        self.assertEqual(len(group_windows(rows + [event(11)])), 2)

    def test_training_metrics_comparison_and_errors(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            report = train_and_evaluate(root)
            self.assertEqual(report["train_size"] + report["test_size"], report["dataset_size"])
            self.assertEqual(report["dataset_size"], 300)
            for key in ("ml_metrics", "xgboost_metrics", "rule_based_metrics"):
                m = report[key]
                self.assertEqual(sum(map(sum, m["confusion_matrix"])), report["test_size"])
                for metric in ("accuracy", "precision", "recall", "f1"):
                    self.assertGreaterEqual(m[metric], 0)
                    self.assertLessEqual(m[metric], 1)
            self.assertGreater(report["disagreement_count"], 0)
            self.assertTrue(report["sample_disagreements"][0]["explanation"])
            self.assertGreater(report["ml_error_count"], 0)
            self.assertTrue(report["sample_ml_errors"][0]["explanation"])
            self.assertTrue((root / "models" / "random_forest.joblib").exists())
            self.assertTrue((root / "models" / "xgboost.json").exists())
            self.assertGreater(report["xgboost_error_count"], 0)
            self.assertEqual(set(joblib.load(root / "models" / "random_forest.joblib").classes_), {"NORMAL", "SUSPICIOUS"})

    def test_delivered_reports_are_current(self):
        actual = api.get_pipeline_results()["stats"]
        saved = json.loads((ROOT / "output" / "pandas_analysis.json").read_text(encoding="utf-8"))
        self.assertEqual(saved, actual)
        ml = json.loads((ROOT / "output" / "ml_report.json").read_text(encoding="utf-8"))
        self.assertEqual(sum(r["event_count"] for r in ml["log_window_predictions"]), actual["total_events"])


class DashboardTests(unittest.TestCase):
    def test_streamlit_ui(self):
        # UI testinde API yanıtları sabit örnek değil, gerçek dosyaların pipeline sonucudur.
        from streamlit.testing.v1 import AppTest
        import httpx
        pipeline = api.get_pipeline_results()
        responses = {"/api/stats": pipeline["stats"], "/api/alerts": pipeline["alerts"],
                     "/api/risky-entities": pipeline["risks"]}
        def get_response(_client, url, **kwargs):
            path = url.split("8000")[-1]
            return httpx.Response(200, json=responses[path], request=httpx.Request("GET", url))
        with patch.object(httpx.Client, "get", get_response):
            app_test = AppTest.from_file(str(ROOT / "src" / "dashboard.py"), default_timeout=20).run()
        self.assertEqual(len(app_test.exception), 0)
        self.assertEqual(len(app_test.error), 0)
        self.assertEqual(len(app_test.tabs), 2)
        self.assertTrue(any(m.label == "Toplam olay" and m.value == str(pipeline["stats"]["total_events"]) for m in app_test.metric))


if __name__ == "__main__":
    unittest.main()
