"""Ayrı etiketli test kümesinde Random Forest ile kuralları karşılaştırır."""
from collections import defaultdict
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
import sklearn

from .analysis import ROOT
from .ingest import parse_json_event, read_events
from .rules import correlate

FEATURES = ["failed_login_count", "web_alert_count", "event_count", "high_severity_count"]
LABELS = ["NORMAL", "SUSPICIOUS"]


def features(events):
    return {
        "failed_login_count": sum(row["event_type"] == "FAILED_LOGIN" for row in events),
        "web_alert_count": sum(row["event_type"] == "WEB_ATTACK" for row in events),
        "event_count": len(events),
        "high_severity_count": sum(row["severity"] == "high" for row in events),
    }


def metrics(y, predicted):
    p, r, f, _ = precision_recall_fscore_support(
        y, predicted, average="binary", pos_label="SUSPICIOUS", zero_division=0
    )
    return {"accuracy": float(accuracy_score(y, predicted)),
            "precision": float(p), "recall": float(r), "f1": float(f),
            "confusion_matrix": confusion_matrix(y, predicted, labels=LABELS).tolist()}


def evaluate(data_dir: Path, output_dir: Path):
    events, counts = read_events(data_dir / "synthetic_events.jsonl", parse_json_event)
    labels = pd.read_csv(data_dir / "synthetic_labels.csv")
    by_ip = defaultdict(list)
    for row in events:
        by_ip[row["src_ip"]].append(row)
    if (counts["invalid"] or labels["entity"].duplicated().any()
            or set(by_ip) != set(labels["entity"])
            or set(labels["split"]) != {"train", "test"}
            or not labels["label"].isin(LABELS).all()):
        raise ValueError("Sentetik loglar ve etiket dosyası uyumsuz.")
    rows = pd.DataFrame([features(by_ip[ip]) for ip in labels["entity"]])
    train = labels["split"].eq("train")
    test_labels = labels.loc[~train].copy()
    X_test = rows.loc[~train, FEATURES]
    model = RandomForestClassifier(n_estimators=60, max_depth=5, random_state=42, n_jobs=1)
    model.fit(rows.loc[train, FEATURES], labels.loc[train, "label"])
    test_labels["ml"] = model.predict(X_test)
    test_labels["rules"] = [
        "SUSPICIOUS" if correlate(by_ip[ip]) else "NORMAL" for ip in test_labels["entity"]
    ]
    test_labels = test_labels.join(X_test)
    report = {
        "train_rows": int(train.sum()), "test_rows": int((~train).sum()),
        "label_order": LABELS, "scikit_learn": sklearn.__version__,
        "model_parameters": {"n_estimators": 60, "max_depth": 5, "random_state": 42},
        "ml": metrics(test_labels["label"], test_labels["ml"]),
        "rules": metrics(test_labels["label"], test_labels["rules"]),
        "feature_importance": dict(zip(FEATURES, map(float, model.feature_importances_))),
        "disagreements": int(test_labels["ml"].ne(test_labels["rules"]).sum()),
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_dir / "random_forest.joblib", compress=3)
    test_labels.to_csv(output_dir / "test_predictions.csv", index=False)
    (output_dir / "ml_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    print(json.dumps(evaluate(ROOT / "data", ROOT / "output"), indent=2))
