import json
import random
from pathlib import Path
from typing import Any, Dict, List

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

FEATURES = [
    "failed_login_count",
    "web_alert_count",
    "event_count",
    "high_severity_count",
]


def generate_synthetic_dataset(output_path: Path, n_samples: int = 300, seed: int = 42) -> pd.DataFrame:
    rng = random.Random(seed)
    rows: List[Dict[str, Any]] = []

    for i in range(n_samples):
        is_suspicious = i % 2 == 1
        if not is_suspicious:
            failed = rng.randint(0, 4)
            web_alert = 0 if rng.random() < 0.85 else 1
            event_count = failed + web_alert + rng.randint(1, 15)
            high_sev = 0 if rng.random() < 0.9 else 1
            label = "NORMAL"
        else:
            scenario = rng.choice(["brute_force", "web_attack", "low_and_slow"])
            if scenario == "brute_force":
                failed = rng.randint(5, 25)
                web_alert = rng.randint(0, 2)
                event_count = failed + web_alert + rng.randint(0, 10)
                high_sev = rng.randint(1, 5)
            elif scenario == "web_attack":
                failed = rng.randint(0, 4)
                web_alert = rng.randint(2, 8)
                event_count = failed + web_alert + rng.randint(2, 12)
                high_sev = rng.randint(2, 6)
            else:
                # Düşük ve yavaş saldırı: threshold (5) altında ama yüksek önem dereceli
                failed = rng.randint(3, 4)
                web_alert = rng.randint(1, 3)
                event_count = failed + web_alert + rng.randint(5, 12)
                high_sev = rng.randint(2, 4)
            label = "SUSPICIOUS"

        rows.append(
            {
                "entity": f"10.20.{i // 250}.{i % 250}",
                "failed_login_count": failed,
                "web_alert_count": web_alert,
                "event_count": event_count,
                "high_severity_count": high_sev,
                "label": label,
            }
        )

    rng.shuffle(rows)
    df = pd.DataFrame(rows)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


def rule_based_predict(row: pd.Series) -> str:
    # Basit kural: 5+ failed login veya hem failed login hem 2+ web alert
    if row["failed_login_count"] >= 5:
        return "SUSPICIOUS"
    if row["failed_login_count"] >= 1 and row["web_alert_count"] >= 2:
        return "SUSPICIOUS"
    return "NORMAL"


def train_and_evaluate(base_dir: Path) -> Dict[str, Any]:
    data_path = base_dir / "data" / "synthetic_ml_dataset.csv"
    model_path = base_dir / "models" / "random_forest.joblib"
    report_path = base_dir / "output" / "ml_report.json"

    df = generate_synthetic_dataset(data_path)

    X = df[FEATURES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    model = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)
    model.fit(X_train, y_train)

    y_pred_ml = model.predict(X_test)
    y_pred_rule = X_test.apply(rule_based_predict, axis=1).values

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)

    labels_order = ["NORMAL", "SUSPICIOUS"]
    cm_ml = confusion_matrix(y_test, y_pred_ml, labels=labels_order).tolist()
    cm_rule = confusion_matrix(y_test, y_pred_rule, labels=labels_order).tolist()

    importances = {
        feat: round(float(imp), 4)
        for feat, imp in zip(FEATURES, model.feature_importances_)
    }

    # Rule-Based ve ML karşılaştırması: farklı tahmin yaptıkları örnekler
    disagreements = []
    for idx, (_, row) in enumerate(X_test.iterrows()):
        ml_p = str(y_pred_ml[idx])
        rb_p = str(y_pred_rule[idx])
        actual = str(y_test.iloc[idx])
        if ml_p != rb_p:
            disagreements.append(
                {
                    "features": {k: int(row[k]) for k in FEATURES},
                    "actual": actual,
                    "rule_based": rb_p,
                    "ml_prediction": ml_p,
                }
            )

    report = {
        "dataset_size": int(len(df)),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "ml_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred_ml)), 4),
            "precision": round(float(precision_score(y_test, y_pred_ml, pos_label="SUSPICIOUS")), 4),
            "recall": round(float(recall_score(y_test, y_pred_ml, pos_label="SUSPICIOUS")), 4),
            "f1": round(float(f1_score(y_test, y_pred_ml, pos_label="SUSPICIOUS")), 4),
            "confusion_matrix": cm_ml,
            "labels_order": labels_order,
        },
        "rule_based_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred_rule)), 4),
            "precision": round(float(precision_score(y_test, y_pred_rule, pos_label="SUSPICIOUS")), 4),
            "recall": round(float(recall_score(y_test, y_pred_rule, pos_label="SUSPICIOUS")), 4),
            "f1": round(float(f1_score(y_test, y_pred_rule, pos_label="SUSPICIOUS")), 4),
            "confusion_matrix": cm_rule,
            "labels_order": labels_order,
        },
        "feature_importance": importances,
        "disagreement_count": len(disagreements),
        "sample_disagreements": disagreements[:3],
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    return report


if __name__ == "__main__":
    root_dir = Path(__file__).resolve().parent.parent
    result = train_and_evaluate(root_dir)
    print("ML Metrikleri:", result["ml_metrics"])
    print("Rule-Based Metrikleri:", result["rule_based_metrics"])
    print("Feature Importance:", result["feature_importance"])
    print("Farklı tahmin sayısı:", result["disagreement_count"])
    if result["sample_disagreements"]:
        print("Örnek farklılık:", result["sample_disagreements"][0])

# Model çıktısı: models/random_forest.joblib

# Model çıktısı: models/random_forest.joblib
