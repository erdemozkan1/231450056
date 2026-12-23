"""Etiketli sentetik senaryolar, ham olay özellikleri ve bağımsız test karşılaştırması."""
import json
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

from .ingest import load_all_events, normalize_event, parse_ts
from .rules import correlate_events

FEATURES = ["failed_login_count", "web_alert_count", "event_count", "high_severity_count"]
LABELS = ["NORMAL", "SUSPICIOUS"]
WINDOW_MINUTES = 10
SEED = 42


def extract_features(rows):
    """Aynı IP ve aynı 10 dakikalık pencere için dört sayısal özellik."""
    return {
        "failed_login_count": sum(e["event_type"] == "FAILED_LOGIN" for e in rows),
        "web_alert_count": sum(e["event_type"] == "WEB_ATTACK" for e in rows),
        "event_count": len(rows),
        "high_severity_count": sum(e["severity"] == "high" for e in rows),
    }


def group_windows(events):
    groups = defaultdict(list)
    for event in events:
        t = parse_ts(event["timestamp"])
        window = t.replace(minute=t.minute // WINDOW_MINUTES * WINDOW_MINUTES, second=0, microsecond=0)
        groups[(event["entity"], window.isoformat())].append(event)
    return groups


def scenario_events(rng, i):
    """Etiket kural sonucundan değil, bağımsız oluşturulan senaryonun niteliğinden gelir."""
    suspicious = i % 2 == 1
    # Bazı normal senaryolar çok hata içerebilir; bazı saldırılar düşük sinyallidir.
    if suspicious:
        scenario = rng.choice(["brute_force", "web_attack", "mixed", "low_signal", "overlap"])
    else:
        scenario = rng.choice(["normal_login", "mistyped_password", "normal_web", "benign_signature", "overlap"])
    if scenario == "brute_force":
        f, w = rng.randint(5, 11), rng.randint(0, 2)
    elif scenario == "web_attack":
        f, w = rng.randint(0, 3), rng.randint(2, 7)
    elif scenario == "mixed":
        f, w = rng.randint(1, 6), rng.randint(1, 5)
    elif scenario == "low_signal":
        f, w = rng.randint(1, 4), rng.randint(0, 1)
    elif scenario == "normal_login":
        f, w = rng.randint(0, 2), 0
    elif scenario == "mistyped_password":
        f, w = rng.randint(2, 7), 0
    elif scenario == "normal_web":
        f, w = 0, rng.randint(0, 1)
    elif scenario == "benign_signature":
        f, w = rng.randint(0, 2), rng.randint(1, 3)
    else:
        # Aynı gözlenebilir sayıların farklı gerçek niyetlere ait olabileceğini modelle.
        # Saldırı/davranış etiketi senaryo niteliğinden gelir, kural eşiklerinden değil.
        f, w = rng.randint(1, 5), rng.randint(0, 2)
    normal = rng.randint(3, 12)
    ip = f"10.20.{i // 250}.{i % 250 + 1}"
    start = datetime(2026, 9, 21, 12, 0, tzinfo=timezone.utc)
    types = [("AUTH", "FAILED_LOGIN", "medium")] * f
    types += [("WEB", "WEB_ATTACK", "high")] * w
    types += [rng.choice([("AUTH", "SUCCESS_LOGIN", "low"), ("WEB", "WEB_ACCESS", "low")]) for _ in range(normal)]
    # Zaman sırası etiketten bağımsızdır; iki kural da olayların gerçek zaman farkına bakar.
    offsets = rng.sample(range(600), len(types))
    rows = [
        normalize_event((start + timedelta(seconds=seconds)).isoformat(), source, ip, kind, severity)
        for (source, kind, severity), seconds in zip(types, offsets)
    ]
    return {"entity": ip, "window_start": start.isoformat(), "scenario": scenario,
            "label": "SUSPICIOUS" if suspicious else "NORMAL", "events": rows}


def generate_synthetic_dataset(output_path, n_samples=300, seed=SEED):
    """Sayıları rastgele etiketlemek yerine ham olayları üret, ardından özelliklerini çıkar."""
    rng = random.Random(seed)
    samples = [scenario_events(rng, i) for i in range(n_samples)]
    rng.shuffle(samples)
    rows = []
    for sample in samples:
        features = extract_features(sample["events"])
        rows.append({"entity": sample["entity"], "window_start": sample["window_start"],
                     **features, "scenario": sample["scenario"], "label": sample["label"]})
    table = pd.DataFrame(rows)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    table.to_csv(output_path, index=False)
    return table, samples


def metrics(actual, predicted):
    return {"accuracy": round(float(accuracy_score(actual, predicted)), 4),
            "precision": round(float(precision_score(actual, predicted, pos_label="SUSPICIOUS", zero_division=0)), 4),
            "recall": round(float(recall_score(actual, predicted, pos_label="SUSPICIOUS", zero_division=0)), 4),
            "f1": round(float(f1_score(actual, predicted, pos_label="SUSPICIOUS", zero_division=0)), 4),
            "confusion_matrix": confusion_matrix(actual, predicted, labels=LABELS).tolist(), "labels_order": LABELS}


def rule_based_predict(sample):
    alerts = correlate_events(sample["events"])
    return ("SUSPICIOUS" if alerts else "NORMAL", sorted({a["rule_id"] for a in alerts}))


def explain_comparison(features, rule_prediction, rule_ids, ml_prediction, actual, scenario, model_name="Random Forest"):
    ids = ", ".join(rule_ids) if rule_ids else "hiçbiri"
    return (
        f"Etiket, bağımsız {scenario} senaryosuna göre {actual}. "
        f"{features['failed_login_count']} başarısız giriş, {features['web_alert_count']} WEB belirtisi, "
        f"{features['event_count']} toplam olay ve {features['high_severity_count']} yüksek önem vardır. "
        f"Kural sonucu {rule_prediction} (tetiklenen: {ids}); kurallar kesin zaman/eşik ilişkilerine bakar. "
        f"{model_name} {ml_prediction} dedi; yalnızca dört toplulaştırılmış sayıyı kullanır. "
        "Aynı sayıların farklı gerçek davranışları temsil edebilmesi ve ML'nin olay sırasını görmemesi "
        "bir sınırlılıktır; tahmin olasılığı kesin saldırı kanıtı değildir."
    )


def train_and_evaluate(base_dir):
    table, samples = generate_synthetic_dataset(base_dir / "data" / "synthetic_ml_dataset.csv")
    X, y = table[FEATURES], table["label"]
    # Her örnek bağımsız IP'dir. Aynı dört özellikten oluşan profiller de iki sete ayrılmaz.
    groups = X.astype(str).agg("|".join, axis=1)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    train_idx, test_idx = next(splitter.split(X, y, groups))
    assert set(groups.iloc[train_idx]).isdisjoint(groups.iloc[test_idx])
    assert set(table.iloc[train_idx]["entity"]).isdisjoint(table.iloc[test_idx]["entity"])
    model = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=SEED)
    model.fit(X.iloc[train_idx], y.iloc[train_idx])
    xgb = XGBClassifier(n_estimators=100, max_depth=4, learning_rate=0.1,
                        random_state=SEED, eval_metric="logloss", n_jobs=2)
    xgb.fit(X.iloc[train_idx], (y.iloc[train_idx] == "SUSPICIOUS").astype(int))
    X_test = X.iloc[test_idx]
    actual = y.iloc[test_idx].tolist()
    ml_predictions = model.predict(X_test).tolist()
    xgb_predictions = [LABELS[int(value)] for value in xgb.predict(X_test)]
    rule_results = [rule_based_predict(samples[int(i)]) for i in test_idx]
    rule_predictions = [r[0] for r in rule_results]
    disagreements, ml_errors, xgb_disagreements, xgb_errors = [], [], [], []
    for n, row_idx in enumerate(test_idx):
        sample = samples[int(row_idx)]
        features = extract_features(sample["events"])
        ml, rule, rules = ml_predictions[n], rule_predictions[n], rule_results[n][1]
        truth = actual[n]
        if ml != rule or ml != truth:
            detail = {
                "entity": sample["entity"], "scenario": sample["scenario"], "features": features,
                "actual": truth, "rule_based": rule, "triggered_rules": rules, "ml_prediction": ml,
                "explanation": explain_comparison(features, rule, rules, ml, truth, sample["scenario"]),
            }
            if ml != rule:
                disagreements.append(detail)
            if ml != truth:
                ml_errors.append({**detail, "error_type": "FALSE_POSITIVE" if ml == "SUSPICIOUS" else "FALSE_NEGATIVE"})

        xgb_prediction = xgb_predictions[n]
        if xgb_prediction != rule or xgb_prediction != truth:
            detail = {
                "entity": sample["entity"], "scenario": sample["scenario"], "features": features,
                "actual": truth, "rule_based": rule, "triggered_rules": rules, "ml_prediction": xgb_prediction,
                "explanation": explain_comparison(features, rule, rules, xgb_prediction, truth, sample["scenario"], "XGBoost"),
            }
            if xgb_prediction != rule:
                xgb_disagreements.append(detail)
            if xgb_prediction != truth:
                xgb_errors.append({**detail, "error_type": "FALSE_POSITIVE" if xgb_prediction == "SUSPICIOUS" else "FALSE_NEGATIVE"})

    model_path = base_dir / "models" / "random_forest.joblib"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    xgb.save_model(str(base_dir / "models" / "xgboost.json"))

    # Teslimdeki ham logların IP/zaman penceresi özellikleri eğitimle aynı fonksiyonla çıkarılır.
    events, _ = load_all_events(base_dir / "data")
    log_predictions = []
    for (ip, start), rows in sorted(group_windows(events).items()):
        features = extract_features(rows)
        vector = pd.DataFrame([features], columns=FEATURES)
        predicted = str(model.predict(vector)[0])
        probability = float(model.predict_proba(vector)[0][list(model.classes_).index("SUSPICIOUS")])
        xgb_predicted = LABELS[int(xgb.predict(vector)[0])]
        xgb_probability = float(xgb.predict_proba(vector)[0][1])
        log_predictions.append({"entity": ip, "window_start": start, **features,
                                "ml_prediction": predicted, "suspicious_probability": round(probability, 4),
                                "xgboost_prediction": xgb_predicted, "xgboost_suspicious_probability": round(xgb_probability, 4)})

    report = {
        "dataset_size": int(len(table)), "train_size": len(train_idx), "test_size": len(test_idx),
        "window_minutes": WINDOW_MINUTES, "label_source": "Bağımsız sentetik normal/saldırı senaryoları; kural çıktısı değildir.",
        "split_method": "GroupShuffleSplit; eşit özellik profilleri aynı bölümde, IP'ler benzersiz.",
        "train_label_counts": {k: int(v) for k, v in y.iloc[train_idx].value_counts().items()},
        "test_label_counts": {k: int(v) for k, v in y.iloc[test_idx].value_counts().items()},
        "ml_metrics": metrics(actual, ml_predictions), "rule_based_metrics": metrics(actual, rule_predictions),
        "xgboost_metrics": metrics(actual, xgb_predictions),
        "feature_importance": {k: round(float(v), 4) for k, v in zip(FEATURES, model.feature_importances_)},
        "xgboost_feature_importance": {k: round(float(v), 4) for k, v in zip(FEATURES, xgb.feature_importances_)},
        "xgboost_disagreement_count": len(xgb_disagreements), "xgboost_sample_disagreements": xgb_disagreements[:3],
        "xgboost_error_count": len(xgb_errors), "xgboost_sample_errors": xgb_errors[:3],
        "disagreement_count": len(disagreements), "sample_disagreements": disagreements[:3],
        "ml_error_count": len(ml_errors), "sample_ml_errors": ml_errors[:3],
        "log_window_predictions": log_predictions,
        "limitations": "Sentetik test sonucu gerçek dünya başarısı değildir. Ham loglarda etiket yoktur; tahminler performans ölçümü değil gösterimdir.",
    }
    report_path = base_dir / "output" / "ml_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    result = train_and_evaluate(Path(__file__).resolve().parent.parent)
    print("Random Forest:", result["ml_metrics"])
    print("XGBoost:", result["xgboost_metrics"])
    print("Kural tabanlı:", result["rule_based_metrics"])
    print("Farklı tahmin:", result["disagreement_count"], "ML hata örneği:", result["ml_error_count"])
    print("Ham log IP/pencere tahminleri:", len(result["log_window_predictions"]))
