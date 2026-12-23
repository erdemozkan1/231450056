"""FastAPI'nin gerçek sonuçlarını ve üretilmiş ML raporunu gösteren Streamlit arayüzü."""
import json
from pathlib import Path
import sys

import httpx
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from src.ml import train_and_evaluate

API_BASE = "http://127.0.0.1:8000"
REPORT = ROOT / "output" / "ml_report.json"

st.set_page_config(page_title="Mini SIEM ve Risk Analitiği", page_icon="🛡️", layout="wide")
st.title("Mini SIEM ve Risk Analitiği Platformu")
st.caption("Yazılım Laboratuvarı I · Final Projesi 1")

siem_tab, ml_tab = st.tabs(["Güvenlik olayları ve risk", "Makine öğrenmesi"])

with siem_tab:
    st.button("Verileri yenile")
    try:
        with httpx.Client(timeout=10, trust_env=False) as client:
            stats_res = client.get(API_BASE + "/api/stats")
            alerts_res = client.get(API_BASE + "/api/alerts")
            risks_res = client.get(API_BASE + "/api/risky-entities")
            for response in (stats_res, alerts_res, risks_res):
                response.raise_for_status()
            stats, alerts, risks = stats_res.json(), alerts_res.json(), risks_res.json()
    except (httpx.HTTPError, ValueError):
        st.error("FastAPI'ye bağlanılamadı. Proje klasöründe aşağıdaki komutla API'yi başlatın.")
        st.code("python -m uvicorn src.api:app --host 127.0.0.1 --port 8000")
    else:
        st.success("FastAPI bağlantısı hazır")
        cols = st.columns(4)
        cols[0].metric("Toplam olay", stats["total_events"])
        cols[1].metric("Tekil alarm", stats["total_alerts"])
        cols[2].metric("İzlenen IP", len(risks))
        cols[3].metric("En yüksek risk", max((r["risk_score"] for r in risks), default=0))

        left, right = st.columns(2)
        with left:
            for title, key in [("En aktif kaynak IP'ler", "top_source_ips"), ("Olay türü dağılımı", "event_type_distribution")]:
                st.subheader(title)
                values = stats[key]
                if values:
                    st.bar_chart(pd.DataFrame.from_dict(values, orient="index", columns=["Olay sayısı"]))
                else:
                    st.info("Veri yok.")
        with right:
            st.subheader("Önem derecesi dağılımı")
            if stats["severity_distribution"]:
                st.bar_chart(pd.DataFrame.from_dict(stats["severity_distribution"], orient="index", columns=["Olay sayısı"]))
            else:
                st.info("Veri yok.")
            st.subheader("10 dakikalık olay sayısı")
            if stats["events_per_10min"]:
                frame = pd.DataFrame.from_dict(stats["events_per_10min"], orient="index", columns=["Olay sayısı"])
                frame.index = pd.to_datetime(frame.index, utc=True)
                st.line_chart(frame)
            else:
                st.info("Veri yok.")

        st.subheader("Kaynak dosyaların işlenme durumu")
        if stats["ingest_report"]:
            st.dataframe(pd.DataFrame.from_dict(stats["ingest_report"], orient="index"), use_container_width=True)
        st.subheader("Korelasyon alarmları")
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)
        else:
            st.info("Alarm bulunmuyor.")
        st.subheader("Riskli varlıklar ve puan gerekçeleri")
        if risks:
            st.dataframe(pd.DataFrame(risks), use_container_width=True, hide_index=True)
        else:
            st.info("Risk hesaplanmış IP bulunmuyor.")

with ml_tab:
    st.caption("Aynı 10 dakikalık IP senaryoları üzerinde Random Forest, XGBoost ve gerçek korelasyon kurallarının karşılaştırması.")
    if st.button("Modelleri eğit ve raporu yenile", type="primary"):
        try:
            with st.spinner("Modeller eğitiliyor ve test ediliyor…"):
                train_and_evaluate(ROOT)
            st.success("ML raporu güncellendi.")
        except (OSError, ValueError, RuntimeError):
            st.error("Model eğitimi tamamlanamadı. Veri ve bağımlılık dosyalarını kontrol edin.")
    if REPORT.is_file():
        try:
            report = json.loads(REPORT.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            st.warning("ML raporu okunamadı; yeniden eğitim başlatın.")
        else:
            c1, c2, c3 = st.columns(3)
            c1.metric("Sentetik örnek", report["dataset_size"])
            c2.metric("Eğitim", report["train_size"])
            c3.metric("Test", report["test_size"])
            models = {
                "Random Forest": report["ml_metrics"],
                "XGBoost": report["xgboost_metrics"],
                "Kural tabanlı": report["rule_based_metrics"],
            }
            st.subheader("Test performansı")
            metrics = pd.DataFrame({name: {label: value[key] for key, label in [
                ("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")]}
                for name, value in models.items()})
            st.dataframe((metrics * 100).round(2), use_container_width=True)
            st.bar_chart(metrics)
            st.caption("Sentetik test sonuçları gerçek ortamda garanti edilen doğruluk değildir.")
            st.subheader("Confusion matrix")
            for column, (name, result) in zip(st.columns(3), models.items()):
                with column:
                    st.write(name)
                    st.dataframe(pd.DataFrame(result["confusion_matrix"],
                        index=["Gerçek NORMAL", "Gerçek SUSPICIOUS"],
                        columns=["Tahmin NORMAL", "Tahmin SUSPICIOUS"]), use_container_width=True)
            st.subheader("Özellik önemi")
            importance = pd.DataFrame({"Random Forest": report["feature_importance"],
                                       "XGBoost": report["xgboost_feature_importance"]})
            st.bar_chart(importance)
            st.subheader("Farklı kararlar ve hata örnekleri")
            for name, compare_key, error_key in [
                ("Random Forest", "sample_disagreements", "sample_ml_errors"),
                ("XGBoost", "xgboost_sample_disagreements", "xgboost_sample_errors"),
            ]:
                with st.expander(name):
                    for example in report[compare_key][:1]:
                        st.write(example["explanation"])
                    for example in report[error_key][:1]:
                        st.write(example["error_type"] + ": " + example["explanation"])
            st.subheader("Ham loglardan IP ve zaman penceresi tahminleri")
            st.caption("Etiketsiz loglarda bu tahminler güvenlik göstergesidir; doğruluk ölçümü değildir.")
            st.dataframe(pd.DataFrame(report["log_window_predictions"]), use_container_width=True, hide_index=True)
    else:
        st.info("Model raporu henüz bulunmuyor. Yukarıdan eğitimi başlatın.")
