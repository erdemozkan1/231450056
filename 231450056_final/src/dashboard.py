import pandas as pd
import requests
import streamlit as st

API_BASE = "http://127.0.0.1:8000"

st.set_page_config(page_title="Mini SIEM Dashboard", page_icon="🛡️", layout="wide")

st.title("🛡️ Mini SIEM ve Risk Analitiği Platformu")
st.caption("Canlı FastAPI verisiyle çalışan Streamlit dashboard")


def fetch_json(endpoint: str):
    resp = requests.get(f"{API_BASE}{endpoint}", timeout=5)
    resp.raise_for_status()
    return resp.json()


if st.button("Verileri Yenile"):
    st.rerun()

try:
    health = fetch_json("/api/health")
    stats = fetch_json("/api/stats")
    alerts = fetch_json("/api/alerts")
    risks = fetch_json("/api/risky-entities")
except Exception as e:
    st.error(f"API bağlantısı kurulamadı: {e}")
    st.info("Önce ayrı bir terminalde şu komutu çalıştır:\n\nuvicorn api:app --reload --app-dir 231450056_final/src")
    st.stop()

st.success(f"API Durumu: {health.get('status', 'unknown').upper()}")

# Özet Metrik Kartları
col1, col2, col3, col4 = st.columns(4)
col1.metric("Toplam Olay", stats.get("total_events", 0))
col2.metric("Üretilen Alarm", stats.get("total_alerts", 0))
col3.metric("İzlenen IP", len(risks))
col4.metric("En Yüksek Risk Skoru", risks[0]["risk_score"] if risks else 0)

st.divider()

# Grafikler (2 sütun)
c1, c2 = st.columns(2)
with c1:
    st.subheader("Olay Türü Dağılımı")
    et_df = pd.DataFrame(
        list(stats.get("event_type_distribution", {}).items()),
        columns=["Olay Türü", "Sayı"],
    )
    if not et_df.empty:
        st.bar_chart(et_df.set_index("Olay Türü"))

with c2:
    st.subheader("Önem Derecesi Dağılımı")
    sev_df = pd.DataFrame(
        list(stats.get("severity_distribution", {}).items()),
        columns=["Önem", "Sayı"],
    )
    if not sev_df.empty:
        st.bar_chart(sev_df.set_index("Önem"))

# Zaman bazlı olay grafiği
st.subheader("Zaman Bazlı Olay Sayısı (10 dk'lık dilimler)")
ts_data = stats.get("events_per_10min", {})
if ts_data:
    ts_df = pd.DataFrame(list(ts_data.items()), columns=["Zaman", "Olay Sayısı"])
    st.line_chart(ts_df.set_index("Zaman"))

st.divider()

# Alarmlar Tablosu
st.subheader("🚨 Korelasyon Alarmları")
if alerts:
    st.dataframe(pd.DataFrame(alerts), use_container_width=True)
else:
    st.info("Henüz alarm yok.")

# Riskli IP'ler Tablosu
st.subheader("⚠️ En Riskli IP'ler ve Gerekçeleri")
if risks:
    risk_rows = []
    for r in risks:
        risk_rows.append(
            {
                "IP": r["entity"],
                "Risk Skoru": r["risk_score"],
                "Olay Sayısı": r["event_count"],
                "Başarısız Giriş": r["failed_login_count"],
                "Kaynaklar": ", ".join(r.get("sources", [])),
                "Gerekçeler": " | ".join(r.get("reasons", [])),
            }
        )
    st.dataframe(pd.DataFrame(risk_rows), use_container_width=True)
