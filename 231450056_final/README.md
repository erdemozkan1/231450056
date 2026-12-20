# Mini SIEM ve Risk Analitiği Platformu

Bu proje, Yazılım Laboratuvarı I final projesi kapsamında geliştirilmiş hafif bir Mini SIEM (log toplama, normalizasyon, korelasyon, risk skorlama, Pandas analizi, ML sınıflandırması ve REST API) platformudur.

## Ekip Üyeleri
- **Erdem Özkan** (231450056)
- **Mustafa Enver Kundakcıoğlu**
- **Ömer Şerif Yeşildağ**

## Proje Yapısı
- `data/`: Ders kapsamında kullanılan `auth.log`, `events.jsonl` ve ML eğitimi için üretilen `synthetic_ml_dataset.csv`
- `src/ingest.py`: Log okuma, doğrulama ve ortak formata dönüştürme
- `src/rules.py`: `BRUTE_FORCE` ve `MULTI_SOURCE_ATTACK` korelasyon kuralları, deduplication ve açıklanabilir risk skoru (0–100)
- `src/analysis.py`: Pandas ile temel istatistik ve zaman bazlı analizler
- `src/ml.py`: Random Forest modeli eğitimi, değerlendirme ve Rule-Based karşılaştırması
- `src/api.py`: FastAPI REST servisleri
- `models/random_forest.joblib`: Eğitilmiş ML modeli
- `output/`: Üretilen analiz (`pandas_analysis.json`) ve ML raporları (`ml_report.json`)
- `tests/test_siem.py`: `pytest` birim testleri

## Kurulum
```bash
pip install -r 231450056_final/requirements.txt
- `GET /api/health`: API sağlık kontrolü
