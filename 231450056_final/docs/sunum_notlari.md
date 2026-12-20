# Sunum Akışı

1. Log okuma ve normalizasyon (`src/ingest.py`)
2. Korelasyon kuralları, deduplication ve risk skoru (`src/rules.py`)
3. Pandas analiz çıktısı (`output/pandas_analysis.json`)
4. Random Forest modeli ve Rule-Based karşılaştırması (`output/ml_report.json`)
5. FastAPI Swagger arayüzü (`http://127.0.0.1:8000/docs`)
6. Birim testleri (`pytest 231450056_final/tests/test_siem.py -v`)
