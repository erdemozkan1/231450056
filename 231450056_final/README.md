# Mini SIEM ve Risk Analitiği Platformu

**KTO Karatay Üniversitesi — Yazılım Laboratuvarı I — Final Projesi 1**

## Proje amacı

Kimlik doğrulama (AUTH) ve web güvenliği (WEB) kayıtlarını tek bir merkezde topluyoruz. Ham kayıtları doğrulayıp ortak olay şemasına dönüştürüyor, iki korelasyon kuralıyla alarm üretiyor, IP bazında 0–100 arası açıklanabilir risk hesaplıyor ve sonuçları REST API üzerinden sunuyoruz. Pandas ile dört analiz, Random Forest ve XGBoost ile NORMAL/SUSPICIOUS sınıflandırması ve kural tabanlı karşılaştırma gerçekleştiriyoruz.

## Ekip ve görev dağılımı

Aşağıdaki görevler, paylaşılan ekip commit kayıtlarındaki katkıları esas almaktadır.

| Ekip üyesi | GitHub kullanıcı adı | Katkı sağladığı bölümler |
| --- | --- | --- |
| Erdem Özkan (231450056) | `erdemozkan1` | Proje iskeleti ve bağımlılık dosyası, korelasyon ve risk motoru, FastAPI uç noktaları, model/çıktı klasörü açıklamaları ve demo dokümantasyonu |
| Mustafa Enver Kundakcıoğlu | `mstafaenver` | Auth/JSONL ders verilerinin düzenlenmesi, Pandas analizleri, temel birim testleri, ML çıktı dosyalarının testleri, README ve veri seti özeti |
| Ömer Şerif Yeşildağ | `oserif` | Log okuma ve normalizasyon, Random Forest ve sentetik veri üretimi, kural karşılaştırması, korelasyon notları, API ve log testlerine katkı |

GitHub commit geçmişi ve feature branch kayıtları repository üzerinde değerlendirilecektir. Bu ZIP gerçek commit geçmişinin yerine geçmez.

## Kurulum ve çalıştırma

Python 3.12 ile doğrulandı. Proje ana klasöründe (README'nin bulunduğu klasör) bir terminal açın.

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m src.analysis
.\.venv\Scripts\python.exe -m src.ml
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m src.analysis
.venv/bin/python -m src.ml
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

API çalışırken tarayıcıdan **http://127.0.0.1:8000/docs** adresi açılabilir. Sınıf demosu için API çalışır halde kalırken ikinci terminalde Streamlit arayüzünü başlatın:

Windows:
```powershell
.\.venv\Scripts\python.exe -m streamlit run src/dashboard.py --server.address 127.0.0.1
```

macOS / Linux:
```bash
.venv/bin/python -m streamlit run src/dashboard.py --server.address 127.0.0.1
```

Tarayıcıda **http://localhost:8501** açılır. Arayüzdeki iki sekme; API üzerinden hesaplanan olay/risk analizlerini ve aynı test setindeki iki ML modelinin kural tabanlı yaklaşımla karşılaştırmasını gösterir. ML raporunu arayüzden de yeniden oluşturabiliriz.

Metrikler ve model dosyası `python -m src.ml` komutuyla yeniden üretilir. Scikit-learn veya XGBoost sürümü değişmişse modeller yeniden eğitilmelidir; yalnızca kendi ürettiğimiz güvenilir model dosyasını yükleriz.

## Mimari ve modüller

```text
auth.log + events.jsonl + web_access.log
                   |
         parse / validate / normalize
                   |
          ortak olay formatı (UTC)
          /          |          \
   korelasyon     Pandas      ML özellikleri
   ve risk       analizler    Random Forest / XGBoost
       |             |            |
       +------ REST API       JSON ML raporu
```

| Dosya | Sorumluluk |
| --- | --- |
| `src/ingest.py` | AUTH, JSONL ve WEB ayrıştırıcıları; zaman/IP/tür doğrulama; normalizasyon |
| `src/rules.py` | İki korelasyon kuralı, alarm tekilleştirme, risk puanı |
| `src/analysis.py` | En aktif beş IP, olay türü dağılımı, önem dağılımı, 10 dakikalık olay sayıları |
| `src/ml.py` | Ham olaylardan dört özellik, bağımsız etiketli sentetik senaryolar, eğitim/test, Random Forest ve XGBoost, aynı test verisinde kural karşılaştırması ve hata yorumları |
| `src/api.py` | Gerçek dosyalar üzerinden üç zorunlu GET uç noktası |
| `src/dashboard.py` | Streamlit ile gerçek SIEM verileri, risk ve ML karşılaştırmasının görsel sunumu |
| `tests/test_siem.py` | Ayrıştırıcı, korelasyon, risk, API, Pandas ve ML otomatik testleri |

## Veri setleri ve normalizasyon

- `data/auth.log`: ekip tarafından teslim edilen güncel AUTH kayıtları.
- `data/events.jsonl`: önceki ders ödevinden gelen JSONL olayları.
- `data/web_access.log`: ekip tarafından sağlanan güncel WEB kayıtları; kaynak IP, HTTP metodu ve istek alanı içerir.
- `data/synthetic_ml_dataset.csv`: 300 bağımsız normal/şüpheli sentetik ham-olay senaryosundan çıkarılan özellikler ve senaryo etiketleri. `src/ml.py` tarafından yeniden üretilir.

Yalnızca teslimdeki yerel log dosyaları ve sentetik ML değerlendirme verisi çalıştırılmıştır. Gerçek sistemlere saldırı ya da tarama yapılmaz. AUTH ve JSONL ders verilerinin genişletilmiş sürümleri ile WEB dosyasının kaynak bilgisi ekip tarafından teslim edilen dosyalara dayanmaktadır.

Ortak olay alanları: `timestamp`, `source`, `src_ip`, `entity`, `event_type`, `severity`. Kaynakta varsa `user` tutulur. IP'ler doğrulanır ve tek biçime dönüştürülür. ISO 8601 ofsetli zamanlar UTC'ye çevrilir; ofsetsiz mevcut ders kayıtları ortak UTC varsayımıyla işlenir. Gerçek orijinal saat dilimi bilinmediğinden bu varsayım belirtilmiştir. Eksik/hatalı kayıtlar reddedilir; başarılı, boş ve hatalı kayıt sayıları raporlanır.

WEB_ATTACK, web isteğindeki bilinen basit güvenlik belirti kalıplarına göre oluşturulur (ör. SQL enjeksiyonu, script etiketi, dizin geçişi göstergeleri). HTTP hata kodu tek başına saldırı olarak sayılmaz. Bu sınıflandırma şüphe göstergesidir, kesin saldırı kanıtı değildir.

Güncel dosyalardan **921 geçerli olay** (331 AUTH + 590 WEB), **14 hatalı kayıt**, 10 IP ve 39 tekil korelasyon alarmı elde edilmiştir. Çıktılar dosya değiştikçe yeniden hesaplanır.

## Korelasyon kuralları ve risk

- **BRUTE_FORCE:** Aynı IP'den herhangi bir kayan 10 dakikalık pencerede en az 5 AUTH başarısız girişi. 5 giriş, tekil kullanıcı hatalarına karşı basit tolerans sağlayan ders senaryosu eşiğidir; evrensel saldırı sınırı değildir.
- **MULTI_SOURCE_ATTACK:** Aynı IP için en çok 5 dakika arayla AUTH kaynaklı FAILED_LOGIN ve WEB kaynaklı WEB_ATTACK. Kısa pencere, birbirine yakın ve ayrı kaynaklardaki olayları ilişkilendirmek için seçilmiştir.
- **Tekilleştirme:** Aynı kural/IP için ilk alarmın ardından 10 dakika içindeki tekrarlar tek alarmda `repeat_count` ve `last_seen` alanlarıyla tutulur. Farklı pencerelerde yeni alarm oluşur.
- **Risk:** `min(100, başarısız giriş × 5 + yüksek önem × 15 + ek kaynak × 10 + tekil alarm × 25)`. Ağırlıklar, tekil hatadan daha güçlü korelasyon sinyaline daha fazla puan vermek için belirlenmiştir. Her varlığın bileşenleri ve toplamı API'de açıklanır.

Aynı girdi sırası değişse dahi sonuç aynı kalır. Ayrıntılar: `docs/kurallar.md`.

## REST API

| Metot / yol | Çıktı |
| --- | --- |
| GET `/api/alerts` | Kural ID, varlık, UTC zaman, önem, gerekçe, eşik, pencere ve tekrar sayısı |
| GET `/api/stats` | Toplam olay, dört Pandas analizi, toplam alarm ve ingest sayacı |
| GET `/api/risky-entities` | IP, 0–100 risk puanı, kaynaklar ve puan gerekçeleri |

Üç endpoint her istekte geçerli log dosyalarından hesaplama yapar. Alarmsız/verisiz durumda uygun boş liste veya sıfır sayılar döner. Dosya erişim hatasında istemciye özel dosya yolu verilmez.

## Makine öğrenmesi ve doğrulama

300 sentetik senaryodan dört sayısal özellik çıkarılır: `failed_login_count`, `web_alert_count`, `event_count`, `high_severity_count`. Gözlem birimi IP başına 10 dakikalık UTC zaman dilimidir. Etiketler kural sonucuna değil, senaryonun normal veya şüpheli davranış olarak tasarlanmasına dayanır. Aynı özellik profiline sahip kayıtlar eğitim/test arasına dağılmaz; her senaryo bağımsız IP'ye sahiptir. Ayrım sonrasında 234 eğitim ve 66 test örneği kullanılmıştır. Random Forest, XGBoost ve **gerçek korelasyon motoru** aynı etiketli test senaryolarında karşılaştırılır.

| Ölçüt | Random Forest | XGBoost | Kural tabanlı |
| --- | ---: | ---: | ---: |
| Accuracy | %84,85 | %77,27 | %72,73 |
| Precision | %88,89 | %81,08 | %73,81 |
| Recall | %84,21 | %78,95 | %81,58 |
| F1 | %86,49 | %80,00 | %77,50 |

Confusion matrix, feature importance, farklı karar örnekleri, false positive/false negative açıklamaları ve ham log tahminleri `output/ml_report.json` dosyasında bulunur. Ayrıntılı yorum: `docs/ml_degerlendirme.md`.

Bu sonuçlar sentetik test senaryolarına aittir. Etiketsiz ham log tahminlerini gerçek saldırı doğruluğu olarak sunmuyoruz.

## Otomatik testler

```bash
python -m unittest discover -s tests -v
```

24 test; eşik altı/tam eşik/üstü, ayrı zaman pencereleri, farklı IP, iki farklı kaynak, aynı kaynakta yanlış alarm, tekrar kontrolü, bozuk JSON/eksik tarih, bozuk UTF-8, saat dilimi, WEB normal erişimi, kesin risk hesabı, API boş ve gerçek yanıtları, Pandas analizleri, ML özellikleri, eğitim/test sonuçları ve Streamlit arayüzünü kapsar.

## Bilinen sınırlılıklar

- Web göstergeleri basit imza tabanlıdır; normal erişimde yanlış pozitif veya görünmeyen saldırıda yanlış negatif oluşabilir.
- Risk ağırlıkları ders projesi için belirlenmiştir; üretim ortamı risk modeli değildir.
- API küçük statik dosyaları her istekte yeniden okur; sürekli log akışı veya veritabanı kullanılmaz.
- ML 10 dakikalık sabit dilimlerin dört toplamını kullanır; olay sırasını ve gerçek kullanıcı niyetini tam olarak bilemez. Korelasyon ise kayan pencere kullanır; bu iki yaklaşımın farkı dikkate alınır.
- Kaynak dosyalarda saat dilimi belirtilmeyen zamanlar UTC varsayımıyla ele alınır.
- Çalışma yerel demo amaçlıdır; internetten erişime açılması hedeflenmemiştir.

## Yapay zekâ kullanımı

İlk proje iskeletinin oluşturulmasında ve son kontrolde yapay zekâ desteğinden yararlandık. Özellikle öğretim elemanının şartnamesine göre projemizdeki eksik ve hatalı kısımları tespit ettirmek ve gidermek için ChatGPT kullandık. Brute force kuralında sonraki zaman pencerelerinin kaçırılması, farklı kaynak şartının doğrulanmaması, eksik/bozuk JSON kayıtları ve saat dilimi uyumsuzluğu gibi hataları belirleyip düzelttik. Ayrıca risk hesabı ve korelasyon testlerini genişlettik; makine öğrenmesi bölümünde ham olay özellikleri, veri ayrımı, karşılaştırma ve sonuç yorumlarını geliştirdik. Streamlit arayüzünü koruduk; XGBoost modelini de Random Forest ile aynı bağımsız değerlendirme örneklerine taşıdık. Böylece ayrı bir ağ trafiği veri seti yerine projenin amaçladığı IP bazlı analizi karşılaştırdık; raporlarımızı ve README’yi güncelledik. Yapay zekânın önerdiği ve düzenlediği kodları otomatik testler, API istekleri, yeniden model eğitimi ve çıktı değerlerinin karşılaştırılmasıyla doğruladık. Gerçek ekip katkıları ve commit geçmişi GitHub kayıtlarıyla değerlendirilir; yapay zekâ yardımı gizlenmemiştir.
