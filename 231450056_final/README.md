# Mini SIEM ve Risk Analitiği

Yazılım Laboratuvarı I Final Projesi 1. Uygulama kimlik doğrulama ve web erişim günlüklerini okur, olayları aynı formata çevirir, IP ve zaman ilişkilerinden alarm üretir. Yerel API alarm, istatistik ve risk skorlarını gösterir.

## Kurulum ve çalıştırma

Python 3.12 ile proje klasöründe PowerShell açın.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m src.api
```

API başladıktan sonra tarayıcıdan veya ikinci terminalden aşağıdaki adresleri açın. Kapatmak için ilk terminalde Ctrl+C kullanın. Varsayılan port doluysa `--port 8081` verin.

| Adres | Dönen sonuç |
| --- | --- |
| http://127.0.0.1:8080/api/alerts | Kural, varlık, zaman, önem, açıklama ve tekrar sayısı |
| http://127.0.0.1:8080/api/stats | Kaynak sayaçları ve dört Pandas analizi |
| http://127.0.0.1:8080/api/risky-entities | IP, 0–100 skor, ham puan ve bileşenleri |

`--data-dir data/demo` ile iki alarmın da tetiklendiği sentetik örneği açabilirsiniz. Adım adım [canlı demo](docs/DEMO.md).

Alarmları önem seviyesine göre filtrelemek için `/api/alerts?severity=high` adresini kullanın. `low`, `medium` ve `high` değerleri kabul edilir. Eşleşme yoksa boş liste, boş veya geçersiz değer ya da birden fazla `severity` parametresi varsa HTTP 400 döner.

## Mimari ve veri

- `src/ingest.py`, ders paketindeki `data/auth.log` ve `data/web_access.log` satırlarını ayrıştırır. Eksik alan, geçersiz IP, hatalı zaman veya bozuk satır reddedilir. Boş satır atlanır. Kaynak başına toplam, işlenen, atlanan ve hatalı satırlar ayrı sayılır.
- Olay biçimi `timestamp, source, src_ip, entity, event_type, severity` alanlarını içerir. Varlık anahtarı IP adresidir. ISO 8601 saatleri UTC'ye çevrilir. Saat dilimi olmayan ders kayıtları Türkiye saati UTC+03:00 kabul edilir. AUTH kullanıcısı yalnızca kaynakta varsa korunur. Eksik bilgi uydurulmaz.
- AUTH başarısız girişleri medium, WEB imza eşleşmelerini high, başarılı girişleri ve sıradan web isteklerini low olarak sınıflandırırız. WEB isteğinin URL metni çözümlenir ve SQLi, XSS veya dosya yolu geçişi belirtileri aranır. HTTP hata kodu tek başına alarm gerekçesi değildir. İmza sonucu şüpheli bir kayıttır.
- `src/rules.py` olayları zamanlarına göre sıralar, aynı IP için korelasyon ve risk hesaplar. `src/analysis.py` en sık görülen kaynak IP'leri, olay türü dağılımını, önem dağılımını ve UTC saat başına sayıları Pandas ile toplar. `src/api.py` başlangıçtaki gerçek analizden JSON üretir. Dosyalar değişirse API yeniden başlatılır.

Ders verisinde 60 AUTH ve 100 WEB kaydı işlenir. AUTH tarafında 21 başarısız, 39 başarılı giriş vardır. WEB tarafında 6 imza eşleşmesi ve 94 sıradan kayıt vardır. Bir brute-force alarmı oluşur. Bu iki ders dosyasında IP kümeleri ayrıdır. Sentetik demo dosyaları iki kaynak arasındaki eşleşmeyi göstermek için ayrıca hazırlanmıştır.

## Korelasyon ve risk

| Kural | Tetikleme koşulu | Gerekçe |
| --- | --- | --- |
| BRUTE_FORCE | Aynı IP için kayan 10 dakikada en az 5 AUTH başarısız girişi | Ardışık birkaç hatayı ayırırken kısa sürede yoğunlaşan denemeyi yakalamak için ders örneğindeki eşik kullanıldı. |
| MULTI_SOURCE_ATTACK | Aynı IP için en fazla 5 dakika arayla bir AUTH başarısız girişi ve bir WEB uyarısı | İki farklı kaynakta yakın zamanda görülen belirtilerin birlikte incelenmesini sağlar. İki olaydan herhangi biri önce gelebilir. |

Pencereler sınır dakikasını içerir. Aynı kural ve IP için ilk alarmdan sonraki 10 dakikanın içindeki tetiklemeler o alarma `repeat_count` olarak eklenir. Tam 10. dakikada yeni alarm oluşturulabilir.

Risk, seçilen veri dosyalarının tamamı için hesaplanır. Başarısız giriş başına 4, high olay başına 12, ilk kaynağın üzerindeki her kaynak için 8 ve farklı korelasyon kuralı başına 20 puan verilir. Korelasyon tekil bir olaydan daha yüksek ağırlık alır. Tekrarlanan aynı kural bir kez puanlanır. Ham toplam 100'de sınırlandırılır. Demo IP'si için hesap **5×4 + 1×12 + 1×8 + 2×20 = 80**.

## Makine öğrenmesi ve karşılaştırma

`data/synthetic_events.jsonl` ve `data/synthetic_labels.csv` altı kurmaca senaryo içerir. Etiketler simülasyonun niyetinden gelir. Örneğin unutulan parola NORMAL, düşük yoğunlukla süren kimlik denemesi SUSPICIOUS olarak tanımlanmıştır. Etiketler alarm veya risk skorundan türetilmez. Her IP bir bağımsız örnektir; eğitim (180 IP) ile test (60 IP) varlıkları kesişmez. Her senaryodan 30 eğitim ve 10 test örneği vardır.

Random Forest, aynı IP'nin 10 dakikalık sentetik kaydından başarısız giriş, web uyarısı, toplam olay ve high olay sayılarını kullanır. IP, senaryo adı ve etiket özellik olarak verilmez. Model 60 ağaç, derinlik 5 ve tohum 42 ile eğitilir. Kural tabanlı tahmin, aynı test IP'si için bir korelasyon alarmı varsa SUSPICIOUS sonucunu verir. İki yöntem aynı 60 etikete göre ölçülür. Pozitif sınıf SUSPICIOUS.

| Yöntem | Accuracy | Precision | Recall | F1 | Confusion Matrix |
| --- | ---: | ---: | ---: | ---: | --- |
| Random Forest | 0,9500 | 0,9355 | 0,9667 | 0,9508 | [[28, 2], [1, 29]] |
| Korelasyon kuralları | 0,5667 | 0,5714 | 0,5333 | 0,5517 | [[18, 12], [14, 16]] |

Matrislerin satırları gerçek etiketi, sütunları tahmini gösterir. Sıra NORMAL ve SUSPICIOUS. Kararlar 27 örnekte ayrıştı.

- `192.0.2.164` senaryosunda 4 başarısız giriş ve 0 web uyarısı vardır. Kuralın eşiği aşılmaz. Model bu değerleri diğer özelliklerle birlikte şüpheli sınıfta değerlendirdi. Senaryo etiketi SUSPICIOUS.
- `192.0.2.45` normal parola unutma örneğidir. Model SUSPICIOUS dedi ve yanlış pozitif üretti. Gözlenen 4 başarısız giriş ve 8 toplam olay bu örnekte normal kullanıcı niyetini ayırmaya yetmedi.
- `192.0.2.154` kimlik denemesi senaryosudur. 6 başarısız giriş kuralı tetikledi, model NORMAL dedi. Bu örnek iki yaklaşımın birbirini tamamlayabileceğini gösterir.

Model düzeyindeki önemler yaklaşık olarak toplam olay %37,5, başarısız giriş %35,4, web uyarısı %15,6 ve high olay %11,4. Bu veri setinde son iki özellik aynı olayı sayar. Paylaşılan önemleri ayrı nedenler olarak yorumlamıyoruz. Yüksek sentetik skor gerçek ağ performansı olarak değerlendirilmemelidir.

`output/random_forest.joblib` eğitilmiş modeldir. Depodaki kendi eğitim çıktımızla kullanılır. `ml_report.json` ölçümleri ve `test_predictions.csv` örnek bazında kararları içerir. Python 3.12 ile aynı ortamda yeniden üretmek için:

```powershell
.\.venv\Scripts\python.exe -m src.synthetic
.\.venv\Scripts\python.exe -m src.ml
```

## Testler ve sınırlılıklar

Testler kayan pencere, tam eşik ve bir eksik olay, karışık sıra ve farklı IP, çok kaynaklı eşleşmenin iki sırası, tekrar sayacı, risk hesabı, bozuk JSON, eksik timestamp, normal HTTP 404, boş API çıktısı, canlı HTTP istekleri ve kayıtlı modelin tekrar tahminini kapsar. API yalnızca yerel arayüzde dinler. İmzalar yanlış pozitif üretebilir. Risk ağırlıkları eğitim amaçlıdır ve farklı dönemler arasında karşılaştırma için kalibre edilmemiştir.

## Ekip ve katkı planı

| Ekip üyesi | Öncelikli inceleme ve geliştirme alanı |
| --- | --- |
| Veri işleme sorumlusu | Veri ayrıştırma, doğrulama, normalizasyon ve Pandas özetleri |
| Korelasyon ve API sorumlusu | Korelasyon, tekrar kontrolü, risk ve API |
| ML ve değerlendirme sorumlusu | Sentetik senaryolar, ML, değerlendirme ve canlı demo |

Bu tablo önerilen iş dağılımıdır. Tamamlanan kişisel katkılar gerçek feature branch ve commit kayıtları ile ayrıca gösterilmelidir.

## AI kullanımı

Codex, yönergeyi çözümlemek, başlangıç uygulamasını ve testleri hazırlamak, demo ve dokümantasyonu yazmak için kullanıldı. Doğrulama, ders dosyalarının sayaçlarını kontrol ederek, pytest ile zaman penceresi ve risk sınırlarını ölçerek, üç API adresine yerel HTTP isteği atarak ve modelin kaydedilen tahminleri yeniden üretmesini karşılaştırarak yapıldı.

Codex, alarm API'sine önem filtresini ve ilgili HTTP testini ekledi. Test eşleşen alarmları, boş sonucu, geçersiz parametreleri ve filtresiz isteği doğrular.
