# Random Forest, XGBoost ve kural tabanlı yaklaşım

Bu deneyde normal/şüpheli etiketler bağımsız sentetik senaryolardan gelir. Örneğin,
normal kullanıcı birden fazla yanlış parola girebilir veya zararsız bir istekte imzaya
benzer bir ifade bulunabilir; şüpheli bir davranış ise düşük sinyal bırakabilir.
Bu yüzden kural çıktısını etiket olarak kullanmıyoruz.

Ham olaylardan 10 dakikalık IP dilimi düzeyinde dört özellik çıkarıyoruz. Ayrı IP'ler
ve aynı özellik profillerinin tek bir bölümde tutulmasıyla eğitim/test ayrımını
yapıyoruz. Rastgelelik seed=42 ile sabitlenmiştir. Kural tabanlı karşılaştırma,
aynı 66 test senaryosundaki zamanlı ham olayları doğrudan korelasyon motoruna gönderir.

### Confusion matrix

Satır gerçek etiket, sütun tahmin; sıra NORMAL, SUSPICIOUS.

| Model | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 24 | 4 | 6 | 32 |
| XGBoost | 21 | 7 | 8 | 30 |
| Kural tabanlı | 17 | 11 | 7 | 31 |

### Farklı sonuç örneği

Sentetik yanlış parola senaryosunda 7 başarısız giriş, 0 WEB saldırı belirtisi,
13 olay ve 0 yüksek önem olayı vardır. Gerçek senaryo etiketi NORMAL'dir.
Korelasyon motoru 5/10 dakika eşiğini geçtiği için BRUTE_FORCE alarmı üretir
ve SUSPICIOUS der. Random Forest NORMAL tahmin eder. Model yalnızca sayıları
görür; diğer olay sayıları ve WEB/yüksek önem belirtisi olmaması öğrenilmiş
sınıflandırmayı etkileyebilecek sinyallerdir. Tek bir özellik bu kararı garanti
etmez. Bu sentetik örnekte kural tabanlı karar false positive'tir.

### ML hata örneği

Düşük sinyalli saldırı senaryosunda 4 başarısız giriş, 0 WEB belirtisi, 11 toplam
olay ve 0 yüksek önem vardır. Gerçek etiket SUSPICIOUS iken Random Forest NORMAL
tahmin etmiştir: false negative. Bu profil normal parola hatalarına benzediği için
dört sayı gerçek niyeti ayırt etmeye yetmemiştir; kural da eşik altında kalmıştır.
Bu nedenle hiçbir yaklaşım tek başına kesin güvenlik garantisi vermez.

### Özellik önemi

Random Forest genel özellik önemleri:
- Toplam olay sayısı: %35,75
- Başarısız giriş sayısı: %33,53
- WEB alarm sayısı: %16,45
- Yüksek önem sayısı: %14,27

Özellik önem değerleri tüm model içindir; tek bir tahminin kesin nedensel açıklaması değildir.
Metrikler ve diğer örnekler output/ml_report.json dosyasında bulunur. Sentetik deney
gerçek ortamdaki başarı oranı olarak genellenmemelidir.

XGBoost aynı dört özelliği, aynı eğitim/test bölümlerini ve aynı senaryo etiketlerini kullanır.
XGBoost accuracy %77,27, precision %81,08, recall %78,95, F1 %80,00.
Bu deneyde Random Forest daha yüksek doğruluk göstermiştir; iki algoritmanın da
hata örnekleri ve özellik önemleri ML raporunda kayıtlıdır.
