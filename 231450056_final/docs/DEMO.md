# Canlı Demo Provası

Sunum kendi bilgisayarınızda proje üzerinden yapılır. İlk sunum günleri 23 ve 30 Aralık 2026 ders saatidir. Öğretim üyesinin mesajındaki son oturum 6 Ocak 2027 ders saatidir.

1. README'deki komutlarla temiz bir Python 3.12 ortamı kurup testleri çalıştırın.
2. `.\.venv\Scripts\python.exe -m src.api` ile ders verisini açın. `/api/stats` adresinde 160 kaydı, `/api/alerts` adresinde bir brute-force alarmını gösterin. Web dosyasındaki HTTP 404 ile imza eşleşmesi arasındaki farkı açıklayın.
3. API'yi kapatıp `.\.venv\Scripts\python.exe -m src.api --data-dir data/demo` çalıştırın. `/api/alerts` iki farklı kuralı döndürür. `/api/risky-entities` ekranında 192.0.2.10 için 80 puanın bileşenlerini açın. Sıradan 404 kaydının IP'si 0 puan alır.
4. `.\.venv\Scripts\python.exe -m src.ml` komutuyla modeli yeniden eğitin. `output/test_predictions.csv` üzerinden her iki yöntemin aynı 60 örneği kullandığını gösterin. README'deki 192.0.2.164 ve 192.0.2.45 örneklerini anlatın.
5. Testlerden kayan pencereyi, yanlış IP eşleşmesini ve boş kaynak cevabını gösterin.

## Ekipçe cevaplayabileceğiniz sorular

- Aynı IP için 5. olay 10. dakikada gelirse neden alarm oluşuyor? Pencerenin dışındaki olay ne zaman atılıyor?
- İki kaynak aynı zaman dilimiyle normalleştirilmezse hangi yanlış eşleşmeler olabilir?
- Neden aynı kural aynı IP için tekrar tetiklendiğinde risk puanı yeniden artmıyor?
- Normal bir 403 veya 404 yanıtı niçin saldırı sayılmaz?
- Sentetik etiketle kuralın kararı arasındaki fark nedir? IP niçin özellik olarak kullanılmadı?
- Confusion Matrix'teki 2 ve 1 neyi gösteriyor? Eğitim ve test ayrımı nasıl sağlandı?
- API boş günlüklerde hangi yapıda yanıt döndürür?

## Kişisel teslim

Herkes tam çalışır projeyi kendi ders deposunda `ÖğrenciNo_final` klasörüne koyar. Her üye kendi hesabıyla en az bir feature branch kullanır ve yaptığı işlere ait en az sekiz anlamlı commit oluşturur.

Her üye başlangıç uygulamasını okuyup test etmeli ve proje için gerçekten yaptığı iyileştirmeleri kaydetmelidir. Örneğin veri alanları, zaman dilimi, hatalı satır raporu, Pandas özeti, pencere ve dedup, risk açıklaması, HTTP davranışı veya ML değerlendirmesi üzerinde tamamlanan değişiklikler ayrı ayrı incelenebilir. Test ve belge güncellemelerini destekledikleri değişiklikle ilişkilendirin.
