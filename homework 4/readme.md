# Homework 4 - Mini WAF ve Web Attack Detector

## 🎯 Projenin Amacı
Bu proje, HTTP isteklerini analiz ederek zararlı olabilecek payload'ları (veri yüklerini) tespit eden ve engelleyen basit bir Web Application Firewall (WAF) simülasyonudur. Sistem; gelen istekleri decode eder, normalize eder ve imza (signature) tabanlı bir tespit motorundan geçirerek `ALLOW` veya `BLOCK` kararı verir. Tespit edilen saldırılar raporlanmak üzere bir CSV dosyasına kaydedilir.

## 📂 Dosya Yapısı ve Görevleri
* **`main.py`:** Ana kontrol dosyasıdır. JSON verisini okur, modülleri koordine eder, hatalı/eksik verileri tolere eder ve sonuçları `alerts.csv` dosyasına yazar.
* **`normalizer.py`:** Gelen URL verisini `URL Decode` işleminden geçirir, küçük harfe çevirir ve içerisindeki gereksiz boşlukları tek boşluğa indirgeyerek veriyi standartlaştırır.
* **`signatures.py`:** SQL Injection, XSS ve Path Traversal saldırıları için eşleştirilecek zararlı kalıpları (pattern/signature) barındırır.
* **`detector.py`:** Normalize edilmiş veriyi imza listeleriyle karşılaştırarak saldırı türünü ve önem derecesini (Severity) belirleyen tespit motorudur.
* **`test_requests.json`:** Sistemi test etmek için hazırlanmış, farklı saldırı türlerini, normal istekleri ve yapısal bozuklukları içeren test veri setidir.
* **`alerts.csv`:** Yalnızca tespit edilen (BLOCK edilen) saldırıların IP, method, URL, tür ve önem derecesi bilgilerini tutan çıktı dosyasıdır.

## 🚀 Çalıştırma
Projeyi çalıştırmak için ana dizinde terminali açıp aşağıdaki komutu girmeniz yeterlidir:
```bash
python main.py
```
## ⚙️ Detection (Tespit) Mantığı
Sistem aşağıdaki akışa (pipeline) göre çalışır:  
Request: Gelen ham JSON isteği alınır (Eksik veriler atlanır).   
Decode: %27%20OR%201%3D1 gibi URL Encoded veriler ' OR 1=1 formatına çözülür.    
Normalize: Veri küçük harfe çevrilir (lower) ve çoklu boşluklar Regex ile tek boşluğa indirgenir.   
Signature: Veri, signatures.py içindeki zararlı kalıplarla taranır.    
Detection: Eşleşme bulunursa tür (SQLi, XSS, vs.) belirlenir.    
Action: Temiz isteklere ALLOW, zararlı isteklere BLOCK aksiyonu uygulanır.   
## 🛡️ Kullanılan Signature'lar (İmzalar) ve Severity (Önem Dereceleri)   
SQL_INJECTION (HIGH): Veritabanı sızıntısı riski taşıdığı için HIGH. Kurallar: or 1=1, union select, --, drop table.    
XSS (HIGH): İstemci tarafında kod çalıştırıp oturum çalabileceği için HIGH. Kurallar: <script, javascript:, onerror=.   
PATH_TRAVERSAL (MEDIUM): Dosya sistemi erişimi risklidir ancak doğrudan veritabanı silme veya RCE (Uzaktan Kod Çalıştırma) kadar kritik olmayabileceği için MEDIUM. Kurallar: ../, ..\, /etc/passwd.   
## 🧪 Test Senaryoları
Test verisindeki isteklere uygulanan örnek senaryolar:  
Test 1 (Normal Request): /products?id=15 ➔ Beklenen: ALLOW  
Test 2 (SQL Injection): /products?id=1' OR 1=1-- ➔ Beklenen: BLOCK / SQL_INJECTION  
Test 3 (Encoded SQLi): /products?id=1%27%20OR%201%3D1-- ➔ Beklenen: BLOCK / SQL_INJECTION (Decode edildi)  
Test 4 (XSS): /search?q=<script>alert(1)</script> ➔ Beklenen: BLOCK / XSS  
Test 5 (Path Traversal): /download?file=../../../etc/passwd ➔ Beklenen: BLOCK / PATH_TRAVERSAL  
## ⚠️ False Positive Çalışması  
1. Hangi request false positive oluşturdu?  
IP: 10.10.1.50, URL: /search?q=SQL UNION SELECT tutorial  
2. Hangi signature bu requesti yakaladı?  
Kullanıcının yaptığı zararsız bir eğitim araması olmasına rağmen, metin içindeki "union select" ifadesi signatures.py dosyasındaki SQLi imzasına takıldı ve sistem bunu saldırı olarak (BLOCK) algıladı.  
3. Kuralı tamamen kaldırmadan false positive nasıl azaltılabilir?  
Regex ile Tam Kelime Eşleşmesi (Word Boundaries): Arama sorgularını rastgele string olarak taramak yerine, Regex ile \b operatörü kullanılarak eşleşmeler kontrol edilebilir.  
Parametre Bazlı Tarama: /search gibi doğal metin girilen endpoint'ler için kurallar esnetilebilirken, id= gibi sadece integer beklenilen parametrelerde bu imzalar daha katı uygulanabilir.  
Anomali ve AI Desteği: İmza tabanlı statik kontrol yerine, kullanıcının davranışsal geçmişini analiz eden veya Makine Öğrenimi (ML) modelleriyle desteklenmiş hibrit WAF çözümleri entegre edilebilir.  