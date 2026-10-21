import json
import csv
from normalizer import normalize
from detector import detect_attack

def main():
    #istatistik
    stats = {
        "total":0,
        "allowed":0,
        "blocked":0,
        "SQL_INJECTION":0,
        "XSS":0,
        "PATH_TRAVERSAL":0
    }
    alerts = []
    try:
        with open("test_requests.json","r",encoding='utf-8') as file:
            requests = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Veriyi okuma hatası: {e}")
        return
    #her isteği işleme
    for req in requests:
        src_ip = req.get("src_ip")
        url = req.get("url")
        method = req.get("method","GET")

        if not src_ip or not url:
            continue
        stats["total"] += 1

        normalized_url = normalize(url)
        attack_type, severity = detect_attack(normalized_url)

        if attack_type != "NONE":
            action ="BLOCK"
            stats["blocked"] += 1

            #engellediklerimizi csv ekle
            alerts.append([src_ip,method,url,attack_type,severity,action])
        else:
            action ="ALLOW"
            stats["allowed"] +=1

        print(f"IP       : {src_ip}")
        print(f"URL      : {url}")
        print(f"Attack   : {attack_type}")
        print(f"Severity : {severity}")
        print(f"Action   : {action}")
        print("-" * 30)

        # 6. alerts.csv Dosyasını Oluşturma
    with open("alerts.csv", "w", newline='', encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["src_ip", "method", "url", "attack", "severity", "action"])
        writer.writerows(alerts)

        # 7. İstatistikleri Yazdırma
    print("\n" + "=" * 30)
    print(f"Toplam Request : {stats['total']}")
    print(f"Allowed        : {stats['allowed']}")
    print(f"Blocked        : {stats['blocked']}\n")
    print(f"SQL Injection  : {stats['SQL_INJECTION']}")
    print(f"XSS            : {stats['XSS']}")
    print(f"Path Traversal : {stats['PATH_TRAVERSAL']}")
    print("=" * 30)


if __name__ == "__main__":
    main()











