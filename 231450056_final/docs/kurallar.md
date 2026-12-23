# Korelasyon, alarm tekrar kontrolü ve risk hesabı

- BRUTE_FORCE: aynı IP ve AUTH kaynağı; 10 dakikada en az 5 FAILED_LOGIN.
  Her yeni başarısız girişte kayan pencere güncellenir. 10. dakika ve eşik değeri dahildir.
- MULTI_SOURCE_ATTACK: aynı IP, AUTH/FAILED_LOGIN ve WEB/WEB_ATTACK;
  iki olay arasındaki fark en çok 5 dakika olmalıdır. Olayların geliş sırası önemli değildir.
- Her alarm: rule_id, entity, timestamp, severity, event_types, sources, window_minutes,
  threshold, reason ve alarm tekrar bilgisi içerir.
- Deduplication: anahtar (rule_id, entity). İlk alarmın 10 dakika içindeki tekrarları
  birleştirilir; repeat_count ve last_seen güncellenir. Farklı IP veya kurallar birleştirilmez.

## Örnek risk hesabı

Bir IP'nin 1 başarısız AUTH girişi, 1 yüksek önem dereceli WEB olayı, 2 kaynakta görülmesi
ve 1 tekil korelasyon alarmı olsun:

| Faktör | Ağırlık | Katkı |
| --- | ---: | ---: |
| Başarısız giriş | 5 | 5 |
| Yüksek önem | 15 | 15 |
| Bir ek kaynak | 10 | 10 |
| Tekil alarm | 25 | 25 |
| Toplam | | 55 |

Risk skoru min(100, toplam) = 55. Aynı girdi aynı sonucu verir.
Bu örnek otomatik risk testiyle doğrulanmıştır.
