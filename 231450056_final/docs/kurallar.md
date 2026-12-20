# Korelasyon Kuralları ve Risk Puanı

1. **BRUTE_FORCE:** 10 dk içinde aynı IP'den 5+ `FAILED_LOGIN`.
2. **MULTI_SOURCE_ATTACK:** 5 dk içinde aynı IP'den hem `FAILED_LOGIN` hem `WEB_ATTACK`.
3. **Deduplication:** Aynı kural ve IP için 10 dk içindeki tekrarlar `repeat_count` ile birleştirilir.
4. **Risk Puanı:** 0-100 aralığında hesaplanır; başarısız giriş (+5), yüksek önem (+15), çoklu kaynak (+10), alarm (+25).
