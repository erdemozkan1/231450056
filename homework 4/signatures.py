# signatures.py

SQLI_PATTERNS = [
    "or 1=1",
    "union select",
    "--",              # SQL yorum satırı
    "drop table"       # Ekstra: Tablo silme komutu
]

XSS_PATTERNS = [
    "<script",
    "javascript:",
    "onerror="         # Ekstra: Zararlı resim/script yükleme eventi
]

TRAVERSAL_PATTERNS = [
    "../",
    "..\\",
    "/etc/passwd"      # Ekstra: Linux şifre dosyası okuma girişimi
]