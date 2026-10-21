from urllib.parse import unquote
import re
def normalize(value):
    # 1. Eğer değer boşsa,hata vermesin diyeboş string dön
    if not value:
        return ""

    decoded_value = unquote(value)
    #küçük harf yapma
    lower_value = decoded_value.lower()

    normalized_value = re.sub(r'\s+','',lower_value)

    return normalized_value.strip()

