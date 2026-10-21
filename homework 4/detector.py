import signatures

def detect_sqli(normalized_url):
    for pattern in signatures.SQLI_PATTERNS:
        if pattern in normalized_url:
            return True
        return False

def detect_xss(normalized_url):
    for pattern in signatures.XSS_PATTERNS:
        if pattern in normalized_url:
            return True
        return False

def detect_traversal(normalized_url):
    for pattern in signatures.TRAVERSAL_PATTERNS:
        if pattern in normalized_url:
            return True
        return False



def detect_attack(normalized_url):
    # Saldırı türleri kontrol
    if detect_sqli(normalized_url):
        return "SQL_INJECTION","HIGH"

    if detect_xss(normalized_url):
        return "XSS","HIGH"
    if detect_traversal(normalized_url):
        return "PATH_TRAVERSAL","MEDIUM"

    return "NONE","NONE"








