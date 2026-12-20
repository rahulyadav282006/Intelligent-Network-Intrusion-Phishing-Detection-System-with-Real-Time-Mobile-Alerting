import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "bank", "paypal", "confirm", "password", "wallet", "support",
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "ru", "click", "work", "zip",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "ow.ly",
}


def normalize_url(url: str) -> str:
    """Clean extra spaces and ensure URL has a scheme for safe parsing."""
    cleaned = str(url).strip()
    if "://" not in cleaned:
        return "http://" + cleaned
    return cleaned


def extract_url_features(url: str) -> dict:
    """Extract 15 lexical and structural numerical features from a URL."""
    raw_url = str(url).strip()
    parsed = urlparse(normalize_url(raw_url))

    hostname = (parsed.hostname or "").lower()
    
    clean_domain = hostname.removeprefix("www.")
    clean_path = "" if parsed.path == "/" else (parsed.path or "")
    path_and_query = clean_path + ("?" + parsed.query if parsed.query else "")

    # Check if hostname is a raw IP address (e.g., 192.168.1.5)
    has_ip = 0
    if clean_domain:
        try:
            ipaddress.ip_address(clean_domain)
            has_ip = 1
        except ValueError:
            has_ip = 0

    domain_parts = [p for p in clean_domain.split(".") if p]
    tld = domain_parts[-1] if domain_parts else ""
    subdomain_depth = max(0, len(domain_parts) - 2) if not has_ip else 0

    lower_url = raw_url.lower()
    keyword_hits = sum(1 for word in SUSPICIOUS_KEYWORDS if word in lower_url)

    return {
        "url_length": len(raw_url),
        "domain_length": len(clean_domain),
        "path_length": len(path_and_query),
        "dot_count": clean_domain.count("."),
        "hyphen_count": clean_domain.count("-"),
        "subdomain_depth": subdomain_depth,
        "has_https": 1 if lower_url.startswith("https://") else 0,
        "has_ip": has_ip,
        "has_at_symbol": 1 if "@" in raw_url else 0,
        "double_slash_in_path": 1 if "//" in (parsed.path or "") else 0,
        "digit_count_domain": sum(c.isdigit() for c in clean_domain),
        "special_char_count": sum(raw_url.count(ch) for ch in ["?", "=", "&", "%"]),
        "suspicious_keyword_count": keyword_hits,
        "suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "is_shortener": 1 if clean_domain in URL_SHORTENERS else 0,
    }


def explain_url_risk(features: dict) -> list[str]:
    """Convert numerical features into human-readable warning reasons."""
    reasons = []
    if features["has_ip"] == 1:
        reasons.append("Uses raw IP address instead of a domain name")
    if features["has_https"] == 0:
        reasons.append("Does not use HTTPS encryption")
    if features["has_at_symbol"] == 1:
        reasons.append("Contains '@' symbol (URL redirection trick)")
    if features["double_slash_in_path"] == 1:
        reasons.append("Contains extra '//' in URL path")
    if features["subdomain_depth"] >= 3:
        reasons.append(f"Unusually deep subdomains ({features['subdomain_depth']} levels)")
    if features["hyphen_count"] >= 2:
        reasons.append(f"Multiple hyphens in domain ({features['hyphen_count']})")
    if features["digit_count_domain"] >= 2:
        reasons.append("Multiple digits in domain (possible brand spoofing)")
    if features["suspicious_keyword_count"] >= 1:
        reasons.append("Contains suspicious phishing keywords (e.g., login/verify/bank)")
    if features["suspicious_tld"] == 1:
        reasons.append("Uses a commonly abused high-risk TLD")
    if features["is_shortener"] == 1:
        reasons.append("Uses a URL shortener that hides the real destination")
    return reasons