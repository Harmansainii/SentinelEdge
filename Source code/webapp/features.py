from urllib.parse import urlparse
import re

def extract_features(url: str) -> dict:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
    except Exception:
        hostname = ""
        path = ""

    features = {}

    # 1. url_length
    features["url_length"] = len(url)

    # 2. hostname_length
    features["hostname_length"] = len(hostname)

    # 3. num_dots
    features["num_dots"] = hostname.count('.')

    # 4. num_hyphens
    features["num_hyphens"] = hostname.count('-')

    # 5. num_digits_in_domain
    features["num_digits_in_domain"] = sum(c.isdigit() for c in hostname)

    # 6. has_ip_address
    ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    features["has_ip_address"] = 1 if ip_pattern.match(hostname) else 0

    # 7. has_suspicious_tld
    suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.xyz', '.pw', '.top', '.click', '.gq', '.icu'}
    has_suspicious = 0
    for stld in suspicious_tlds:
        if hostname.lower().endswith(stld):
            has_suspicious = 1
            break
    features["has_suspicious_tld"] = has_suspicious

    # 8. has_sensitive_keyword
    sensitive_keywords = ['login', 'verify', 'secure', 'account', 'update', 'banking', 'password', 'confirm', 'signin', 'webscr']
    path_lower = path.lower()
    features["has_sensitive_keyword"] = 1 if any(kw in path_lower for kw in sensitive_keywords) else 0

    # 9. is_http
    features["is_http"] = 1 if parsed.scheme.lower() == 'http' else 0

    # 10. http_with_keyword
    features["http_with_keyword"] = 1 if features["is_http"] and features["has_sensitive_keyword"] else 0

    # 11. subdomain_count
    features["subdomain_count"] = max(0, features["num_dots"] - 1)

    # 12. path_length
    features["path_length"] = len(path)

    # 13. has_at_symbol
    features["has_at_symbol"] = 1 if '@' in url else 0

    # 14. double_slash_redirect
    features["double_slash_redirect"] = 1 if '//' in path else 0

    # 15. brand_in_subdomain
    parts = hostname.lower().split('.')
    if len(parts) >= 3:
        subdomain = ".".join(parts[:-2])
        registered_domain = ".".join(parts[-2:])
    else:
        subdomain = ""
        registered_domain = hostname.lower()

    brands = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'facebook', 'netflix', 'bank']
    brand_found = 0
    for brand in brands:
        if brand in subdomain and brand not in registered_domain:
            brand_found = 1
            break
    features["brand_in_subdomain"] = brand_found

    return features

def heuristic_score(features: dict) -> dict:
    score = 0
    flags = []

    if features.get("has_ip_address"):
        score += 25
        flags.append({"label": "IP Address Hostname", "detail": "Raw IP used instead of domain", "points": 25, "severity": "high"})
    
    if features.get("has_suspicious_tld"):
        score += 20
        flags.append({"label": "Suspicious TLD", "detail": "High-risk free or cheap TLD", "points": 20, "severity": "medium"})
    
    if features.get("http_with_keyword"):
        score += 30
        flags.append({"label": "HTTP with Sensitive Keyword", "detail": "Unencrypted connection requesting sensitive info", "points": 30, "severity": "high"})
    
    if features.get("num_hyphens", 0) >= 2:
        score += 10
        flags.append({"label": "Hyphen-heavy Domain", "detail": "Multiple hyphens in domain name", "points": 10, "severity": "low"})
    
    if features.get("subdomain_count", 0) > 3:
        score += 15
        flags.append({"label": "Excessive Subdomains", "detail": "More than 3 subdomains", "points": 15, "severity": "medium"})
    
    if features.get("url_length", 0) > 75:
        score += 15
        flags.append({"label": "Suspicious URL Length", "detail": "URL is unusually long", "points": 15, "severity": "medium"})
    
    if features.get("has_sensitive_keyword"):
        score += 20
        flags.append({"label": "Sensitive Keyword", "detail": "Credential-harvesting keyword in path", "points": 20, "severity": "medium"})
    
    if features.get("has_at_symbol"):
        score += 20
        flags.append({"label": "@ Symbol in URL", "detail": "Often used for URL obfuscation", "points": 20, "severity": "medium"})
    
    if features.get("brand_in_subdomain"):
        score += 25
        flags.append({"label": "Brand spoofing in subdomain", "detail": "Famous brand name present in subdomain", "points": 25, "severity": "high"})
    
    score = min(score, 100)
    
    risk_level = "safe"
    if 30 <= score <= 59:
        risk_level = "suspicious"
    elif score >= 60:
        risk_level = "danger"

    return {
        "score": score,
        "risk_level": risk_level,
        "flags": flags
    }
