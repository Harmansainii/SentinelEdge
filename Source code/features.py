import urllib.parse
import re

FEATURE_ORDER = [
    "url_length",
    "hostname_length",
    "num_dots",
    "num_hyphens",
    "num_digits_in_domain",
    "has_ip_address",
    "has_suspicious_tld",
    "has_sensitive_keyword",
    "is_http",
    "http_with_keyword",
    "subdomain_count",
    "path_length",
    "has_at_symbol",
    "double_slash_redirect",
    "brand_in_subdomain"
]

def extract_features(url: str) -> dict:
    try:
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        
        # 1. url_length
        url_length = len(url)
        
        # 2. hostname_length
        hostname_length = len(hostname)
        
        # 3. num_dots
        num_dots = hostname.count('.')
        
        # 4. num_hyphens
        num_hyphens = hostname.count('-')
        
        # 5. num_digits_in_domain
        num_digits_in_domain = sum(c.isdigit() for c in hostname)
        
        # 6. has_ip_address
        ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
        has_ip_address = 1 if re.match(ip_pattern, hostname) else 0
        
        # 7. has_suspicious_tld
        suspicious_tlds = [
            ".tk", ".ml", ".ga", ".cf", ".xyz", ".pw",
            ".top", ".click", ".gq", ".icu", ".zip",
            ".review", ".country", ".kim", ".cricket"
        ]
        has_suspicious_tld = 0
        for tld in suspicious_tlds:
            if hostname.endswith(tld):
                has_suspicious_tld = 1
                break
                
        # 8. has_sensitive_keyword
        sensitive_keywords = [
            "login", "verify", "secure", "account",
            "update", "banking", "password", "confirm",
            "signin", "webscr", "billing", "suspend",
            "limited", "validate", "authenticate"
        ]
        has_sensitive_keyword = 0
        path_lower = path.lower()
        for kw in sensitive_keywords:
            if kw in path_lower:
                has_sensitive_keyword = 1
                break
                
        # 9. is_http
        is_http = 1 if parsed.scheme == "http" else 0
        
        # 10. http_with_keyword
        http_with_keyword = 1 if (is_http == 1 and has_sensitive_keyword == 1) else 0
        
        # 11. subdomain_count
        subdomain_count = max(0, hostname.count('.') - 1)
        
        # 12. path_length
        path_length = len(path)
        
        # 13. has_at_symbol
        has_at_symbol = 1 if "@" in url else 0
        
        # 14. double_slash_redirect
        double_slash_redirect = 0
        url_without_scheme = url.split("://", 1)[-1] if "://" in url else url
        if "//" in url_without_scheme:
            double_slash_redirect = 1
            
        # 15. brand_in_subdomain
        brand_names = [
            "paypal", "amazon", "google", "microsoft",
            "apple", "facebook", "netflix", "bank",
            "instagram", "twitter", "linkedin", "whatsapp",
            "dropbox", "adobe", "chase", "wellsfargo"
        ]
        brand_in_subdomain = 0
        parts = hostname.split('.')
        if len(parts) > 2:
            subdomain_parts = parts[:-2]
            subdomain_str = ".".join(subdomain_parts).lower()
            registered_domain = ".".join(parts[-2:]).lower()
            for brand in brand_names:
                if brand in subdomain_str and brand not in registered_domain:
                    brand_in_subdomain = 1
                    break

        return {
            "url_length": url_length,
            "hostname_length": hostname_length,
            "num_dots": num_dots,
            "num_hyphens": num_hyphens,
            "num_digits_in_domain": num_digits_in_domain,
            "has_ip_address": has_ip_address,
            "has_suspicious_tld": has_suspicious_tld,
            "has_sensitive_keyword": has_sensitive_keyword,
            "is_http": is_http,
            "http_with_keyword": http_with_keyword,
            "subdomain_count": subdomain_count,
            "path_length": path_length,
            "has_at_symbol": has_at_symbol,
            "double_slash_redirect": double_slash_redirect,
            "brand_in_subdomain": brand_in_subdomain
        }
    except Exception:
        return {f: 0 for f in FEATURE_ORDER}

def heuristic_score(features: dict) -> dict:
    try:
        score = 0
        flags = []
        
        if features.get("has_ip_address", 0) == 1:
            score += 25
            flags.append({"label": "IP Address", "detail": "Raw IP address used instead of domain name", "points": 25, "severity": "high"})
        if features.get("has_suspicious_tld", 0) == 1:
            score += 20
            flags.append({"label": "Suspicious TLD", "detail": "High-risk domain extension detected", "points": 20, "severity": "medium"})
        if features.get("http_with_keyword", 0) == 1:
            score += 30
            flags.append({"label": "HTTP with Keyword", "detail": "Unencrypted connection with sensitive keyword", "points": 30, "severity": "high"})
        if features.get("num_hyphens", 0) >= 2:
            score += 10
            flags.append({"label": "Multiple Hyphens", "detail": "Domain contains multiple hyphens", "points": 10, "severity": "low"})
        if features.get("subdomain_count", 0) > 3:
            score += 15
            flags.append({"label": "Excessive Subdomains", "detail": "Unusual number of subdomains", "points": 15, "severity": "medium"})
        if features.get("url_length", 0) > 75:
            score += 15
            flags.append({"label": "Long URL", "detail": "URL length exceeds 75 characters", "points": 15, "severity": "medium"})
        if features.get("has_sensitive_keyword", 0) == 1:
            score += 20
            flags.append({"label": "Sensitive Keyword", "detail": "URL contains credential-harvesting keywords", "points": 20, "severity": "medium"})
        if features.get("has_at_symbol", 0) == 1:
            score += 20
            flags.append({"label": "@ Symbol", "detail": "@ symbol used in URL", "points": 20, "severity": "medium"})
        if features.get("brand_in_subdomain", 0) == 1:
            score += 25
            flags.append({"label": "Brand Impersonation", "detail": "Brand name found in subdomain", "points": 25, "severity": "high"})
        if features.get("double_slash_redirect", 0) == 1:
            score += 15
            flags.append({"label": "Double Slash", "detail": "Double slash found in URL path", "points": 15, "severity": "medium"})
        if features.get("num_digits_in_domain", 0) > 3:
            score += 10
            flags.append({"label": "Digits in Domain", "detail": "Unusual number of digits in domain", "points": 10, "severity": "low"})
            
        score = min(100, score)
        
        if score < 30:
            risk_level = "safe"
        elif score < 60:
            risk_level = "suspicious"
        else:
            risk_level = "danger"
            
        return {
            "score": score,
            "risk_level": risk_level,
            "flags": flags
        }
    except Exception:
        return {
            "score": 0,
            "risk_level": "safe",
            "flags": []
        }
