import json

def get_priority(risk_score: int) -> dict:
    if risk_score >= 80:
        return {
            "level": "CRITICAL",
            "colour": "#A32D2D",
            "emoji": "🔴",
            "sla": "Immediate (< 15 minutes)",
            "action": "Block URL immediately at firewall/proxy level. Notify security team. Check if any users have already visited this URL. Preserve logs for forensic analysis."
        }
    elif risk_score >= 60:
        return {
            "level": "HIGH",
            "colour": "#D85A30",
            "emoji": "🟠",
            "sla": "Urgent (< 1 hour)",
            "action": "Investigate URL within 1 hour. Run full threat intel lookup. Check related domains and IPs. Consider proactive user notification."
        }
    elif risk_score >= 30:
        return {
            "level": "MEDIUM",
            "colour": "#BA7517",
            "emoji": "🟡",
            "sla": "Standard (< 4 hours)",
            "action": "Review within 4 hours. Cross-check with threat intelligence feeds. Monitor for repeat occurrences from same domain."
        }
    else:
        return {
            "level": "LOW",
            "colour": "#3B6D11",
            "emoji": "🟢",
            "sla": "Routine (< 24 hours)",
            "action": "Log and monitor. No immediate action required. Review during next scheduled security audit."
        }

def get_threat_category(flags_json: str, url: str) -> str:
    try:
        flags = json.loads(flags_json) if isinstance(flags_json, str) else flags_json
        if not flags:
            flags = []
            
        flag_labels = [f.get("label", "").lower() for f in flags]
        
        url_lower = url.lower()
        
        cred_keywords = ["login", "verify", "password", "signin", "webscr", "confirm"]
        brand_keywords = ["paypal", "amazon", "google", "microsoft", "apple", "facebook", "netflix", "bank"]
        
        is_cred_harvesting = any(k in f for f in flag_labels for k in cred_keywords)
        is_brand_impersonation = ("brand_in_subdomain" in flag_labels) or any(b in url_lower for b in brand_keywords)
        is_malware_dist = ("has_ip_address" in flag_labels) or ("double_slash_redirect" in flag_labels) or ("has_at_symbol" in flag_labels)
        is_phishing_infra = ("has_suspicious_tld" in flag_labels) and ("http_with_keyword" in flag_labels)
        is_domain_spoofing = ("num_digits_in_domain" in flag_labels) or ("subdomain_count" in flag_labels)
        is_suspicious_redirect = ("double_slash_redirect" in flag_labels) or ("url_length" in flag_labels)
        
        if is_cred_harvesting:
            return "Credential Harvesting"
        elif is_brand_impersonation:
            return "Brand Impersonation"
        elif is_malware_dist:
            return "Malware Distribution"
        elif is_phishing_infra:
            return "Phishing Infrastructure"
        elif is_domain_spoofing:
            return "Domain Spoofing"
        elif is_suspicious_redirect:
            return "Suspicious Redirect"
            
        return "Unknown Threat"
    except Exception:
        return "Unknown Threat"

def build_soc_alert(scan: dict) -> dict:
    flags_json = scan.get("flags_json", "[]")
    try:
        flags = json.loads(flags_json)
    except:
        flags = []
        
    url = scan.get("url", "")
    risk_score = scan.get("risk_score", 0)
    ml_prediction = scan.get("ml_prediction", 0.0)
    fuzzy_similarity = scan.get("fuzzy_similarity", 0)
    
    category = get_threat_category(flags_json, url)
    priority = get_priority(risk_score)
    
    base = risk_score
    if category == "Credential Harvesting": base += 20
    if category == "Brand Impersonation":   base += 15
    if category == "Malware Distribution":  base += 18
    if ml_prediction > 80:                  base += 10
    if fuzzy_similarity > 50:               base += 10
    priority_score = min(int(base), 100)
    
    return {
        "id": scan.get("id"),
        "url": url,
        "domain": scan.get("domain", ""),
        "risk_score": risk_score,
        "risk_level": scan.get("risk_level", "unknown"),
        "priority": priority,
        "category": category,
        "ml_prediction": ml_prediction,
        "fuzzy_similarity": fuzzy_similarity,
        "timestamp": scan.get("timestamp", ""),
        "status": scan.get("status", "open"),
        "flags": flags,
        "priority_score": priority_score
    }

def get_all_soc_alerts() -> list:
    from database import get_all_scans
    scans = get_all_scans()
    alerts = [build_soc_alert(scan) for scan in scans]
    alerts.sort(key=lambda x: x["priority_score"], reverse=True)
    return alerts

def get_soc_stats(alerts: list) -> dict:
    total = len(alerts)
    critical = sum(1 for a in alerts if a["priority"]["level"] == "CRITICAL")
    high = sum(1 for a in alerts if a["priority"]["level"] == "HIGH")
    medium = sum(1 for a in alerts if a["priority"]["level"] == "MEDIUM")
    low = sum(1 for a in alerts if a["priority"]["level"] == "LOW")
    
    open_count = sum(1 for a in alerts if a["status"] == "open")
    investigating_count = sum(1 for a in alerts if a["status"] == "investigating")
    resolved_count = sum(1 for a in alerts if a["status"] == "resolved")
    
    categories = [a["category"] for a in alerts]
    top_category = max(set(categories), key=categories.count) if categories else "None"
    
    avg_priority = sum(a["priority_score"] for a in alerts) / total if total > 0 else 0.0
    
    return {
        "total": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "open": open_count,
        "investigating": investigating_count,
        "resolved": resolved_count,
        "top_category": top_category,
        "avg_priority_score": round(avg_priority, 1)
    }
