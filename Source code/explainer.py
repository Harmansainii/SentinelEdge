def explain_prediction(result: dict) -> str:
    try:
        risk = result.get("risk_level", "unknown")
        score = result.get("score", 0)
        ml_prob = result.get("ml_probability", 0)
        fuzzy_sim = result.get("fuzzy_is_similar", False)
        flags = result.get("flags", [])
        
        sentences = []
        sentences.append(f"This URL has been classified as {risk.upper()} with a threat score of {score}/100.")
        
        if flags:
            top_flags = [f["label"] for f in flags[:2]]
            if top_flags:
                sentences.append(f"It triggered indicators for {', '.join(top_flags)}.")
            
        if ml_prob > 70:
            sentences.append("Our AI strongly flagged this as a potential threat based on learned patterns.")
            
        if fuzzy_sim:
            sentences.append("It closely resembles a known phishing URL in our database.")
            
        if score < 30:
            sentences.append("No significant threats were found during our analysis.")
            
        if risk == "danger":
            sentences.append("We strongly recommend avoiding this URL.")
        elif risk == "suspicious":
            sentences.append("Proceed with caution and verify this URL independently.")
        else:
            sentences.append("This URL appears safe to visit.")
            
        return " ".join(sentences)
    except Exception:
        return "Explanation could not be generated."

def explain_features(features: dict) -> list:
    try:
        explanations = []
        
        if features.get("has_ip_address", 0) == 1:
            explanations.append("The URL uses a raw IP address instead of a domain name.")
        if features.get("is_http", 0) == 1:
            explanations.append("The connection is unencrypted (HTTP instead of HTTPS).")
        if features.get("has_suspicious_tld", 0) == 1:
            explanations.append("The domain uses a free, high-risk extension commonly used by attackers.")
        if features.get("brand_in_subdomain", 0) == 1:
            explanations.append("A well-known brand name appears in the subdomain of a different domain — a classic impersonation trick.")
        if features.get("num_hyphens", 0) >= 2:
            explanations.append("The domain contains multiple hyphens, a common pattern in phishing URLs.")
        if features.get("has_at_symbol", 0) == 1:
            explanations.append("The URL contains an @ symbol, which can be used to disguise the real destination.")
        if features.get("has_sensitive_keyword", 0) == 1:
            explanations.append("The URL path contains words like login, verify, or account — common in credential-harvesting pages.")
        if features.get("subdomain_count", 0) > 3:
            explanations.append("The URL has an unusual number of subdomains, possibly to appear legitimate while hiding the real domain.")
        if features.get("url_length", 0) > 75:
            explanations.append("The URL is unusually long, often used to hide the real destination.")
        if features.get("double_slash_redirect", 0) == 1:
            explanations.append("The URL path contains a double slash, which is often used for sneaky redirects.")
        if features.get("num_digits_in_domain", 0) > 3:
            explanations.append("The domain contains an unusual number of digits, often seen in randomly generated malicious links.")
            
        return explanations
    except Exception:
        return []
