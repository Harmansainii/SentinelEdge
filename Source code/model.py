import joblib, json, numpy as np
import streamlit as st
from features import extract_features, heuristic_score
from fuzzy_matcher import match_url, get_fuzzy_contribution

FEATURE_ORDER = [
    "url_length", "hostname_length", "num_dots",
    "num_hyphens", "num_digits_in_domain",
    "has_ip_address", "has_suspicious_tld",
    "has_sensitive_keyword", "is_http",
    "http_with_keyword", "subdomain_count",
    "path_length", "has_at_symbol",
    "double_slash_redirect", "brand_in_subdomain"
]

@st.cache_resource
def load_model():
    return joblib.load("model.pkl")

def predict(url: str) -> dict:
    try:
        features = extract_features(url)

        model = load_model()
        arr = np.array(
            [[features[f] for f in FEATURE_ORDER]]
        )
        ml_prob = float(
            model.predict_proba(arr)[0][1]
        )

        h = heuristic_score(features)
        h_score = h["score"]

        fuzzy_result = match_url(url)
        fuzzy_pts = get_fuzzy_contribution(
            fuzzy_result
        )

        final = min(100, int(
            (ml_prob * 50) +
            (h_score * 0.30) +
            fuzzy_pts
        ))

        if final < 30:   risk = "safe"
        elif final < 60: risk = "suspicious"
        else:            risk = "danger"

        try:
            imp = json.load(
                open("feature_importance.json")
            )
            top5 = sorted(
                imp, key=imp.get, reverse=True
            )[:5]
        except:
            top5 = []

        return {
            "score": final,
            "risk_level": risk,
            "ml_probability": round(
                ml_prob * 100, 1
            ),
            "heuristic_score": h_score,
            "fuzzy_similarity": (
                fuzzy_result["max_similarity"]
            ),
            "fuzzy_matched_url": (
                fuzzy_result["matched_url"]
            ),
            "fuzzy_is_similar": (
                fuzzy_result["is_similar"]
            ),
            "features": features,
            "flags": h["flags"],
            "top_features": top5,
            "error": None
        }

    except FileNotFoundError:
        return {
            "score": 0, "risk_level": "unknown",
            "ml_probability": 0.0,
            "heuristic_score": 0,
            "fuzzy_similarity": 0,
            "fuzzy_matched_url": None,
            "fuzzy_is_similar": False,
            "features": {}, "flags": [],
            "top_features": [],
            "error": "model_not_found"
        }
    except Exception as e:
        return {
            "score": 0, "risk_level": "unknown",
            "ml_probability": 0.0,
            "heuristic_score": 0,
            "fuzzy_similarity": 0,
            "fuzzy_matched_url": None,
            "fuzzy_is_similar": False,
            "features": {}, "flags": [],
            "top_features": [],
            "error": str(e)
        }
