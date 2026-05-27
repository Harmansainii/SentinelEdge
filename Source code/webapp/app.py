import streamlit as st
import pandas as pd
from urllib.parse import urlparse
from features import extract_features, heuristic_score
import database

st.set_page_config(
    page_title="SentinelEdge",
    page_icon="🛡️",
    layout="wide"
)

database.init_db()

st.title("🛡️ SentinelEdge")
st.subheader("Real-Time Phishing Threat Detection")
st.caption("Powered by heuristic analysis · Phase 1")

url_input = st.text_input("Paste any URL — e.g. https://www.google.com", placeholder="Paste any URL — e.g. https://www.google.com", label_visibility="collapsed")

if st.button("Analyse URL"):
    if url_input.startswith("chrome://") or url_input.startswith("about://"):
        st.warning("Cannot analyse browser internal pages")
    elif not (url_input.startswith("http://") or url_input.startswith("https://")):
        st.error("Please include http:// or https:// in the URL")
    else:
        with st.spinner("Analysing..."):
            try:
                features = extract_features(url_input)
                result = heuristic_score(features)
                
                parsed = urlparse(url_input)
                domain = parsed.hostname or ""
                
                database.save_scan(url_input, domain, result["score"], result["risk_level"], result["flags"])
                
                col1, col2, col3 = st.columns(3)
                
                with col1:
                    score = result["score"]
                    color = "green" if result["risk_level"] == "safe" else "orange" if result["risk_level"] == "suspicious" else "red"
                    
                    st.markdown(f"<h1 style='text-align: center; color: {color}; font-size: 72px; margin-bottom: 0;'>{score}</h1>", unsafe_allow_html=True)
                    
                    badge_html = f"""
                    <div style="text-align: center; margin-bottom: 20px;">
                        <span style="background-color: {color}; color: white; padding: 5px 15px; border-radius: 15px; font-weight: bold; text-transform: uppercase;">
                            {result['risk_level']}
                        </span>
                    </div>
                    """
                    st.markdown(badge_html, unsafe_allow_html=True)
                    
                    st.progress(score / 100)
                    
                with col2:
                    st.metric("URL Length", features["url_length"])
                    st.metric("Subdomain Count", features["subdomain_count"])
                    st.metric("Heuristic Score", score)
                    
                    st.write("Feature Breakdown")
                    df_features = pd.DataFrame(list(features.items()), columns=["Feature", "Value"])
                    st.dataframe(df_features, use_container_width=True, hide_index=True)
                    
                with col3:
                    st.write("### Threat Flags")
                    if not result["flags"]:
                        st.success("No threats detected ✓")
                    else:
                        for flag in result["flags"]:
                            msg = f"**{flag['label']}** (+{flag['points']} pts)\n\n{flag['detail']}"
                            if flag["severity"] == "high":
                                st.error(msg)
                            elif flag["severity"] == "medium":
                                st.warning(msg)
                            else:
                                st.info(msg)
                                
                with st.expander("View raw feature vector"):
                    st.json(features)
                    
            except Exception as e:
                st.error("Analysis failed: " + str(e))
