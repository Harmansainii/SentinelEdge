import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import json
import re
from features import extract_features, heuristic_score
from model import predict
from checks import check_ssl, check_whois, get_risk_flags
from database import init_db, save_scan, get_recent_scans, get_stats, get_all_scans, update_alert_status
from explainer import explain_prediction, explain_features
from soc_engine import get_all_soc_alerts, get_soc_stats, get_priority

st.set_page_config(
    page_title="SentinelEdge",
    page_icon="🛡️",
    layout="wide"
)

init_db()

def get_hostname(url):
    try:
        url_no_scheme = re.sub(r"^https?://", "", url)
        hostname = url_no_scheme.split("/")[0].split("?")[0]
        return hostname
    except Exception:
        return ""

def get_domain(hostname):
    try:
        parts = hostname.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return hostname
    except Exception:
        return ""

COLOURS = {
    "safe": {
        "score": "#3B6D11",
        "bar": "#639922",
        "bg": "#EAF3DE",
        "border": "#97C459"
    },
    "suspicious": {
        "score": "#854F0B",
        "bar": "#EF9F27",
        "bg": "#FAEEDA",
        "border": "#FAC775"
    },
    "danger": {
        "score": "#A32D2D",
        "bar": "#E24B4A",
        "bg": "#FCEBEB",
        "border": "#F09595"
    },
    "unknown": {
        "score": "#5F5E5A",
        "bar": "#888780",
        "bg": "#F1EFE8",
        "border": "#B4B2A9"
    }
}

tabs = st.tabs([
    "🔍 URL Scanner",
    "📦 Bulk Scanner",
    "📊 Dashboard",
    "🚨 SOC Alerts"
])

# --- TAB 1 ---
with tabs[0]:
    st.title("🛡️ SentinelEdge")
    st.caption("Real-Time Phishing Threat Detection · 3-Layer AI Analysis")
    
    url = st.text_input("Enter URL to analyse", placeholder="https://www.example.com")
    analyse_btn = st.button("🔍 Analyse URL")
    
    if analyse_btn:
        if not url:
            st.info("Enter a URL above")
        elif url.startswith("chrome://") or url.startswith("about://"):
            st.warning("Cannot analyse browser pages")
        elif not (url.startswith("http://") or url.startswith("https://")):
            st.error("Please include http:// or https://")
        else:
            col_spinner = st.empty()
            with col_spinner:
                with st.spinner("Running 3-layer analysis..."):
                    result = predict(url)
                    
                    if result.get("error") == "model_not_found":
                        st.warning("⚠️ ML model not found. Run: python train_model.py first. Showing heuristic analysis only.")
                        features = extract_features(url)
                        h = heuristic_score(features)
                        result["score"] = h["score"]
                        result["risk_level"] = h["risk_level"]
                        result["flags"] = h["flags"]
                        
                    hostname = get_hostname(url)
                    domain = get_domain(hostname)
                    
                    ssl_r = check_ssl(hostname)
                    whois_r = check_whois(domain)
                    live_flags = get_risk_flags(ssl_r, whois_r)
                    all_flags = result["flags"] + live_flags
                    
                    explanation = explain_prediction(result)
                    plain_flags = explain_features(result["features"])
                    
                    save_scan(
                        url=url,
                        domain=domain,
                        risk_score=result["score"],
                        risk_level=result["risk_level"],
                        ml_prediction=result["ml_probability"],
                        fuzzy_similarity=result["fuzzy_similarity"],
                        flags=all_flags
                    )
            
            col_spinner.empty()
            
            risk = result["risk_level"]
            c = COLOURS.get(risk, COLOURS["unknown"])
            
            st.markdown(
                f"""<div style="background:{c['bg']}; border:1px solid {c['border']}; border-radius:12px; padding:1.5rem; margin-bottom:1rem;">
                <div style="font-size:48px;font-weight:500; color:{c['score']};">{result['score']}</div>
                <div style="font-size:18px;font-weight:500; color:{c['score']};text-transform:uppercase;">{risk}</div></div>""",
                unsafe_allow_html=True
            )
            st.progress(result["score"] / 100)
            
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.subheader("AI Analysis")
                st.metric("ML Probability", f"{result['ml_probability']}%")
                st.metric("Heuristic Score", result["heuristic_score"])
                st.metric("Fuzzy Similarity", f"{result['fuzzy_similarity']}%")
                if result["fuzzy_is_similar"]:
                    st.warning(f"⚠️ {result['fuzzy_similarity']}% similar to known phishing URL")
                    with st.expander("Matched URL"):
                        st.code(result["fuzzy_matched_url"])
                        
            with col2:
                st.subheader("Feature Importance")
                if result["top_features"]:
                    try:
                        with open("feature_importance.json", "r") as f:
                            imp = json.load(f)
                        top_data = {f: imp[f] for f in result["top_features"] if f in imp}
                        st.bar_chart(pd.Series(top_data))
                    except:
                        st.write(result["top_features"])
                
                st.subheader("Plain English")
                for s in plain_flags[:5]:
                    st.caption(f"• {s}")
                    
            with col3:
                st.subheader("Live Checks")
                if ssl_r["valid"]:
                    st.success(f"✅ SSL Valid · {ssl_r['issuer']}")
                    st.caption(f"Expires: {ssl_r['expiry_date']} ({ssl_r['days_until_expiry']} days)")
                else:
                    st.error(f"❌ SSL Invalid: {ssl_r['error']}")
                    
                if whois_r["registered"]:
                    st.info(f"🌐 Domain age: {whois_r['age_days']} days")
                    st.caption(f"Registrar: {whois_r['registrar']}")
                else:
                    st.warning("⚠️ No WHOIS data found")
                    
            st.divider()
            st.subheader("Threat Flags")
            if not all_flags:
                st.success("✅ No threat indicators detected")
            else:
                for flag in all_flags:
                    sev = flag.get("severity", "low")
                    label = flag.get("label", "")
                    detail = flag.get("detail", "")
                    pts = flag.get("points", "")
                    pts_str = f" (+{pts})" if pts else ""
                    msg = f"**{label}**{pts_str}: {detail}"
                    if sev == "high":
                        st.error(f"🔴 {msg}")
                    elif sev == "medium":
                        st.warning(f"🟡 {msg}")
                    else:
                        st.info(f"🔵 {msg}")
                        
            st.divider()
            st.subheader("AI Explanation")
            st.write(explanation)
            
            with st.expander("🔬 Raw feature vector"):
                st.json(result["features"])

# --- TAB 2 ---
with tabs[1]:
    st.title("📦 Bulk URL Scanner")
    st.caption("Paste up to 10 URLs, one per line")
    
    urls_input = st.text_area(
        "URLs to scan (one per line)",
        height=200,
        placeholder="https://www.google.com\nhttp://paypal.com.secure-login.tk/verify\nhttps://www.github.com"
    )
    
    scan_btn = st.button("🚀 Scan All URLs")
    
    if scan_btn and urls_input:
        urls = [u.strip() for u in urls_input.split("\n") if u.strip()]
        if len(urls) > 10:
            st.warning("Max 10 URLs allowed. Scanning first 10.")
            urls = urls[:10]
            
        if not urls:
            st.info("No valid URLs to scan.")
        else:
            danger_count = suspicious_count = safe_count = 0
            results_list = []
            progress = st.progress(0)
            status = st.empty()
            
            for i, u in enumerate(urls):
                status.text(f"Scanning {i+1}/{len(urls)}...")
                progress.progress((i+1)/len(urls))
                
                if not (u.startswith("http://") or u.startswith("https://")):
                    res = {"score": 0, "risk_level": "unknown", "ml_probability": 0, "heuristic_score": 0, "fuzzy_similarity": 0, "flags": [], "error": "Invalid protocol"}
                    exp = "Invalid URL protocol."
                else:
                    res = predict(u)
                    exp = explain_prediction(res)
                    hostname = get_hostname(u)
                    domain = get_domain(hostname)
                    save_scan(
                        url=u,
                        domain=domain,
                        risk_score=res.get("score", 0),
                        risk_level=res.get("risk_level", "unknown"),
                        ml_prediction=res.get("ml_probability", 0.0),
                        fuzzy_similarity=res.get("fuzzy_similarity", 0),
                        flags=res.get("flags", [])
                    )
                    
                risk = res.get("risk_level", "unknown")
                if risk == "danger":
                    danger_count += 1
                elif risk == "suspicious":
                    suspicious_count += 1
                elif risk == "safe":
                    safe_count += 1
                    
                results_list.append((u, res, exp))
                
            progress.empty()
            status.empty()
            
            mc1, mc2, mc3, mc4 = st.columns(4)
            mc1.metric("Total", len(urls))
            mc2.metric("Danger", danger_count)
            mc3.metric("Suspicious", suspicious_count)
            mc4.metric("Safe", safe_count)
            
            st.divider()
            
            for u, res, exp in results_list:
                risk = res.get("risk_level", "unknown")
                emoji = "🔴" if risk == "danger" else "🟡" if risk == "suspicious" else "🟢"                
                with st.expander(f"{emoji} {u[:60]}{'...' if len(u)>60 else ''} — Score: {score} | {risk.upper()}"):
                    col_a, col_b = st.columns(2)
                    with col_a:
                        st.metric("Final Score", score)
                        st.metric("ML Probability", f"{res.get('ml_probability', 0)}%")
                    with col_b:
                        st.metric("Heuristic Score", res.get("heuristic_score", 0))
                        st.metric("Fuzzy Similarity", f"{res.get('fuzzy_similarity', 0)}%")
                        
                    st.write(exp)
                    flags = res.get("flags", [])
                    if flags:
                        for flag in flags[:3]:
                            st.caption(f"• {flag.get('label', '')}: {flag.get('detail', '')}")

# --- TAB 3 ---
with tabs[2]:
    st.title("📊 Threat Dashboard")
    st.caption("Live scan analytics")
    
    if st.button("🔄 Refresh"):
        st.rerun()
        
    stats = get_stats()
    
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Scanned", stats["total"])
    c2.metric("Danger", stats["danger_count"])
    c3.metric("Suspicious", stats["suspicious_count"])
    c4.metric("Safe", stats["safe_count"])
    
    col_chart1, col_chart2 = st.columns(2)
    
    with col_chart1:
        if stats["total"] == 0:
            st.info("No scans yet")
        else:
            fig = go.Figure(go.Pie(
                labels=["Danger", "Suspicious", "Safe"],
                values=[stats["danger_count"], stats["suspicious_count"], stats["safe_count"]],
                marker=dict(colors=["#E24B4A", "#EF9F27", "#639922"])
            ))
            fig.update_layout(title="Scan breakdown")
            st.plotly_chart(fig, use_container_width=True)
            
    with col_chart2:
        if not stats["scans_by_hour"]:
            st.info("Scan some URLs first")
        else:
            x_vals = list(stats["scans_by_hour"].keys())
            y_vals = list(stats["scans_by_hour"].values())
            fig2 = go.Figure(go.Bar(
                x=x_vals, y=y_vals, marker_color="#534AB7"
            ))
            fig2.update_layout(title="Scans per hour (last 24hrs)")
            st.plotly_chart(fig2, use_container_width=True)
            
    st.subheader("Recent scans")
    scans = get_recent_scans(20)
    if not scans:
        st.info("No scans yet")
    else:
        df_scans = pd.DataFrame(scans)
        df_scans["url"] = df_scans["url"].apply(lambda x: x[:45] + "..." if len(x) > 45 else x)
        df_display = df_scans[["url", "risk_score", "risk_level", "domain", "timestamp"]].copy()
        df_display.columns = ["URL", "Score", "Risk Level", "Domain", "Timestamp"]
        
        def highlight_risk(val):
            if val == "danger":
                return "background-color: #FCEBEB"
            elif val == "suspicious":
                return "background-color: #FAEEDA"
            elif val == "safe":
                return "background-color: #EAF3DE"
            return ""
            
        styled_df = df_display.style.map(highlight_risk, subset=["Risk Level"])
        st.dataframe(styled_df, use_container_width=True)
        
    st.subheader("Model feature importance")
    try:
        with open("feature_importance.json", "r") as f:
            imp = json.load(f)
        top10 = dict(list(imp.items())[:10])
        fig3 = go.Figure(go.Bar(
            x=list(top10.values()),
            y=list(top10.keys()),
            orientation='h',
            marker_color="#1D9E75"
        ))
        fig3.update_layout(yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig3, use_container_width=True)
    except Exception:
        st.info("Run train_model.py to see feature importance")

# --- TAB 4 ---
with tabs[3]:
    st.title("🚨 SOC Alert Prioritization")
    st.caption("AI-ranked security alerts · All historical scans sorted by threat priority")
    
    col_refresh, col_filter = st.columns([1, 3])
    with col_refresh:
        if st.button("🔄 Refresh Alerts"):
            st.rerun()
            
    alerts = get_all_soc_alerts()
    stats_soc = get_soc_stats(alerts)
    
    with col_filter:
        filter_cols = st.columns(3)
        with filter_cols[0]:
            priority_filter = st.selectbox("Filter by priority", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with filter_cols[1]:
            category_filter = st.selectbox("Filter by category", ["All", "Credential Harvesting", "Brand Impersonation", "Malware Distribution", "Phishing Infrastructure", "Domain Spoofing", "Suspicious Redirect", "Unknown Threat"])
        with filter_cols[2]:
            status_filter = st.selectbox("Filter by status", ["All", "open", "investigating", "resolved"])
            
    filtered = alerts
    if priority_filter != "All":
        filtered = [a for a in filtered if a["priority"]["level"] == priority_filter]
    if category_filter != "All":
        filtered = [a for a in filtered if a["category"] == category_filter]
    if status_filter != "All":
        filtered = [a for a in filtered if a["status"] == status_filter]
        
    st.divider()
    stat_cols = st.columns(6)
    with stat_cols[0]:
        st.metric("Total Alerts", stats_soc["total"])
    with stat_cols[1]:
        st.metric("🔴 Critical", stats_soc["critical"])
    with stat_cols[2]:
        st.metric("🟠 High", stats_soc["high"])
    with stat_cols[3]:
        st.metric("🟡 Medium", stats_soc["medium"])
    with stat_cols[4]:
        st.metric("🟢 Low", stats_soc["low"])
    with stat_cols[5]:
        st.metric("Open", stats_soc["open"])
        
    st.divider()
    chart_cols = st.columns(2)
    
    with chart_cols[0]:
        st.subheader("Priority distribution")
        if alerts:
            fig = go.Figure(go.Bar(
                x=["CRITICAL","HIGH","MEDIUM","LOW"],
                y=[stats_soc["critical"], stats_soc["high"], stats_soc["medium"], stats_soc["low"]],
                marker_color=["#A32D2D","#D85A30","#BA7517","#3B6D11"]
            ))
            fig.update_layout(showlegend=False, height=250, margin=dict(t=10,b=10,l=10,r=10))
            st.plotly_chart(fig, use_container_width=True)
            
    with chart_cols[1]:
        st.subheader("Alert status breakdown")
        if alerts:
            fig2 = go.Figure(go.Pie(
                labels=["Open","Investigating","Resolved"],
                values=[stats_soc["open"], stats_soc["investigating"], stats_soc["resolved"]],
                marker_colors=["#E24B4A","#EF9F27","#639922"]
            ))
            fig2.update_layout(height=250, margin=dict(t=10,b=10,l=10,r=10))
            st.plotly_chart(fig2, use_container_width=True)
            
    st.divider()
    st.subheader(f"Alert Queue ({len(filtered)} alerts)")
    
    if not alerts:
        st.info("No alerts yet. Scan some URLs in the URL Scanner or Bulk Scanner tab first.")
    elif not filtered:
        st.warning("No alerts match current filters.")
        
    for alert in filtered:
        priority = alert["priority"]
        p_level = priority["level"]
        p_colour = priority["colour"]
        p_emoji = priority["emoji"]
        status = alert["status"]
        
        status_bg = "#FCEBEB" if status == "open" else "#FAEEDA" if status == "investigating" else "#EAF3DE"
        status_text = "#A32D2D" if status == "open" else "#854F0B" if status == "investigating" else "#3B6D11"
        
        expander_label = f"{p_emoji} [{p_level}] {alert['url'][:55]}... — Score: {alert['risk_score']} | {alert['category']} | {status.upper()}"
        
        with st.expander(expander_label):
            top_row = st.columns([2, 1, 1, 1])
            
            with top_row[0]:
                st.markdown(f"**URL:** `{alert['url']}`")
                st.markdown(f"**Domain:** {alert['domain']}")
                st.markdown(f"**Detected:** {alert['timestamp']}")
                st.markdown(f"**Category:** **{alert['category']}**")
                
            with top_row[1]:
                st.metric("Risk Score", alert["risk_score"])
                st.metric("Priority Score", alert["priority_score"])
                
            with top_row[2]:
                st.metric("ML Probability", f"{alert['ml_prediction']}%")
                st.metric("Fuzzy Match", f"{alert['fuzzy_similarity']}%")
                
            with top_row[3]:
                st.markdown("**Response SLA:**")
                st.info(priority["sla"])
                
            st.divider()
            
            action_col, status_col = st.columns([3,1])
            with action_col:
                st.markdown("**Recommended Action:**")
                if p_level == "CRITICAL":
                    st.error(priority["action"])
                elif p_level == "HIGH":
                    st.warning(priority["action"])
                else:
                    st.info(priority["action"])
                    
                if alert["flags"]:
                    st.markdown("**Triggered flags:**")
                    for flag in alert["flags"][:4]:
                        sev = flag.get("severity","low")
                        lbl = flag.get("label","")
                        det = flag.get("detail","")
                        if sev == "high":
                            st.caption(f"🔴 {lbl}: {det}")
                        elif sev == "medium":
                            st.caption(f"🟡 {lbl}: {det}")
                        else:
                            st.caption(f"🔵 {lbl}: {det}")
                            
            with status_col:
                st.markdown("**Update status:**")
                status_opts = ["open","investigating","resolved"]
                idx = status_opts.index(alert["status"]) if alert["status"] in status_opts else 0
                new_status = st.selectbox(
                    "Status",
                    status_opts,
                    index=idx,
                    key=f"status_{alert['id']}"
                )
                if st.button("Update", key=f"update_{alert['id']}"):
                    update_alert_status(alert["id"], new_status)
                    st.success("Status updated!")
                    st.rerun()
                    
                st.markdown("**Current:**")
                st.markdown(f"`{alert['status'].upper()}`")
                
    st.divider()
    st.subheader("Export")
    if filtered:
        df_export = pd.DataFrame([{
            "ID": a["id"], "URL": a["url"], "Domain": a["domain"], "Risk Score": a["risk_score"], 
            "Priority": a["priority"]["level"], "Category": a["category"], "ML Probability": a["ml_prediction"], 
            "Fuzzy Similarity": a["fuzzy_similarity"], "Status": a["status"], "Timestamp": a["timestamp"], 
            "Recommended Action": a["priority"]["action"], "SLA": a["priority"]["sla"]
        } for a in filtered])
        
        st.download_button(
            label="📥 Download SOC Report (CSV)",
            data=df_export.to_csv(index=False),
            file_name="sentineledge_soc_report.csv",
            mime="text/csv"
        )


