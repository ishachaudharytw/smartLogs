import os
import streamlit as st
from datetime import datetime
from dotenv import load_dotenv

from analyser.loader import load_log_lines
from analyser.parser import parse_line
from analyser.incident_detector import detect_incidents
from analyser.rca_agent import analyze_with_llm, mock_llm_call, build_rca_prompt
from analyser.knowledge_store import save_incident, find_similar_incident, load_incidents, search_incidents

load_dotenv()

st.set_page_config(
    page_title="SmartLogs",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 SmartLogs")
st.caption("AI-Powered Log Analysis & Root Cause Detection")

# Sidebar
with st.sidebar:
    st.header("⚙️ Settings")

    has_api_key = bool(os.getenv("ANTHROPIC_API_KEY"))
    if has_api_key:
        st.success("✅ API Key configured")
    else:
        st.warning("⚠️ No API key - using mock responses")
        st.caption("Add ANTHROPIC_API_KEY to .env")

    st.divider()

    st.header("📂 Log Source")
    log_source = st.radio(
        "Choose input method:",
        ["Sample logs", "Upload file", "Paste logs"]
    )

    st.divider()

    # Knowledge base stats
    incidents_db = load_incidents()
    st.metric("📚 Knowledge Base", f"{len(incidents_db)} incidents")

# Main content
tab1, tab2, tab3 = st.tabs(["🔍 Analyze", "📚 Knowledge Base", "📊 Dashboard"])

with tab1:
    st.header("Log Analysis")

    raw_lines = []

    if log_source == "Sample logs":
        if st.button("🚀 Analyze Sample Logs", type="primary"):
            raw_lines = load_log_lines("logs")

    elif log_source == "Upload file":
        uploaded_file = st.file_uploader("Upload log file", type=["log", "txt"])
        if uploaded_file and st.button("🚀 Analyze Uploaded File", type="primary"):
            content = uploaded_file.read().decode("utf-8")
            raw_lines = content.splitlines()

    elif log_source == "Paste logs":
        log_text = st.text_area("Paste your logs here:", height=200)
        if log_text and st.button("🚀 Analyze Pasted Logs", type="primary"):
            raw_lines = log_text.splitlines()

    if raw_lines:
        st.info(f"📂 Loaded {len(raw_lines)} log lines")

        # Parse and detect
        events = [parse_line(line) for line in raw_lines if line.strip()]
        incidents = detect_incidents(events)

        if not incidents:
            st.success("✅ No incidents detected!")
        else:
            st.warning(f"🚨 Detected {len(incidents)} incident(s)")

            for incident in incidents:
                severity_colors = {
                    "CRITICAL": "🔴",
                    "HIGH": "🟠",
                    "MEDIUM": "🟡",
                    "LOW": "🟢"
                }
                icon = severity_colors.get(incident.severity, "⚪")

                with st.expander(f"{icon} {incident.summary}", expanded=True):
                    col1, col2 = st.columns([2, 1])

                    with col1:
                        st.subheader("Log Events")
                        for e in incident.events[:10]:
                            level_color = "red" if e.level == "ERROR" else "orange" if e.level == "WARN" else "gray"
                            st.markdown(f":{level_color}[**{e.level}**] `{e.timestamp}` {e.message}")

                        if len(incident.events) > 10:
                            st.caption(f"... and {len(incident.events) - 10} more events")

                    with col2:
                        st.metric("Severity", incident.severity)
                        st.metric("Events", len(incident.events))

                    st.divider()

                    # Check knowledge base
                    past_incident = find_similar_incident(incident.summary, incident.events)

                    if past_incident:
                        st.success("✅ Found similar past incident!")
                        incident.root_cause = past_incident.get("root_cause")
                        incident.suggested_fix = past_incident.get("suggested_fix")
                        incident.category = past_incident.get("category")
                        source = "Knowledge Base"
                    else:
                        st.info("🤖 New incident - analyzing with AI...")

                        if has_api_key:
                            try:
                                with st.spinner("Analyzing..."):
                                    rca, category, severity_assessment = analyze_with_llm(incident)
                                incident.root_cause = rca.root_cause
                                incident.suggested_fix = rca.suggested_fix
                                incident.confidence = rca.confidence
                                incident.category = category
                                incident.severity_assessment = severity_assessment
                                source = "AI Analysis"
                            except Exception as e:
                                st.error(f"API Error: {e}")
                                rca = mock_llm_call(build_rca_prompt(incident))
                                incident.root_cause = rca.root_cause
                                incident.suggested_fix = rca.suggested_fix
                                source = "Mock (API failed)"
                        else:
                            rca = mock_llm_call(build_rca_prompt(incident))
                            incident.root_cause = rca.root_cause
                            incident.suggested_fix = rca.suggested_fix
                            source = "Mock"

                    # Display RCA
                    st.subheader("🔬 Root Cause Analysis")
                    st.caption(f"Source: {source}")

                    st.markdown(f"**Root Cause:** {incident.root_cause}")
                    st.markdown(f"**Suggested Fix:** {incident.suggested_fix}")

                    if incident.confidence:
                        st.progress(incident.confidence, text=f"Confidence: {incident.confidence:.0%}")

                    if incident.category:
                        st.markdown(f"**Category:** `{incident.category}`")

                    # Save to knowledge base
                    if st.button(f"💾 Save to Knowledge Base", key=f"save_{incident.id}"):
                        save_incident(incident)
                        st.success("Saved!")
                        st.rerun()

with tab2:
    st.header("📚 Knowledge Base")

    # Search
    search_query = st.text_input("🔍 Search incidents", placeholder="e.g., database connection timeout")

    if search_query:
        results = search_incidents(search_query, top_k=10)
        st.caption(f"Found {len(results)} results")

        for incident, score in results:
            with st.expander(f"{incident.get('summary')} (score: {score:.2f})"):
                st.markdown(f"**Root Cause:** {incident.get('root_cause', 'N/A')}")
                st.markdown(f"**Fix:** {incident.get('suggested_fix', 'N/A')}")
                if incident.get('category'):
                    st.markdown(f"**Category:** `{incident.get('category')}`")
    else:
        # Show all incidents
        incidents_db = load_incidents()

        if not incidents_db:
            st.info("No incidents in knowledge base yet. Analyze some logs first!")
        else:
            for incident in reversed(incidents_db[-20:]):  # Show last 20
                with st.expander(f"{incident.get('summary')}"):
                    st.markdown(f"**Severity:** {incident.get('severity')}")
                    st.markdown(f"**Root Cause:** {incident.get('root_cause', 'N/A')}")
                    st.markdown(f"**Fix:** {incident.get('suggested_fix', 'N/A')}")
                    if incident.get('category'):
                        st.markdown(f"**Category:** `{incident.get('category')}`")

                    st.caption(f"ID: {incident.get('id')}")

with tab3:
    st.header("📊 Dashboard")

    incidents_db = load_incidents()

    if not incidents_db:
        st.info("No data yet. Analyze some logs first!")
    else:
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total Incidents", len(incidents_db))

        with col2:
            critical_high = sum(1 for i in incidents_db if i.get('severity') in ['CRITICAL', 'HIGH'])
            st.metric("Critical/High", critical_high)

        with col3:
            categories = [i.get('category') for i in incidents_db if i.get('category')]
            unique_cats = len(set(categories))
            st.metric("Categories", unique_cats)

        with col4:
            confidences = [i.get('confidence') for i in incidents_db if i.get('confidence')]
            avg_conf = sum(confidences) / len(confidences) if confidences else 0
            st.metric("Avg Confidence", f"{avg_conf:.0%}")

        st.divider()

        # Severity distribution
        col1, col2 = st.columns(2)

        with col1:
            st.subheader("Severity Distribution")
            severity_counts = {}
            for inc in incidents_db:
                sev = inc.get('severity', 'UNKNOWN')
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            import plotly.express as px
            fig = px.pie(
                values=list(severity_counts.values()),
                names=list(severity_counts.keys()),
                color=list(severity_counts.keys()),
                color_discrete_map={
                    'CRITICAL': '#ef4444',
                    'HIGH': '#f97316',
                    'MEDIUM': '#eab308',
                    'LOW': '#22c55e'
                }
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            st.subheader("Category Distribution")
            category_counts = {}
            for inc in incidents_db:
                cat = inc.get('category') or 'uncategorized'
                category_counts[cat] = category_counts.get(cat, 0) + 1

            fig = px.bar(
                x=list(category_counts.keys()),
                y=list(category_counts.values()),
                labels={'x': 'Category', 'y': 'Count'}
            )
            st.plotly_chart(fig, use_container_width=True)

# Footer
st.divider()
st.caption("SmartLogs - Built for Hackathon 2026")
