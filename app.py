"""
FinSpark'26 — PS2: AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour
===============================================================================================
Main Dashboard Application (Streamlit)

Presented by: Bank of Maharashtra | IBA | Department of Financial Services | COEP Pune

This dashboard demonstrates real-time correlation between:
  1. Cybersecurity telemetry (firewall logs, IDS alerts, endpoint data, authentication events)
  2. Transactional behaviour (NEFT/RTGS/IMPS/UPI transactions, account activity)

Key Features:
  • Multi-dimensional correlation engine (temporal, entity, behavioural, semantic)
  • Attack chain visualization (credential compromise, insider threat, DDoS distraction, HNDL)
  • Quantum risk monitoring (HNDL detection, PQC readiness assessment)
  • Explainable AI (every alert has human-readable reasoning + recommended actions)
  • False positive reduction through intelligent correlation
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime, timedelta
import warnings
warnings.filterwarnings('ignore')

# Import our modules
from data_generator import generate_full_dataset
from correlation_engine import CorrelationEngine
from quantum_risk import QuantumRiskMonitor
from explainability import ExplainableAI

# ─── Page Configuration ─────────────────────────────────────────────────────────

st.set_page_config(
    page_title="FinSpark'26 | AI Correlation Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─── Custom Styling ─────────────────────────────────────────────────────────────

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

    .main-header {
        background: linear-gradient(135deg, #0a1628 0%, #1a2744 50%, #0d2137 100%);
        padding: 2rem;
        border-radius: 15px;
        margin-bottom: 1.5rem;
        border: 1px solid rgba(100, 200, 255, 0.2);
        box-shadow: 0 4px 30px rgba(0, 100, 200, 0.15);
    }

    .main-header h1 {
        color: #e0f0ff;
        font-size: 1.8rem;
        margin: 0;
        font-weight: 700;
    }

    .main-header p {
        color: #8cb4d8;
        font-size: 0.95rem;
        margin: 0.5rem 0 0 0;
    }

    .metric-card {
        background: linear-gradient(135deg, #0f1d30 0%, #162640 100%);
        padding: 1.2rem;
        border-radius: 12px;
        border: 1px solid rgba(100, 200, 255, 0.15);
        text-align: center;
        transition: all 0.3s ease;
    }

    .metric-card:hover {
        border-color: rgba(100, 200, 255, 0.4);
        box-shadow: 0 4px 20px rgba(0, 100, 200, 0.2);
    }

    .metric-value {
        font-size: 2rem;
        font-weight: 700;
        color: #4fc3f7;
        margin: 0.3rem 0;
    }

    .metric-label {
        font-size: 0.8rem;
        color: #8cb4d8;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    .alert-critical {
        background: linear-gradient(135deg, #2d0a0a 0%, #3d1515 100%);
        border-left: 4px solid #ff4444;
        padding: 1rem 1.2rem;
        border-radius: 8px;
        margin: 0.5rem 0;
    }

    .alert-high {
        background: linear-gradient(135deg, #2d1a0a 0%, #3d2515 100%);
        border-left: 4px solid #ff8800;
        padding: 1rem 1.2rem;
        border-radius: 8px;
        margin: 0.5rem 0;
    }

    .attack-chain-card {
        background: linear-gradient(135deg, #0a1628 0%, #162640 100%);
        border: 1px solid rgba(100, 200, 255, 0.2);
        border-radius: 12px;
        padding: 1.5rem;
        margin: 1rem 0;
    }

    .quantum-meter {
        text-align: center;
        padding: 1.5rem;
        background: linear-gradient(135deg, #1a0a2e 0%, #2d1545 100%);
        border-radius: 12px;
        border: 1px solid rgba(180, 100, 255, 0.3);
    }

    .phase-timeline {
        display: flex;
        align-items: center;
        padding: 0.5rem 0;
        border-bottom: 1px solid rgba(100, 200, 255, 0.1);
    }

    .phase-icon {
        font-size: 1.5rem;
        margin-right: 1rem;
        min-width: 2rem;
    }

    .severity-critical { color: #ff4444; font-weight: 700; }
    .severity-high { color: #ff8800; font-weight: 600; }
    .severity-medium { color: #ffcc00; font-weight: 500; }
    .severity-low { color: #44bb44; }

    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }

    .stTabs [data-baseweb="tab"] {
        background-color: rgba(15, 29, 48, 0.8);
        border-radius: 8px 8px 0 0;
        padding: 10px 20px;
        color: #8cb4d8;
    }

    .stTabs [aria-selected="true"] {
        background-color: rgba(79, 195, 247, 0.2) !important;
        color: #4fc3f7 !important;
        border-bottom: 2px solid #4fc3f7;
    }
</style>
""", unsafe_allow_html=True)


# ─── Data Loading (Cached) ──────────────────────────────────────────────────────

@st.cache_resource
def load_data():
    """Load and process all data."""
    with st.spinner("🔄 Initializing Correlation Engine..."):
        cyber_df, txn_df = generate_full_dataset()

    with st.spinner("🔗 Running Multi-Dimensional Correlation..."):
        engine = CorrelationEngine(cyber_df, txn_df)
        correlation_results = engine.run_full_correlation()

    with st.spinner("⚛️ Assessing Quantum Risk..."):
        quantum_monitor = QuantumRiskMonitor(cyber_df)
        quantum_report = quantum_monitor.generate_quantum_report()

    with st.spinner("🧠 Generating Explanations..."):
        xai = ExplainableAI()

        # Generate explanations for entity correlations
        for entity_corr in correlation_results["entity_correlations"]:
            xai.explain_alert(entity_corr, "entity")

        # Generate explanations for attack chains
        chain_explanations = []
        for chain in correlation_results["attack_chains"]:
            chain_explanations.append(xai.explain_attack_chain(chain))

    return cyber_df, txn_df, correlation_results, quantum_report, xai, chain_explanations


# ─── Load Data ──────────────────────────────────────────────────────────────────

cyber_df, txn_df, correlation_results, quantum_report, xai, chain_explanations = load_data()

# ─── Header ─────────────────────────────────────────────────────────────────────

st.markdown("""
<div class="main-header">
    <h1>🛡️ FinSpark'26 — AI-Driven Cybersecurity & Transaction Correlation Engine</h1>
    <p>Problem Statement 2 | Bank of Maharashtra | National-Level Cybersecurity Innovation Challenge</p>
</div>
""", unsafe_allow_html=True)

# ─── Sidebar ────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.image("https://www.finsparkhackathon.com/landing/finspark/logo-bom.png", width=150)
    st.markdown("---")

    st.markdown("### 🎯 System Status")
    st.success("✅ Correlation Engine: ACTIVE")
    st.success("✅ Threat Detection: ACTIVE")
    st.success("✅ Quantum Monitor: ACTIVE")
    st.success("✅ Explainable AI: ACTIVE")

    st.markdown("---")
    st.markdown("### 📊 Data Summary")
    st.metric("Cyber Events", f"{len(cyber_df):,}")
    st.metric("Transactions", f"{len(txn_df):,}")
    st.metric("Attack Scenarios", correlation_results["summary"]["attack_chains_detected"])
    st.metric("Fraud Detected", f"₹{correlation_results['summary']['total_fraud_detected']:,.0f}")

    st.markdown("---")
    st.markdown("### ⚙️ Configuration")
    correlation_window = st.slider("Correlation Time Window (min)", 15, 120, 60)
    severity_filter = st.multiselect(
        "Severity Filter",
        ["critical", "high", "medium", "low", "info"],
        default=["critical", "high", "medium"]
    )

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 1: COMMAND CENTER (Overview Dashboard)
# ═══════════════════════════════════════════════════════════════════════════════

st.markdown("## 🎯 Real-Time Command Center")

# ─── Key Metrics Row ───────────────────────────────────────────────────────────

col1, col2, col3, col4, col5, col6 = st.columns(6)

with col1:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Threats Detected</div>
        <div class="metric-value">{correlation_results['summary']['attack_chains_detected']}</div>
        <div class="metric-label">Attack Chains</div>
    </div>
    """, unsafe_allow_html=True)

with col2:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Critical Alerts</div>
        <div class="metric-value" style="color: #ff4444;">{correlation_results['summary']['critical_chains']}</div>
        <div class="metric-label">Immediate Action</div>
    </div>
    """, unsafe_allow_html=True)

with col3:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Fraud Prevented</div>
        <div class="metric-value">₹{correlation_results['summary']['total_fraud_detected']/100000:.1f}L</div>
        <div class="metric-label">Total Value</div>
    </div>
    """, unsafe_allow_html=True)

with col4:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Quantum Risk</div>
        <div class="metric-value" style="color: #bb86fc;">{quantum_report['risk_score']}/100</div>
        <div class="metric-label">{quantum_report['risk_level']}</div>
    </div>
    """, unsafe_allow_html=True)

with col5:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">False Positive Reduction</div>
        <div class="metric-value" style="color: #44bb44;">{correlation_results['summary']['false_positive_reduction']}</div>
        <div class="metric-label">vs Traditional SIEM</div>
    </div>
    """, unsafe_allow_html=True)

with col6:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Correlated Alerts</div>
        <div class="metric-value">{correlation_results['summary']['total_correlated_alerts']}</div>
        <div class="metric-label">Multi-Domain</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("---")

# ─── Charts Row ────────────────────────────────────────────────────────────────

col_left, col_right = st.columns([2, 1])

with col_left:
    st.markdown("### 📈 Cybersecurity Events Timeline")

    # Timeline chart
    cyber_df_plot = cyber_df.copy()
    cyber_df_plot["hour"] = cyber_df_plot["timestamp"].dt.strftime("%H:%M")
    severity_counts = cyber_df_plot.groupby(["hour", "severity"]).size().reset_index(name="count")

    severity_order = ["critical", "high", "medium", "low", "info"]
    color_map = {"critical": "#ff4444", "high": "#ff8800", "medium": "#ffcc00", "low": "#44bb44", "info": "#4fc3f7"}

    fig_timeline = px.area(
        severity_counts,
        x="hour",
        y="count",
        color="severity",
        color_discrete_map=color_map,
        category_orders={"severity": severity_order},
        title="Security Events by Severity Over Time"
    )
    fig_timeline.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#8cb4d8",
        height=350,
        margin=dict(l=20, r=20, t=40, b=20)
    )
    st.plotly_chart(fig_timeline, use_container_width=True)

with col_right:
    st.markdown("### 🎯 Threat Distribution")

    # Severity pie chart
    severity_dist = cyber_df["severity"].value_counts().reset_index()
    severity_dist.columns = ["Severity", "Count"]

    fig_pie = px.pie(
        severity_dist,
        values="Count",
        names="Severity",
        color="Severity",
        color_discrete_map=color_map,
        hole=0.5
    )
    fig_pie.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#8cb4d8",
        height=350,
        margin=dict(l=20, r=20, t=40, b=20)
    )
    st.plotly_chart(fig_pie, use_container_width=True)

# ─── Attack Chains Overview ────────────────────────────────────────────────────

st.markdown("---")
st.markdown("### 🚨 Detected Attack Chains (Multi-Step Correlations)")
st.markdown("*Our engine correlates cybersecurity events with transactional behaviour to detect complete attack chains — something traditional siloed systems cannot do.*")

chains = correlation_results["attack_chains"]

for i, chain in enumerate(chains):
    severity_color = {
        "CRITICAL": "#ff4444",
        "HIGH": "#ff8800",
        "MEDIUM": "#ffcc00",
        "LOW": "#44bb44"
    }.get(chain["severity"], "#4fc3f7")

    with st.expander(
        f"🔴 {chain['scenario_display']}  |  Severity: {chain['severity']}  |  "
        f"Duration: {chain['duration_minutes']:.0f} min  |  "
        f"Fraud: ₹{chain['total_fraud_amount']:,.0f}",
        expanded=(i == 0)
    ):
        col_a, col_b = st.columns([1.5, 1])

        with col_a:
            st.markdown(f"**{chain['description']}**")

            st.markdown("#### Attack Timeline")
            for phase in chain["attack_phases"]:
                st.markdown(f"##### {phase['icon']} Phase {phase['phase']}: {phase['name']}")
                st.markdown(f"*{phase['description']}*")

        with col_b:
            st.markdown("#### 📊 Chain Statistics")
            st.metric("Cyber Events", chain["cyber_events"])
            st.metric("Fraudulent Transactions", chain["transactions"])
            st.metric("Total Fraud Amount", f"₹{chain['total_fraud_amount']:,.0f}")
            st.metric("Duration", f"{chain['duration_minutes']:.0f} minutes")
            st.metric("Users Involved", len(chain["users_involved"]))

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 2: CORRELATION ENGINE DEEP DIVE
# ═══════════════════════════════════════════════════════════════════════════════

st.markdown("---")
st.markdown("## 🔗 Correlation Engine — Deep Dive")
st.markdown("*Multi-dimensional analysis linking cybersecurity telemetry with transactional behaviour across 4 correlation dimensions.*")

col_dim1, col_dim2 = st.columns(2)

with col_dim1:
    st.markdown("### 📍 Entity Correlation")
    st.markdown("*Same user appearing in both high-severity cyber events AND suspicious transactions*")

    entity_corrs = correlation_results["entity_correlations"]
    if entity_corrs:
        entity_df = pd.DataFrame(entity_corrs)

        # Entity risk scatter plot
        fig_entity = px.scatter(
            entity_df,
            x="high_severity_cyber_events",
            y="total_transaction_amount",
            size="risk_score",
            color="risk_score",
            hover_data=["user", "cyber_event_types"],
            color_continuous_scale=["#44bb44", "#ffcc00", "#ff8800", "#ff4444"],
            title="Entity Risk: Cyber Events vs Transaction Amount"
        )
        fig_entity.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#8cb4d8",
            height=350
        )
        fig_entity.update_xaxes(title_text="High Severity Cyber Events")
        fig_entity.update_yaxes(title_text="Total Transaction Amount (₹)")
        st.plotly_chart(fig_entity, use_container_width=True)

        # Table of entities
        st.dataframe(
            entity_df[["user", "high_severity_cyber_events", "total_transaction_amount", "risk_score"]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No entity correlations detected.")

with col_dim2:
    st.markdown("### 📊 Behavioural Anomaly Detection")
    st.markdown("*Users whose behaviour deviates significantly from their established baseline*")

    behavioural = correlation_results["behavioural_anomalies"]
    if behavioural:
        behav_df = pd.DataFrame(behavioural)

        # Behavioural anomaly bar chart
        fig_behav = px.bar(
            behav_df,
            x="user",
            y=["cyber_anomaly_score", "txn_anomaly_score"],
            barmode="group",
            title="Behavioural Anomaly Scores by User",
            color_discrete_map={
                "cyber_anomaly_score": "#4fc3f7",
                "txn_anomaly_score": "#bb86fc"
            }
        )
        fig_behav.update_layout(
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#8cb4d8",
            height=350,
            legend_title="Anomaly Type"
        )
        fig_behav.update_xaxes(title_text="User")
        fig_behav.update_yaxes(title_text="Anomaly Score")
        st.plotly_chart(fig_behav, use_container_width=True)

        st.dataframe(
            behav_df[["user", "cyber_anomaly_score", "txn_anomaly_score", "combined_anomaly_score"]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No behavioural anomalies detected.")

# ─── Temporal Correlation Heatmap ──────────────────────────────────────────────

st.markdown("### ⏰ Temporal Correlation Matrix")
st.markdown("*Showing time-window correlation between cyber events and transactions — events within tight time windows are more likely related.*")

# Create heatmap data
cyber_df_ts = cyber_df.copy()
cyber_df_ts["time_bucket"] = cyber_df_ts["timestamp"].dt.floor("30min")
txn_df_ts = txn_df.copy()
txn_df_ts["time_bucket"] = txn_df_ts["timestamp"].dt.floor("30min")

cyber_by_time = cyber_df_ts.groupby("time_bucket").size().reset_index(name="cyber_events")
txn_by_time = txn_df_ts.groupby("time_bucket").size().reset_index(name="transactions")

merged = pd.merge(cyber_by_time, txn_by_time, on="time_bucket", how="outer").fillna(0)
merged["correlation_strength"] = merged["cyber_events"] * merged["transactions"]

fig_heatmap = px.scatter(
    merged,
    x="time_bucket",
    y="correlation_strength",
    size="cyber_events",
    color="transactions",
    color_continuous_scale="RdYlGn_r",
    title="Cyber-Transaction Correlation Strength Over Time (Bubble = Event Volume)",
    size_max=30
)
fig_heatmap.update_layout(
    plot_bgcolor="rgba(0,0,0,0)",
    paper_bgcolor="rgba(0,0,0,0)",
    font_color="#8cb4d8",
    height=350
)
st.plotly_chart(fig_heatmap, use_container_width=True)

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 3: QUANTUM RISK MONITORING
# ═══════════════════════════════════════════════════════════════════════════════

st.markdown("---")
st.markdown("## ⚛️ Quantum Risk Monitor")
st.markdown("*Detecting quantum-era threats: Harvest Now Decrypt Later (HNDL) attacks and Post-Quantum Cryptography (PQC) readiness assessment.*")

# ─── Quantum Risk Gauge ────────────────────────────────────────────────────────

col_q1, col_q2, col_q3 = st.columns([1, 1, 1])

with col_q1:
    # Quantum Risk Gauge
    fig_gauge = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=quantum_report["risk_score"],
        title={"text": "Quantum Threat Level", "font": {"size": 16, "color": "#8cb4d8"}},
        number={"suffix": "/100", "font": {"size": 30, "color": "#bb86fc"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#8cb4d8"},
            "bar": {"color": "#bb86fc"},
            "steps": [
                {"range": [0, 30], "color": "#1a2744"},
                {"range": [30, 50], "color": "#2d3a1a"},
                {"range": [50, 70], "color": "#3d2a1a"},
                {"range": [70, 100], "color": "#3d1515"}
            ],
            "threshold": {
                "line": {"color": "#ff4444", "width": 4},
                "thickness": 0.8,
                "value": 70
            }
        },
        delta={"reference": 50, "increasing": {"color": "#ff4444"}, "decreasing": {"color": "#44bb44"}}
    ))
    fig_gauge.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#8cb4d8",
        height=300
    )
    st.plotly_chart(fig_gauge, use_container_width=True)

with col_q2:
    # PQC Readiness
    fig_pqc = go.Figure(go.Indicator(
        mode="gauge+number",
        value=quantum_report["pqc_readiness_score"],
        title={"text": "PQC Readiness Score", "font": {"size": 16, "color": "#8cb4d8"}},
        number={"suffix": "%", "font": {"size": 30, "color": "#ff8800"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#8cb4d8"},
            "bar": {"color": "#ff8800"},
            "steps": [
                {"range": [0, 30], "color": "#3d1515"},
                {"range": [30, 50], "color": "#3d2a1a"},
                {"range": [50, 70], "color": "#2d3a1a"},
                {"range": [70, 100], "color": "#1a2744"}
            ]
        }
    ))
    fig_pqc.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#8cb4d8",
        height=300
    )
    st.plotly_chart(fig_pqc, use_container_width=True)

with col_q3:
    st.markdown("#### ⚛️ HNDL Indicators")
    st.markdown(f"**{quantum_report['indicators_detected']}** active quantum threat indicators detected")
    st.markdown("---")

    for indicator in quantum_report["indicators"]:
        icon = "🔴" if indicator["severity"] == "CRITICAL" else "🟠" if indicator["severity"] == "HIGH" else "🟡"
        st.markdown(f"{icon} **{indicator['indicator_type']}**")
        st.markdown(f"*{indicator['description'][:100]}...*")
        st.markdown("---")

# ─── HNDL Attack Visualization ─────────────────────────────────────────────────

st.markdown("### 📡 Harvest Now, Decrypt Later — Attack Flow")
st.markdown("""
*HNDL is the most significant quantum-era threat to banking. Attackers exfiltrate encrypted data TODAY,
store it, and plan to decrypt it when quantum computers can break RSA/ECC encryption (estimated 10-15 years).*
""")

# HNDL timeline
hndl_events = cyber_df[cyber_df["attack_scenario"] == "hndl_attack"].sort_values("timestamp")

if len(hndl_events) > 0:
    fig_hndl = px.scatter(
        hndl_events,
        x="timestamp",
        y="severity",
        color="event_type",
        size_max=15,
        hover_data=["details"],
        title="HNDL Attack Timeline — Events Detected",
        category_orders={"severity": ["info", "low", "medium", "high", "critical"]}
    )
    fig_hndl.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#8cb4d8",
        height=300
    )
    st.plotly_chart(fig_hndl, use_container_width=True)

# ─── PQC Migration Roadmap ─────────────────────────────────────────────────────

st.markdown("### 🗺️ PQC Migration Roadmap for Bank of Maharashtra")

pqc = quantum_report["pqc_readiness"]

roadmap_df = pd.DataFrame(pqc["migration_roadmap"])
st.dataframe(roadmap_df, use_container_width=True, hide_index=True)

st.markdown("#### 💰 Cost Analysis")
col_cost1, col_cost2, col_cost3 = st.columns(3)

with col_cost1:
    st.metric("Immediate Investment", pqc["cost_estimate"]["immediate"])
with col_cost2:
    st.metric("Full Migration (18 months)", pqc["cost_estimate"]["full_migration"])
with col_cost3:
    st.metric("Cost of Inaction", pqc["cost_estimate"]["cost_of_inaction"])

st.warning("⚠️ **The cost of inaction (₹500+ Crores) is 100x the cost of full migration (₹2-3 Crores).** "
           "Quantum threats are not theoretical — HNDL attacks are actively happening today.")

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 4: EXPLAINABLE AI
# ═══════════════════════════════════════════════════════════════════════════════

st.markdown("---")
st.markdown("## 🧠 Explainable AI — Threat Intelligence")
st.markdown("*Every alert comes with human-readable explanations, contributing factors, and recommended actions. "
            "Security teams need to understand WHY, not just WHAT.*")

# ─── Attack Chain Explanations ─────────────────────────────────────────────────

st.markdown("### 🚨 Attack Chain Explanations")

for i, explanation in enumerate(chain_explanations):
    with st.expander(f"🔴 {explanation['chain_name']} | {explanation['severity']}", expanded=(i == 0)):

        st.markdown(f"**{explanation['executive_summary']}**")

        st.markdown("#### 🔍 How We Detected It")
        st.markdown(explanation["how_we_detected_it"])

        st.markdown("#### 💼 Business Impact")
        st.markdown(explanation["business_impact"])

# ─── Individual Alert Explanations ─────────────────────────────────────────────

st.markdown("---")
st.markdown("### 📋 Individual Alert Explanations")

all_explanations = xai.get_all_explanations()

if all_explanations:
    selected_alert = st.selectbox(
        "Select Alert to View Explanation:",
        [f"{exp['alert_id']} | {exp['attack_category']} | Confidence: {exp['confidence_score']}%"
         for exp in all_explanations]
    )

    selected_idx = int(selected_alert.split(" | ")[0].split("-")[-1]) - 1

    if 0 <= selected_idx < len(all_explanations):
        exp = all_explanations[selected_idx]

        col_exp1, col_exp2 = st.columns([1.5, 1])

        with col_exp1:
            st.markdown(f"#### {exp['summary']}")
            st.markdown(f"**Confidence Score:** {exp['confidence_score']}%")
            st.markdown(f"**Severity:** {exp['severity']}")
            st.markdown(f"**Attack Category:** {exp['attack_category']}")

            st.markdown("---")
            st.markdown("#### 📝 Detailed Explanation")
            st.markdown(exp["detailed_explanation"])

        with col_exp2:
            st.markdown("#### 🔍 Contributing Factors")
            for factor in exp["contributing_factors"]:
                st.markdown(f"• {factor}")

            st.markdown("---")
            st.markdown("#### ✅ Recommended Actions")
            for action in exp["recommended_actions"]:
                if "IMMEDIATE" in action:
                    st.error(action)
                elif "WITHIN 1 HOUR" in action or "WITHIN 4 HOURS" in action:
                    st.warning(action)
                else:
                    st.info(action)
else:
    st.info("No individual alert explanations generated yet.")

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 5: RAW DATA & METHODOLOGY
# ═══════════════════════════════════════════════════════════════════════════════

st.markdown("---")
st.markdown("## 📊 Raw Data & System Architecture")

col_raw1, col_raw2 = st.columns(2)

with col_raw1:
    st.markdown("### 🔒 Cybersecurity Telemetry (Sample)")
    st.dataframe(
        cyber_df[["timestamp", "event_type", "severity", "source", "user", "attack_scenario"]].head(50),
        use_container_width=True,
        hide_index=True
    )

with col_raw2:
    st.markdown("### 💰 Transactional Data (Sample)")
    st.dataframe(
        txn_df[["timestamp", "transaction_type", "account", "user", "amount", "attack_scenario"]].head(50),
        use_container_width=True,
        hide_index=True
    )

# ─── Architecture Diagram ──────────────────────────────────────────────────────

st.markdown("### 🏗️ System Architecture")

st.markdown("""
```
┌─────────────────────────────────────────────────────────────────────────┐
│                    AI-DRIVEN CORRELATION ENGINE                          │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌──────────────┐     ┌──────────────┐     ┌──────────────────────┐   │
│  │   CYBER      │     │ CORRELATION  │     │   TRANSACTION        │   │
│  │   TELEMETRY  │────▶│   ENGINE     │◀────│   BEHAVIOUR          │   │
│  │              │     │              │     │                      │   │
│  │ • Firewall   │     │ • Temporal   │     │ • NEFT/RTGS/IMPS    │   │
│  │ • IDS/IPS    │     │ • Entity     │     │ • UPI               │   │
│  │ • Endpoint   │     │ • Behavioural│     │ • Account Activity   │   │
│  │ • SIEM       │     │ • Semantic   │     │ • Beneficiary Mgmt   │   │
│  └──────────────┘     └──────┬───────┘     └──────────────────────┘   │
│                               │                                         │
│                    ┌──────────┴──────────┐                              │
│                    │                     │                              │
│              ┌─────▼─────┐       ┌──────▼──────┐                      │
│              │  THREAT    │       │   QUANTUM   │                      │
│              │  DETECTION │       │   RISK      │                      │
│              │            │       │   MONITOR   │                      │
│              │ • Attack   │       │             │                      │
│              │   Chains   │       │ • HNDL      │                      │
│              │ • Fraud    │       │   Detection │                      │
│              │ • Insider  │       │ • PQC       │                      │
│              │   Threat   │       │   Readiness │                      │
│              └─────┬─────┘       └──────┬──────┘                      │
│                    │                     │                              │
│              ┌─────▼─────────────────────▼──────┐                      │
│              │     EXPLAINABLE AI LAYER          │                      │
│              │                                   │                      │
│              │  • Human-readable explanations    │                      │
│              │  • Contributing factors           │                      │
│              │  • Recommended actions            │                      │
│              │  • Confidence scores              │                      │
│              └───────────────────────────────────┘                      │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```
""")

# ─── Footer ───────────────────────────────────────────────────────────────────

st.markdown("---")
st.markdown("""
<div style="text-align: center; color: #8cb4d8; padding: 1rem;">
    <p><strong>FinSpark'26 | Problem Statement 2</strong></p>
    <p>AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour</p>
    <p>Presented by: Bank of Maharashtra | IBA | Department of Financial Services | COEP Technological University, Pune</p>
    <p style="font-size: 0.8rem; margin-top: 1rem;">
        Built for the national-level cybersecurity innovation challenge | Grand Finale at COEP Pune | July 25-26, 2026
    </p>
</div>
""", unsafe_allow_html=True)
