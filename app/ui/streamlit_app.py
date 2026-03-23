import os
import json
import requests
import pandas as pd
import streamlit as st
from datetime import datetime, timezone

# -----------------------------
# API configuration
# -----------------------------
API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = os.getenv("API_PORT", "8000")
API = f"http://{API_HOST}:{API_PORT}"

# -----------------------------
# Page config
# -----------------------------
st.set_page_config(
    page_title="VPC Flow Log – Anomaly & Port-Scan Detector (Lite)",
    layout="wide"
)

st.title("🌐 VPC Flow Log – Anomaly & Port-Scan Detector (Lite)")

# -----------------------------
# KPIs
# -----------------------------
try:
    metrics = requests.get(f"{API}/metrics", timeout=5).json()
except Exception:
    metrics = {"alerts_24h": 0, "high_crit": 0, "top_ports": []}

c1, c2, c3 = st.columns(3)
c1.metric("Alerts (24h)", metrics.get("alerts_24h", 0))
c2.metric("High Alerts", metrics.get("high_crit", 0))
top_ports = metrics.get("top_ports") or []
c3.metric("Top Port", top_ports[0] if top_ports else "-")

st.markdown("---")

# =====================================================================
# ✅ NEW FEATURE: Upload AWS VPC Flow Logs CSV
# =====================================================================
st.subheader("📂 Upload AWS VPC Flow Logs CSV")

uploaded_csv = st.file_uploader(
    "Upload AWS VPC Flow Logs CSV file",
    type=["csv"]
)

if uploaded_csv is not None:

    # Step 1: Try reading CSV safely
    try:
        raw_df = pd.read_csv(uploaded_csv)
    except Exception as e:
        st.error(f"Failed to read CSV file: {e}")
        st.stop()   # ⛔ STOP execution safely

    st.write("CSV columns detected:", list(raw_df.columns))

    # Step 2: Validate AWS VPC Flow Logs fields
    required_cols = {"srcaddr", "dstaddr", "dstport", "bytes", "start"}
    if not required_cols.issubset(set(raw_df.columns)):
        st.error("CSV does not look like AWS VPC Flow Logs")
        st.stop()   # ⛔ STOP execution safely

    # Step 3: Clean numeric columns safely
    raw_df["dstport"] = pd.to_numeric(raw_df["dstport"], errors="coerce")
    raw_df["bytes"] = pd.to_numeric(raw_df["bytes"], errors="coerce")
    raw_df["start"] = pd.to_numeric(raw_df["start"], errors="coerce")

    # Step 4: Drop invalid rows
    raw_df = raw_df.dropna(subset=["srcaddr", "dstaddr", "dstport", "bytes", "start"])

    if raw_df.empty:
        st.warning("No valid rows found after cleaning the CSV")
        st.stop()   # ⛔ STOP execution safely

    # Step 5: Map AWS fields → project fields
    mapped_df = pd.DataFrame()
    mapped_df["timestamp"] = pd.to_datetime(
        raw_df["start"], unit="s", errors="coerce"
    ).dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    mapped_df["src_ip"] = raw_df["srcaddr"]
    mapped_df["dst_ip"] = raw_df["dstaddr"]
    mapped_df["dst_port"] = raw_df["dstport"].astype(int)
    mapped_df["bytes"] = raw_df["bytes"].astype(int)

    st.success("✅ CSV mapped successfully")
    st.write(f"Valid rows ready for analysis: {len(mapped_df)}")
    st.dataframe(mapped_df.head(10), use_container_width=True)

    # Step 6: Send to backend
    if st.button("Analyze CSV"):
        payload = mapped_df.to_dict(orient="records")
        res = requests.post(f"{API}/predict", json=payload, timeout=30)
        st.success(res.json())

st.markdown("---")

# =====================================================================
# Findings
# =====================================================================
st.subheader("🔍 Findings")

# ---------------------------
# Filters
# ---------------------------
colf1, colf2, colf3 = st.columns(3)
severity = colf2.selectbox("Severity", ["all", "high", "medium"], index=0)
since = colf3.selectbox("Since", ["1h", "6h", "24h", "7d"], index=2)

params = {"since": since}
if severity != "all":
    params["severity"] = severity
try:
    alerts = requests.get(f"{API}/alerts", params=params, timeout=10).json()
except Exception:
    alerts = []

df = pd.DataFrame(alerts)
# Create a stable signature for the current findings dataset
current_signature = (len(df), severity, since)
if "findings_signature" not in st.session_state:
    st.session_state.findings_signature = current_signature
    st.session_state.findings_page = 0
else:
    if st.session_state.findings_signature != current_signature:
        st.session_state.findings_page = 0
        st.session_state.findings_signature = current_signature

# ---------------------------
# ✅ Total alerts counter
# ---------------------------
total_alerts = len(df)
st.markdown(f"### ✅ Total Alerts Found: **{total_alerts}**")

# ---------------------------
# ✅ Pagination setup
# ---------------------------
PAGE_SIZE = 10

if "findings_page" not in st.session_state:
    st.session_state.findings_page = 0

total_alerts = len(df)
total_pages = (total_alerts + PAGE_SIZE - 1) // PAGE_SIZE

# ✅ FIX: clamp page number
if total_pages == 0:
    st.session_state.findings_page = 0
elif st.session_state.findings_page >= total_pages:
    st.session_state.findings_page = total_pages - 1

# ---------------------------
# Pagination buttons
# ---------------------------
col_prev, col_page, col_next = st.columns([1, 2, 1])

with col_prev:
    if st.button("⬅ Previous", disabled=st.session_state.findings_page == 0):
        st.session_state.findings_page -= 1

with col_next:
    if st.button("Next ➡", disabled=st.session_state.findings_page >= total_pages - 1):
        st.session_state.findings_page += 1

with col_page:
    if total_pages > 0:
        st.write(f"Page **{st.session_state.findings_page + 1}** of **{total_pages}**")
    else:
        st.write("Page 0 of 0")

# ---------------------------
# Paginated dataframe
# ---------------------------
start = st.session_state.findings_page * PAGE_SIZE
end = start + PAGE_SIZE

if df.empty:
    st.info("No alerts found for the selected filters.")
else:
    st.dataframe(
        df.iloc[start:end],
        use_container_width=True,
        hide_index=True
    )

st.markdown("---")

# =====================================================================
# Alert Details & Actions
# =====================================================================
st.subheader("🧾 Alert Details & Actions")

if not df.empty:
    selected_id = st.selectbox("Select Alert ID", df["id"].tolist())
    row = df[df["id"] == selected_id].iloc[0].to_dict()

    colA, colB = st.columns((2, 1))
    with colA:
        st.json(row)
    with colB:
        if st.button("Acknowledge Alert"):
            try:
                requests.post(f"{API}/alerts/{selected_id}/ack", timeout=5)
                st.success(f"Acknowledged {selected_id}")
            except Exception as e:
                st.error(str(e))
else:
    st.info("No alerts available")

st.markdown("---")

# =====================================================================
# Advanced: Try a live prediction (JSON)
# =====================================================================
st.subheader("🧪 Try a live prediction")

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
default_sample = f'''[
  {{
    "timestamp": "{now}",
    "src_ip": "203.0.113.77",
    "dst_ip": "10.0.8.22",
    "dst_port": 3389,
    "bytes": 60
  }},
  {{
    "timestamp": "{now}",
    "src_ip": "203.0.113.77",
    "dst_ip": "10.0.8.22",
    "dst_port": 22,
    "bytes": 60
  }}
]'''

txt = st.text_area(
    "Paste JSON list of flow records",
    value=default_sample,
    height=180
)

if st.button("Predict & Store Alerts"):
    try:
        try:
            payload = json.loads(txt)
        except json.JSONDecodeError:
            payload = pd.read_json(txt).to_dict(orient="records")

        res = requests.post(f"{API}/predict", json=payload, timeout=10)
        st.success(res.json())

    except Exception as e:
        st.error(str(e))