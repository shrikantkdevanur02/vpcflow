
import os, requests, pandas as pd, streamlit as st

API = f"http://{os.getenv('API_HOST','127.0.0.1')}:{os.getenv('API_PORT','8000')}"

st.set_page_config(page_title='VPC Flow Lite', layout='wide')
st.title('🌐 VPC Flow Log – Anomaly & Port‑Scan Detector (Lite)')

# KPIs
try:
    met = requests.get(f"{API}/metrics", timeout=5).json()
except Exception:
    met = {"alerts_24h":0,"high_crit":0,"top_ports":[]}
c1,c2,c3 = st.columns(3)
c1.metric('Alerts (24h)', met.get('alerts_24h',0))
c2.metric('High Alerts', met.get('high_crit',0))
tp = met.get('top_ports') or []
c3.metric('Top Port', tp[0] if tp else '-')

st.markdown('---')
st.subheader('Findings')
colf1, colf2, colf3 = st.columns(3)
severity = colf2.selectbox('Severity', ['all','high','medium'], index=0)
since = colf3.selectbox('Since', ['1h','6h','24h','7d'], index=2)

params = {'since': since}
if severity!='all': params['severity']=severity

try:
    alerts = requests.get(f"{API}/alerts", params=params, timeout=10).json()
except Exception:
    alerts = []

df = pd.DataFrame(alerts)
st.dataframe(df, use_container_width=True, hide_index=True)

st.markdown('---')
st.subheader('Alert Details & Actions')
if not df.empty:
    sel = st.selectbox('Select alert ID', df['id'].tolist())
    row = df[df['id']==sel].iloc[0].to_dict()
    colA, colB = st.columns((2,1))
    with colA:
        st.json(row)
    with colB:
        if st.button('Acknowledge'):
            try:
                requests.post(f"{API}/alerts/{sel}/ack", timeout=5)
                st.success(f"Acknowledged {sel}")
            except Exception as e:
                st.error(str(e))

st.markdown('---')
st.subheader('Try a live prediction')
default_sample = '[{"timestamp":"2026-02-17T03:08:10Z","src_ip":"203.0.113.77","dst_ip":"10.0.8.22","dst_port":3389,"bytes":60}, {"timestamp":"2026-02-17T03:08:16Z","src_ip":"203.0.113.77","dst_ip":"10.0.8.22","dst_port":22,"bytes":60}]'
txt = st.text_area('Paste JSON list of flows', value=default_sample, height=150)
if st.button('Predict & Store Alerts'):
    try:
        import pandas as pd, json

        def make_jsonable(records):
            out = []
            for row in records:
                clean = {}
                for k, v in row.items():
                    # Convert pandas.Timestamp or datetime to ISO string
                    if hasattr(v, "isoformat"):
                        clean[k] = v.isoformat().replace("+00:00", "Z")
                    else:
                        clean[k] = v
                out.append(clean)
            return out

        try:
            # If user pasted a JSON array or a CSV-like JSON, let pandas parse it
            df = pd.read_json(txt)
            # Force timestamp -> ISO string
            if "timestamp" in df.columns:
                df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce") \
                                    .dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            payload = df.to_dict(orient='records')
        except ValueError:
            # If it's already a JSON array string, load then normalize
            raw = json.loads(txt)
            payload = make_jsonable(raw)

        res = requests.post(f"{API}/predict", json=payload, timeout=10)
        st.success(res.json())
    except Exception as e:
        st.error(str(e))