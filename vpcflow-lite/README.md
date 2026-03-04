
# VPC Flow Log Anomaly & Port‑Scan Detector — Lite

**Lite** edition that keeps the impressive parts (ML + rules + API + UI + SQLite) while removing heavy plumbing.

## Quickstart
```bash
# 1) create venv & install
python -m venv .venv
# Windows
.\.venv\Scriptsctivate
# macOS/Linux
# source .venv/bin/activate
pip install -r requirements.txt

# 2) config
cp .env.example .env  # Windows: copy .env.example .env

# 3) train model
python -m app.ml.train --input ./data/raw/sample_flows.csv --model ./app/ml/model.pkl

# 4) start API (in Terminal A)
python -m uvicorn app.api.main:app --reload --port 8000 --reload-dir app

# 5) start UI (in Terminal B)
streamlit run app/ui/streamlit_app.py
```

Open:
- API health → http://localhost:8000/health
- UI → http://localhost:8501

Use **Try a live prediction** in the UI to create alerts, or POST flows to `/predict`.
## CSV schema
`timestamp,src_ip,dst_ip,dst_port,bytes`
