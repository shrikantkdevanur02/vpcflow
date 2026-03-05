
import os
from fastapi import FastAPI, Body
from fastapi.middleware.cors import CORSMiddleware
import pandas as pd
from app.ml.inference import load_model, score_and_fuse
from app.repo.store import Store

DB_URL = os.getenv('DB_URL', 'sqlite:///./app.db')
MODEL_PATH = os.getenv('MODEL_PATH', './app/ml/model.pkl')

app = FastAPI(title='VPC Flow Lite API')
app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'],
    allow_credentials=True,
    allow_methods=['*'],
    allow_headers=['*']
)

store = Store(DB_URL)
model = load_model(MODEL_PATH)

@app.get('/health')
def health():
    return {'status':'ok'}

@app.post('/predict')
def predict(rows: list[dict] = Body(...)):
    df = pd.DataFrame(rows)
    out = score_and_fuse(model, df)
    #created = store.persist_alerts(out[out['severity']!='low'])
    created = store.persist_alerts(out)
    return {'created_alerts': len(created)}

@app.get('/alerts')
def alerts(since: str='24h', severity: str|None=None):
    return store.list_alerts(since=since, severity=severity)

@app.post('/alerts/{alert_id}/ack')
def ack(alert_id: str):
    store.ack(alert_id)
    return {'ok': True}

@app.get('/metrics')
def metrics():
    return store.metrics_24h()
