
from joblib import load
import numpy as np
import pandas as pd
from app.pipeline.features import engineer_features
from app.pipeline.rules import apply_rules

def load_model(path: str):
    return load(path)

def score_and_fuse(model_bundle, df_raw: pd.DataFrame):
    df = engineer_features(df_raw)
    X = df[["bytes_z","rate_src_z"]].values
    iso = model_bundle['model']
    raw = -iso.decision_function(X)
    score = (raw - raw.min())/(raw.max()-raw.min() + 1e-6)
    df['score'] = score
    df = apply_rules(df)
    # severity & reason
    def reason(r):
        if r['port_scan_rule']: return 'Port-scan burst detected'
        if r['exfil_rule']: return 'Egress spike detected'
        if r['score'] >= 0.90: return 'ML anomaly'
        return 'Normal'
    def severity(r):
        if r['port_scan_rule'] or r['exfil_rule']: return 'high'
        if r['score'] >= 0.90: return 'medium'
        return 'low'
    df['reason'] = df.apply(reason, axis=1)
    df['severity'] = df.apply(severity, axis=1)
    cols = ["timestamp","src_ip","dst_ip","dst_port","bytes","severity","reason","score"]
    return df[cols]
