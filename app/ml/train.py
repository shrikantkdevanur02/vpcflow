
import argparse
import pandas as pd
from sklearn.ensemble import IsolationForest
from joblib import dump
from app.pipeline.features import engineer_features

def train(input_csv: str, model_out: str):
    df = pd.read_csv(input_csv)
    df = engineer_features(df)
    X = df[["bytes_z","rate_src_z"]].values
    model = IsolationForest(n_estimators=150, contamination=0.08, random_state=42)
    model.fit(X)
    dump({'model': model}, model_out)
    print(f"Saved model → {model_out}")

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True)
    ap.add_argument('--model', default='./app/ml/model.pkl')
    args = ap.parse_args()
    train(args.input, args.model)
