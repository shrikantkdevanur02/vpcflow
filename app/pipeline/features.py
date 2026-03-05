
import pandas as pd

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    d = df.copy()
    d['timestamp'] = pd.to_datetime(d['timestamp'], errors='coerce')
    d = d.dropna(subset=['timestamp'])
    d['dst_port'] = pd.to_numeric(d['dst_port'], errors='coerce').fillna(0).astype(int)
    d['bytes'] = pd.to_numeric(d['bytes'], errors='coerce').fillna(0).astype(int)
    d['minute'] = d['timestamp'].dt.floor('min')
    # per-source per-minute connection rate
    d['rate_src'] = d.groupby(['src_ip','minute'])['dst_ip'].transform('count')
    # z-scores per source for bytes and rate
    for col in ['bytes','rate_src']:
        d[col+'_z'] = d.groupby('src_ip')[col].transform(lambda s: (s - s.mean())/(s.std()+1e-6)).fillna(0)
    return d
