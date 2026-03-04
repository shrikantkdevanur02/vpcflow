
import pandas as pd

def apply_rules(df: pd.DataFrame, portscan_threshold:int=30, exfil_z:float=3.0):
    # Port-scan: many distinct destination ports by src within a minute
    ports_per_src_min = df.groupby(['src_ip','minute'])['dst_port'].transform('nunique')
    df['port_scan_rule'] = ports_per_src_min >= portscan_threshold
    # Exfil: high bytes z-score
    df['exfil_rule'] = df['bytes_z'] >= exfil_z
    return df
