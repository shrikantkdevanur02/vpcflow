import pandas as pd

def map_aws_vpc_flow_logs(df: pd.DataFrame) -> pd.DataFrame:
    mapped = pd.DataFrame()
    mapped["timestamp"] = pd.to_datetime(df["start"], unit="s")
    mapped["src_ip"] = df["srcaddr"]
    mapped["dst_ip"] = df["dstaddr"]
    mapped["dst_port"] = df["dstport"].astype(int)
    mapped["bytes"] = df["bytes"].astype(int)
    return mapped