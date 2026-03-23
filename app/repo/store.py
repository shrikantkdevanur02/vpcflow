
from sqlalchemy import create_engine, Column, String, Integer, Float, DateTime, JSON
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime, timedelta
import pandas as pd

Base = declarative_base()

class Alert(Base):
    __tablename__ = 'alerts'
    id = Column(String, primary_key=True)
    ts = Column(DateTime, index=True)
    src_ip = Column(String, index=True)
    dst_ip = Column(String)
    dst_port = Column(Integer)
    bytes = Column(Integer)
    severity = Column(String, index=True)
    reason = Column(String)
    score = Column(Float)
    status = Column(String, default='new', index=True)

class Store:
    def __init__(self, db_url: str):
        self.engine = create_engine(db_url, future=True)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

    def persist_alerts(self, df: pd.DataFrame):
        created = []
        with self.Session() as s:
            for _, r in df.iterrows():
                # check for duplicate (same src, dst, port, reason)
                exists = s.query(Alert).filter(
                    Alert.src_ip == r['src_ip'],
                    Alert.dst_ip == r['dst_ip'],
                    Alert.dst_port == int(r['dst_port']),
                    Alert.reason == r['reason']
                ).first()

                if exists:
                    continue  # skip duplicate

                aid = f"ALRT-{int(datetime.utcnow().timestamp())}-{hash((r['src_ip'], r['dst_ip'], r['dst_port'])) & 0xffff}"
                a = Alert(
                    id=aid,
                    ts=pd.to_datetime(r['timestamp']).to_pydatetime(),
                    src_ip=str(r['src_ip']),
                    dst_ip=str(r['dst_ip']),
                    dst_port=int(r['dst_port']),
                    bytes=int(r['bytes']),
                    severity=str(r['severity']),
                    reason=str(r['reason']),
                    score=float(r['score']),
                    status='new'
                )
                s.add(a)
                created.append(aid)

            s.commit()
        return created

    def list_alerts(self, since: str='24h', label: str|None=None, severity: str|None=None):
        delta = timedelta(hours=int(since[:-1])) if since.endswith('h') else timedelta(days=int(since[:-1])) if since.endswith('d') else timedelta(hours=24)
        since_dt = datetime.utcnow() - delta
        with self.Session() as s:
            q = s.query(Alert).filter(Alert.ts >= since_dt)
            if severity:
                q = q.filter(Alert.severity == severity)
            res = q.order_by(Alert.ts.desc()).all()
            return [
                {
                    'id': a.id,
                    'ts': a.ts.isoformat(),
                    'src_ip': a.src_ip,
                    'dst_ip': a.dst_ip,
                    'dst_port': a.dst_port,
                    'bytes': a.bytes,
                    'severity': a.severity,
                    'reason': a.reason,
                    'score': a.score,
                    'status': a.status,
                } for a in res
            ]

    def ack(self, alert_id: str):
        with self.Session() as s:
            a = s.get(Alert, alert_id)
            if a:
                a.status = 'ack'
                s.commit()

    def metrics_24h(self):
        since_dt = datetime.utcnow() - timedelta(hours=24)
        with self.Session() as s:
            total = s.query(Alert).filter(Alert.ts >= since_dt).count()
            high = s.query(Alert).filter(Alert.ts >= since_dt, Alert.severity=='high').count()
            # top ports (count)
            from sqlalchemy.sql import func
            pcs = s.query(Alert.dst_port, func.count('*')).filter(Alert.ts >= since_dt).group_by(Alert.dst_port).order_by(func.count('*').desc()).limit(5).all()
            top_ports = [p[0] for p in pcs]
        return {'alerts_24h': total, 'high_crit': high, 'top_ports': top_ports}
