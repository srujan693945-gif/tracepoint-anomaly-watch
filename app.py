from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from typing import Optional
from pathlib import Path
import sqlite3, json, random, time
from datetime import datetime, timezone, timedelta

ROOT = Path(__file__).resolve().parents[1]
DB = Path(__file__).with_name('tracepoint.db')
app = FastAPI(title='TracePoint Anomaly Watch API', version='1.0.0', description='Defensive event monitoring and anomaly scoring API')
app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=False, allow_methods=['*'], allow_headers=['*'])

class EventIn(BaseModel):
    source: str = Field(min_length=1, max_length=80)
    event_type: str = Field(min_length=1, max_length=80)
    actor: str = Field(default='unknown', max_length=100)
    failed_logins: int = Field(default=0, ge=0, le=100000)
    request_rate: float = Field(default=0, ge=0, le=1000000)
    data_volume_mb: float = Field(default=0, ge=0, le=10000000)
    region: str = Field(default='Unknown', max_length=80)
    note: str = Field(default='', max_length=300)


def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with connect() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, source TEXT, event_type TEXT, actor TEXT, failed_logins INTEGER, request_rate REAL, data_volume_mb REAL, region TEXT, note TEXT, score INTEGER, severity TEXT, reason TEXT, status TEXT DEFAULT 'Open')''')


def score_event(e):
    score, reasons = 0, []
    if e['failed_logins'] >= 8:
        score += min(40, 20 + e['failed_logins'])
        reasons.append('Unusually high failed-login count')
    elif e['failed_logins'] >= 4:
        score += 12; reasons.append('Elevated failed-login count')
    if e['request_rate'] >= 900:
        score += 30; reasons.append('Request rate is far above the normal baseline')
    elif e['request_rate'] >= 450:
        score += 15; reasons.append('Request rate is elevated')
    if e['data_volume_mb'] >= 1200:
        score += 30; reasons.append('Unusually large data volume')
    elif e['data_volume_mb'] >= 500:
        score += 15; reasons.append('Data volume is elevated')
    if e['event_type'].lower() in ('privilege_change','policy_change','bulk_export'):
        score += 12; reasons.append('Sensitive administrative or data event')
    score = min(100, score)
    severity = 'Critical' if score >= 70 else 'High' if score >= 45 else 'Medium' if score >= 20 else 'Low'
    return score, severity, '; '.join(reasons) if reasons else 'No significant deviation from configured thresholds'


def insert_event(data):
    score, severity, reason = score_event(data)
    now = datetime.now(timezone.utc).isoformat()
    with connect() as c:
        cur = c.execute('INSERT INTO events (created_at,source,event_type,actor,failed_logins,request_rate,data_volume_mb,region,note,score,severity,reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
          (now,data['source'],data['event_type'],data['actor'],data['failed_logins'],data['request_rate'],data['data_volume_mb'],data['region'],data['note'],score,severity,reason))
        return dict(c.execute('SELECT * FROM events WHERE id=?',(cur.lastrowid,)).fetchone())

@app.on_event('startup')
def startup():
    init_db()

@app.get('/api/health')
def health(): return {'status':'online','service':'TracePoint API','version':'1.0.0'}

@app.get('/api/events')
def events(limit: int = 100):
    with connect() as c: return [dict(r) for r in c.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?', (max(1,min(limit,500)),))]

@app.get('/api/alerts')
def alerts():
    with connect() as c: return [dict(r) for r in c.execute("SELECT * FROM events WHERE score >= 20 ORDER BY id DESC LIMIT 100")]

@app.get('/api/summary')
def summary():
    with connect() as c:
        total = c.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        flagged = c.execute('SELECT COUNT(*) FROM events WHERE score >= 20').fetchone()[0]
        critical = c.execute("SELECT COUNT(*) FROM events WHERE severity='Critical'").fetchone()[0]
        open_alerts = c.execute("SELECT COUNT(*) FROM events WHERE score >= 20 AND status='Open'").fetchone()[0]
        recent = [dict(r) for r in c.execute('SELECT id,created_at,score,severity,event_type FROM events ORDER BY id DESC LIMIT 12')]
        distribution = {k:c.execute('SELECT COUNT(*) FROM events WHERE severity=?',(k,)).fetchone()[0] for k in ['Low','Medium','High','Critical']}
    return {'total_events':total,'flagged_events':flagged,'critical_events':critical,'open_alerts':open_alerts,'recent':recent,'distribution':distribution}

@app.post('/api/events', status_code=201)
def create_event(event: EventIn):
    return insert_event(event.model_dump())

@app.patch('/api/alerts/{event_id}/acknowledge')
def acknowledge(event_id: int):
    with connect() as c:
        cur = c.execute("UPDATE events SET status='Acknowledged' WHERE id=? AND score >= 20",(event_id,))
        if not cur.rowcount: raise HTTPException(404,'Alert not found')
        return {'status':'Acknowledged','id':event_id}

@app.post('/api/demo/seed')
def seed_demo():
    sources = ['Gateway-01','Identity-Service','Data-Node-03','Cloud-Edge','Admin-Console']
    types = ['login_attempt','api_request','file_access','privilege_change','bulk_export']
    actors = ['analyst-04','service-account','user-118','admin-02','unknown-client']
    regions = ['Bengaluru','Mumbai','Singapore','Frankfurt','Unknown']
    made=[]
    for i in range(28):
        unusual = i in (4,11,19,24)
        d={'source':random.choice(sources),'event_type':random.choice(types),'actor':random.choice(actors),
           'failed_logins':random.randint(8,18) if unusual else random.randint(0,3),
           'request_rate':random.randint(500,1200) if unusual else random.randint(25,300),
           'data_volume_mb':random.randint(550,1600) if unusual else random.randint(5,250),
           'region':random.choice(regions),'note':'Demo telemetry event'}
        made.append(insert_event(d))
    return {'inserted':len(made),'message':'Demo events generated'}

app.mount('/', StaticFiles(directory=ROOT/'frontend', html=True), name='frontend')
