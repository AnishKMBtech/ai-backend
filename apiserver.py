import requests
import json
import asyncio
import select
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from typing import Any, Dict, List
import psycopg2
import psycopg2.extras

from db import (
    insert_raw_log,
    fetch_all_processed,
    fetch_processed_by_session,
    fetch_processed_by_src_ip,
    fetch_processed_by_flag,
    DB_CONFIG
)

app = FastAPI(title="Cowrie Log Classifier API")

OLLAMA_URL = "http://localhost:11434/api/generate"

# Store active dashboard connections
active_connections: List[WebSocket] = []

class CowrieEvent(BaseModel):
    """Accepts a single Cowrie honeypot JSON event."""
    model_config = {"extra": "allow"}
    eventid: str | None = None
    session: str | None = None
    src_ip: str | None = None
    sensor: str | None = None
    message: str | None = None


# ── Dashboard WebSockets ─────────────────────────────────────────────────────

@app.websocket("/ws/live")
async def websocket_dashboard(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)

async def broadcast_log(log_data: dict):
    if not active_connections:
        return
    # Clean datetime objects for JSON serialization
    for key, value in log_data.items():
        if hasattr(value, 'isoformat'):
            log_data[key] = value.isoformat()
    msg = json.dumps(log_data)
    for conn in active_connections:
        try:
            await conn.send_text(msg)
        except:
            pass

@app.on_event("startup")
async def startup_event():
    # Run the DB listener in the background
    asyncio.create_task(db_watcher())

async def db_watcher():
    """Background task to watch for 'processed_event' notifies."""
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("LISTEN processed_event;")
    while True:
        if select.select([conn], [], [], 1.0) != ([], [], []):
            conn.poll()
            while conn.notifies:
                notify = conn.notifies.pop(0)
                log_id = int(notify.payload)
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as f_cur:
                    f_cur.execute("SELECT * FROM processed_logs WHERE id = %s", (log_id,))
                    row = f_cur.fetchone()
                    if row:
                        await broadcast_log(dict(row))
        await asyncio.sleep(0.1)


# ── Ollama classify endpoint (Direct) ────────────────────────────────────────

def classify_event(event: dict) -> str:
    summary = f"eventid: {event.get('eventid','')}\nsrc_ip: {event.get('src_ip','')}\nmessage: {event.get('message','')}"
    prompt = f"Classify this Cowrie event as SAFE, LOW, MEDIUM, HIGH. Reply with only the label.\n\nEvent:\n{summary}"
    r = requests.post(OLLAMA_URL, json={"model": "granite4:1b", "prompt": prompt, "stream": False}, timeout=60)
    res = r.json().get("response", "").strip().upper()
    for l in ["HIGH", "MEDIUM", "LOW", "SAFE"]:
        if l in res: return l
    return "LOW"

@app.post("/analyze")
def analyze(event: CowrieEvent):
    data = event.model_dump()
    flag = classify_event(data)
    return {"event": data, "flag": flag}


# ── DB pipeline endpoints ────────────────────────────────────────────────────

@app.post("/ingest", status_code=202)
def ingest(event: CowrieEvent):
    data = event.model_dump()
    raw_id = insert_raw_log(data)
    return {"status": "queued", "raw_id": raw_id, "session": data.get("session")}

@app.get("/results")
def results(limit: int = 50):
    return {"results": fetch_all_processed(limit=limit)}

@app.get("/results/session/{sessionid}")
def results_by_session(sessionid: str):
    return {"session": sessionid, "results": fetch_processed_by_session(sessionid)}

@app.get("/results/ip/{src_ip:path}")
def results_by_ip(src_ip: str):
    return {"src_ip": src_ip, "results": fetch_processed_by_src_ip(src_ip)}

@app.get("/results/flag/{flag}")
def results_by_flag(flag: str):
    return {"flag": flag.upper(), "results": fetch_processed_by_flag(flag)}
