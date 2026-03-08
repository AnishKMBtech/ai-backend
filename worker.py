"""
worker.py — Cowrie log classifier
Listens for PostgreSQL NOTIFY on 'new_raw_log', calls Ollama, stores result.
"""
import select
import logging
import requests
import psycopg2

from db import DB_CONFIG, fetch_raw_log, insert_processed_log, mark_raw_processed

logging.basicConfig(level=logging.INFO, format="%(asctime)s [worker] %(message)s")

OLLAMA_URL   = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "granite4:1b"


def classify_with_ollama(event: dict) -> str:
    eventid = event.get("eventid", "")
    message = event.get("message", "")
    if isinstance(message, list):
        message = " ".join(message)

    prompt = f"""Classify this Cowrie honeypot event as HIGH, MEDIUM, LOW, or SAFE.

Rules:
- HIGH: Successful login, command execution, file transfer, root access
- MEDIUM: Failed login, brute force, SSH fingerprinting, suspicious activity
- LOW: New connection from unknown IP
- SAFE: Normal disconnection

Examples:
cowrie.login.success + "succeeded" = HIGH
cowrie.login.failed + "failed" = MEDIUM
cowrie.session.connect = LOW
cowrie.session.closed = SAFE

Event: {eventid} - {message}

Reply with only the severity: HIGH, MEDIUM, LOW, or SAFE.
"""
    try:
        r = requests.post(
            OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=60,
        )
        result = r.json().get("response", "").strip().upper()
        for label in ["HIGH", "MEDIUM", "LOW", "SAFE"]:
            if label in result:
                return label
        return "LOW"
    except Exception as e:
        logging.error(f"Ollama error: {e}")
        return "LOW"


def process_raw_id(raw_id: int):
    try:
        row = fetch_raw_log(raw_id)
        event = row["event_data"]
        if isinstance(event, str):
            import json
            event = json.loads(event)

        logging.info(f"Processing raw_id={raw_id} session={row['sessionid']} eventid={row['eventid']}")

        flag = classify_with_ollama(event)
        logging.info(f"  → flag: {flag}")

        insert_processed_log(
            raw_id,
            row["sessionid"],
            row["eventid"],
            row["src_ip"],
            row["sensor"],
            event,
            flag,
        )
        mark_raw_processed(raw_id)
        logging.info(f"  ✓ Stored in processed_logs")
    except Exception as e:
        logging.error(f"Failed to process raw_id={raw_id}: {e}")


def run_worker():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("LISTEN new_raw_log;")
    logging.info("Worker started — listening on 'new_raw_log' ...")

    while True:
        if select.select([conn], [], [], 5) == ([], [], []):
            continue
        conn.poll()
        while conn.notifies:
            notify = conn.notifies.pop(0)
            raw_id = int(notify.payload)
            logging.info(f"Received notify: raw_id={raw_id}")
            process_raw_id(raw_id)


if __name__ == "__main__":
    run_worker()
