import os
import json
import psycopg2
import psycopg2.extras

# ── Connection config ────────────────────────────────────────────────────────
DB_CONFIG = {
    "host":     os.getenv("PG_HOST",     "localhost"),
    "port":     int(os.getenv("PG_PORT", "5432")),
    "dbname":   os.getenv("PG_DB",       "mldb"),
    "user":     os.getenv("PG_USER",     "postgres"),
    "password": os.getenv("PG_PASSWORD", "postgres"),
}


def get_conn():
    return psycopg2.connect(**DB_CONFIG)


def get_cursor(conn):
    return conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)


# ── RAW table helpers ────────────────────────────────────────────────────────

def insert_raw_log(event: dict) -> int:
    """
    Insert a Cowrie event dict into raw_logs.
    Extracts sessionid, eventid, src_ip, sensor from the event automatically.
    Returns the new row id.
    """
    sessionid  = event.get("session", "unknown")
    eventid    = event.get("eventid", None)
    src_ip     = event.get("src_ip", None)
    sensor     = event.get("sensor", None)
    event_data = json.dumps(event)

    conn = get_conn()
    try:
        with conn:
            with get_cursor(conn) as cur:
                cur.execute(
                    """
                    INSERT INTO raw_logs (sessionid, eventid, src_ip, sensor, event_data)
                    VALUES (%s, %s, %s, %s, %s) RETURNING id
                    """,
                    (sessionid, eventid, src_ip, sensor, event_data)
                )
                return cur.fetchone()["id"]
    finally:
        conn.close()


def mark_raw_processed(raw_id: int):
    conn = get_conn()
    try:
        with conn:
            with get_cursor(conn) as cur:
                cur.execute("UPDATE raw_logs SET processed = TRUE WHERE id = %s", (raw_id,))
    finally:
        conn.close()


def fetch_raw_log(raw_id: int) -> dict:
    conn = get_conn()
    try:
        with get_cursor(conn) as cur:
            cur.execute("SELECT * FROM raw_logs WHERE id = %s", (raw_id,))
            return dict(cur.fetchone())
    finally:
        conn.close()


# ── PROCESSED table helpers ──────────────────────────────────────────────────

def insert_processed_log(raw_id: int, sessionid: str, eventid: str,
                         src_ip: str, sensor: str, event_data: dict, flag: str):
    conn = get_conn()
    try:
        with conn:
            with get_cursor(conn) as cur:
                cur.execute(
                    """
                    INSERT INTO processed_logs
                        (raw_id, sessionid, eventid, src_ip, sensor, event_data, flag)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (raw_id, sessionid, eventid, src_ip, sensor,
                     json.dumps(event_data), flag)
                )
    finally:
        conn.close()


def fetch_all_processed(limit: int = 100) -> list:
    conn = get_conn()
    try:
        with get_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM processed_logs ORDER BY processed_at DESC LIMIT %s",
                (limit,)
            )
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def fetch_processed_by_session(sessionid: str) -> list:
    conn = get_conn()
    try:
        with get_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM processed_logs WHERE sessionid = %s ORDER BY processed_at DESC",
                (sessionid,)
            )
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def fetch_processed_by_src_ip(src_ip: str) -> list:
    conn = get_conn()
    try:
        with get_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM processed_logs WHERE src_ip = %s ORDER BY processed_at DESC",
                (src_ip,)
            )
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def fetch_processed_by_flag(flag: str, limit: int = 100) -> list:
    conn = get_conn()
    try:
        with get_cursor(conn) as cur:
            cur.execute(
                "SELECT * FROM processed_logs WHERE flag = %s ORDER BY processed_at DESC LIMIT %s",
                (flag.upper(), limit)
            )
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()
