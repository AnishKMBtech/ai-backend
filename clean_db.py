import os
import psycopg2
from db import DB_CONFIG

def clean_database():
    """Truncates both raw_logs and processed_logs tables."""
    print("Connecting to database...")
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        conn.autocommit = True
        with conn.cursor() as cur:
            print("Cleaning tables...")
            # CASCADE ensures processed_logs is wiped if it has foreign keys to raw_logs
            cur.execute("TRUNCATE TABLE processed_logs, raw_logs RESTART IDENTITY CASCADE;")
            print("✔ Database tables cleaned successfully.")
    except Exception as e:
        print(f"✘ Error cleaning database: {e}")
    finally:
        if 'conn' in locals() and conn:
            conn.close()

if __name__ == "__main__":
    confirm = input("Are you sure you want to wipe all logs? (y/n): ")
    if confirm.lower() == 'y':
        clean_database()
    else:
        print("Operation cancelled.")
