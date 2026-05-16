import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "neurosentinel.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _column_exists(cur, table_name: str, column_name: str) -> bool:
    cur.execute(f"PRAGMA table_info({table_name})")
    columns = [row[1] for row in cur.fetchall()]
    return column_name in columns


def _add_column_if_missing(cur, table_name: str, column_name: str, column_type: str):
    if not _column_exists(cur, table_name, column_name):
        cur.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT UNIQUE,
            timestamp TEXT,
            user_email TEXT,
            user_role TEXT,
            request_text TEXT,
            declared_intent TEXT,
            detected_intent TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            decision TEXT,
            matched_policies TEXT,
            sandbox_decision TEXT,
            reason TEXT,
            safe_alternative TEXT,
            evidence_status TEXT
        )
        """
    )

    evidence_extra_columns = {
        "integrity_hash": "TEXT",
        "integrity_status": "TEXT",
        "reviewer_status": "TEXT",
        "retention_period": "TEXT",
        "source_module": "TEXT",
        "audit_chain_note": "TEXT",
        "rbac_decision": "TEXT",
        "rbac_reason": "TEXT",
        "rbac_profile": "TEXT",
    }

    for column_name, column_type in evidence_extra_columns.items():
        _add_column_if_missing(cur, "evidence_cases", column_name, column_type)

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS approval_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            approval_id TEXT UNIQUE,
            case_id TEXT,
            timestamp TEXT,
            requester_email TEXT,
            requester_role TEXT,
            request_summary TEXT,
            detected_intent TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            requested_action TEXT,
            status TEXT,
            reviewer_note TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS replay_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT,
            step_number INTEGER,
            event_title TEXT,
            event_detail TEXT,
            severity TEXT,
            timestamp TEXT
        )
        """
    )

    conn.commit()
    conn.close()

