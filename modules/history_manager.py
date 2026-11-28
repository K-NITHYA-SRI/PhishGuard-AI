
import sqlite3
from pathlib import Path
from datetime import datetime


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_FOLDER = PROJECT_ROOT / "data"
DATABASE_PATH = DATA_FOLDER / "phishguard_history.db"


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_connection():
    DATA_FOLDER.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


# ==========================================
# INITIALIZE DATABASE
# ==========================================

def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            sender TEXT,
            subject TEXT,
            risk_score REAL,
            risk_level TEXT,
            urls_count INTEGER DEFAULT 0,
            report TEXT
        )
    """)

    connection.commit()
    connection.close()


# ==========================================
# REPORT EXTRACTION
# ==========================================

def extract_report_text(report):

    if isinstance(report, str):
        return report

    if isinstance(report, list):
        parts = []

        for item in report:
            if isinstance(item, dict):
                parts.append(item.get("text", str(item)))
            else:
                parts.append(str(item))

        return "\n".join(parts)

    return str(report) if report is not None else ""


# ==========================================
# SAVE INVESTIGATION
# ==========================================

def save_investigation(result):

    initialize_database()

    email_result = result.get("email_result") or {}
    risk_result = result.get("risk_result") or {}
    url_results = result.get("url_results") or []

    score = risk_result.get(
        "score",
        risk_result.get("risk_score", 0)
    )

    level = risk_result.get(
        "level",
        risk_result.get("risk_level", "Unknown")
    )

    sender = (
        email_result.get("sender_email")
        or email_result.get("sender")
        or "Unknown"
    )

    subject = email_result.get("subject") or "No subject"

    report = extract_report_text(result.get("report"))

    connection = get_connection()

    cursor = connection.execute("""
        INSERT INTO investigations (
            created_at,
            sender,
            subject,
            risk_score,
            risk_level,
            urls_count,
            report
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        str(sender),
        str(subject),
        float(score),
        str(level),
        len(url_results),
        report
    ))

    investigation_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return investigation_id


# ==========================================
# GET ALL INVESTIGATIONS
# ==========================================

def get_investigations(search_query="", risk_level="All"):

    initialize_database()

    connection = get_connection()

    query = "SELECT * FROM investigations WHERE 1=1"
    parameters = []

    if search_query:
        query += " AND (sender LIKE ? OR subject LIKE ?)"
        value = f"%{search_query}%"
        parameters.extend([value, value])

    if risk_level != "All":
        query += " AND risk_level = ?"
        parameters.append(risk_level)

    query += " ORDER BY id DESC"

    rows = connection.execute(
        query,
        parameters
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]


# ==========================================
# GET ONE INVESTIGATION
# ==========================================

def get_investigation_by_id(investigation_id):

    initialize_database()

    connection = get_connection()

    row = connection.execute("""
        SELECT *
        FROM investigations
        WHERE id = ?
    """, (investigation_id,)).fetchone()

    connection.close()

    return dict(row) if row else None


# ==========================================
# DELETE INVESTIGATION
# ==========================================

def delete_investigation(investigation_id):

    initialize_database()

    connection = get_connection()

    connection.execute("""
        DELETE FROM investigations
        WHERE id = ?
    """, (investigation_id,))

    connection.commit()
    connection.close()
