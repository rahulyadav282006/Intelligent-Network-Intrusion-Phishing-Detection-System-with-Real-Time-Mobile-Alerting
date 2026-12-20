import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / "data" / "ids_logs.db"

_DB_LOCK = threading.Lock()


def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create database tables if they do not exist."""
    with _DB_LOCK:
        with _get_conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intrusion_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    prediction TEXT NOT NULL,
                    is_threat INTEGER NOT NULL,
                    confidence REAL NOT NULL,
                    total_packets INTEGER NOT NULL,
                    bytes_per_sec REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS phishing_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    url TEXT NOT NULL,
                    prediction TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    detection_source TEXT NOT NULL,
                    reasons_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )
            conn.commit()


def log_intrusion(event: dict):
    summary = event.get("flow_summary", {})
    with _DB_LOCK:
        with _get_conn() as conn:
            conn.execute(
                """
                INSERT INTO intrusion_logs (
                    timestamp, mode, src_ip, dst_ip, dst_port,
                    prediction, is_threat, confidence, total_packets, bytes_per_sec
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["timestamp"],
                    event["mode"],
                    event["src_ip"],
                    event["dst_ip"],
                    int(event["dst_port"]),
                    event["prediction"],
                    1 if event["is_threat"] else 0,
                    float(event["confidence"]),
                    int(summary.get("total_packets", 0)),
                    float(summary.get("bytes_per_sec", 0.0)),
                ),
            )
            conn.commit()


def log_phishing(result: dict):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _DB_LOCK:
        with _get_conn() as conn:
            conn.execute(
                """
                INSERT INTO phishing_logs (
                    timestamp, url, prediction, confidence, detection_source, reasons_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    result["url"],
                    result["prediction"],
                    float(result["confidence"]),
                    result["detection_source"],
                    json.dumps(result.get("reasons", [])),
                ),
            )
            conn.commit()


def log_alert(src_ip: str, attack_type: str, confidence: float, status: str, detail: str = ""):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _DB_LOCK:
        with _get_conn() as conn:
            conn.execute(
                """
                INSERT INTO alert_logs (
                    timestamp, src_ip, attack_type, confidence, status, detail
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, src_ip, attack_type, float(confidence), status, detail),
            )
            conn.commit()


def get_recent_intrusions(limit: int = 50) -> list[dict]:
    with _DB_LOCK:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM intrusion_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]


def get_recent_phishing(limit: int = 30) -> list[dict]:
    with _DB_LOCK:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM phishing_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
                results.append(item)
            return results


def get_recent_alerts(limit: int = 30) -> list[dict]:
    with _DB_LOCK:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alert_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]


def get_dashboard_stats() -> dict:
    with _DB_LOCK:
        with _get_conn() as conn:
            total_flows = conn.execute("SELECT COUNT(*) FROM intrusion_logs").fetchone()[0]
            total_threats = conn.execute(
                "SELECT COUNT(*) FROM intrusion_logs WHERE is_threat = 1"
            ).fetchone()[0]
            total_urls = conn.execute("SELECT COUNT(*) FROM phishing_logs").fetchone()[0]
            phishing_urls = conn.execute(
                "SELECT COUNT(*) FROM phishing_logs WHERE prediction = 'Phishing'"
            ).fetchone()[0]
            alerts_sent = conn.execute(
                "SELECT COUNT(*) FROM alert_logs WHERE status = 'SENT'"
            ).fetchone()[0]
            alerts_throttled = conn.execute(
                "SELECT COUNT(*) FROM alert_logs WHERE status = 'THROTTLED'"
            ).fetchone()[0]

            class_rows = conn.execute(
                "SELECT prediction, COUNT(*) as cnt FROM intrusion_logs GROUP BY prediction"
            ).fetchall()
            attack_breakdown = {r["prediction"]: r["cnt"] for r in class_rows}

            return {
                "total_flows": total_flows,
                "total_threats": total_threats,
                "total_urls_scanned": total_urls,
                "phishing_detected": phishing_urls,
                "alerts_sent": alerts_sent,
                "alerts_throttled": alerts_throttled,
                "attack_breakdown": attack_breakdown,
            }


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at: {DB_PATH}")
    print("Current stats:", get_dashboard_stats())