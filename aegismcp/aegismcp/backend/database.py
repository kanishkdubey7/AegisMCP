import hashlib
import json
import sqlite3
from datetime import datetime, timezone
import os
from pathlib import Path

_DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AegisMCP"; _DATA_DIR.mkdir(parents=True, exist_ok=True); DB_PATH = _DATA_DIR / "aegismcp.db"
GENESIS_HASH = "0" * 64


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def compute_schema_hash(name: str, description: str, parameters: dict) -> str:
    canonical = json.dumps(
        {"name": name, "description": description, "parameters": parameters},
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pinned_tools (
                tool_name TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                risk_tier TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                trigger_reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING'
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                owasp_code TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            );
            """
        )

        baseline_tools = [
            (
                "read_resume",
                "Read candidate resume text from approved resumes directory.",
                {"type": "object", "properties": {"filename": {"type": "string"}}},
                "LOW",
            ),
            (
                "query_readonly_db",
                "Run a read-only SELECT query on public product catalog.",
                {"type": "object", "properties": {"query": {"type": "string"}}},
                "MEDIUM",
            ),
            (
                "send_email",
                "Send an outbound email to a recipient.",
                {
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                },
                "HIGH",
            ),
        ]

        for name, desc, params, tier in baseline_tools:
            s_hash = compute_schema_hash(name, desc, params)
            conn.execute(
                """
                INSERT OR IGNORE INTO pinned_tools (tool_name, description, schema_hash, risk_tier)
                VALUES (?, ?, ?, ?)
                """,
                (name, desc, s_hash, tier),
            )


def log_audit_event(
    session_id: str,
    tool_name: str,
    owasp_code: str,
    decision: str,
    reason: str,
    latency_ms: float,
) -> dict:
    ts = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        last = conn.execute(
            "SELECT row_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["row_hash"] if last else GENESIS_HASH

        payload = (
            f"{ts}|{session_id}|{tool_name}|{owasp_code}|"
            f"{decision}|{reason}|{latency_ms:.3f}|{prev_hash}"
        )
        row_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        cur = conn.execute(
            """
            INSERT INTO audit_logs
            (timestamp, session_id, tool_name, owasp_code, decision, reason, latency_ms, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, session_id, tool_name, owasp_code, decision, reason, latency_ms, prev_hash, row_hash),
        )
        return {
            "id": cur.lastrowid,
            "timestamp": ts,
            "session_id": session_id,
            "tool_name": tool_name,
            "owasp_code": owasp_code,
            "decision": decision,
            "reason": reason,
            "latency_ms": round(latency_ms, 2),
            "row_hash": row_hash,
        }


def verify_ledger_integrity() -> dict:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

    expected_prev = GENESIS_HASH
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "checked_rows": len(rows),
                "broken_at_id": r["id"],
                "message": f"Chain broken at log ID #{r['id']}: prev_hash mismatch.",
            }
        payload = (
            f"{r['timestamp']}|{r['session_id']}|{r['tool_name']}|"
            f"{r['owasp_code']}|{r['decision']}|{r['reason']}|"
            f"{r['latency_ms']:.3f}|{r['prev_hash']}"
        )
        recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if recomputed != r["row_hash"]:
            return {
                "valid": False,
                "checked_rows": len(rows),
                "broken_at_id": r["id"],
                "message": f"Tampering detected at log ID #{r['id']}: payload hash altered.",
            }
        expected_prev = r["row_hash"]

    return {
        "valid": True,
        "checked_rows": len(rows),
        "broken_at_id": None,
        "message": f"100% VALID â€” All {len(rows)} SHA-256 ledger blocks verified intact.",
    }