"""Small SQLite persistence layer for the real-time AgentSOC demo."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "data" / "database" / "agentsoc.db"
_LOCK = threading.RLock()
_CONN = None


def connect():
    global _CONN
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if _CONN is None:
        _CONN = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30.0)
        _CONN.row_factory = sqlite3.Row
        _CONN.execute("PRAGMA journal_mode=WAL;")
        _CONN.execute("PRAGMA synchronous=NORMAL;")
        _CONN.execute("PRAGMA busy_timeout=10000;")
    return _CONN


def _ensure_columns(conn, table: str, columns: dict[str, str]) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for name, definition in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")



def init_db():
    with _LOCK:
        conn = connect()
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT,
            telemetry_source TEXT,
            user_id TEXT,
            source_host TEXT,
            target_host TEXT,
            event_type TEXT,
            action TEXT,
            outcome TEXT,
            raw_time TEXT,
            payload TEXT,
            native_event_id INTEGER,
            event_record_id INTEGER,
            severity TEXT,
            recommended_action TEXT,
            recommendation_reason TEXT,
            execution_mode TEXT DEFAULT 'SIMULATION_ONLY'
        );
        CREATE TABLE IF NOT EXISTS auth_events (
            event_id TEXT PRIMARY KEY,
            auth_type TEXT,
            logon_type TEXT,
            auth_orientation TEXT,
            FOREIGN KEY(event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS process_events (
            event_id TEXT PRIMARY KEY,
            process_name TEXT,
            FOREIGN KEY(event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS network_flows (
            event_id TEXT PRIMARY KEY,
            protocol TEXT,
            FOREIGN KEY(event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS dns_events (
            event_id TEXT PRIMARY KEY,
            queried_target TEXT,
            FOREIGN KEY(event_id) REFERENCES events(event_id)
        );
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            created_at TEXT,
            actor_id TEXT,
            source_host TEXT,
            target_host TEXT,
            confidence REAL,
            severity TEXT,
            recommended_action TEXT,
            recommendation_reason TEXT,
            execution_mode TEXT DEFAULT 'SIMULATION_ONLY',
            payload TEXT
        );
        CREATE TABLE IF NOT EXISTS incident_events (
            incident_id TEXT,
            event_id TEXT,
            PRIMARY KEY(incident_id, event_id)
        );
        CREATE TABLE IF NOT EXISTS hypotheses (
            hypothesis_id TEXT,
            incident_id TEXT,
            description TEXT,
            confidence REAL,
            mitre_techniques TEXT,
            PRIMARY KEY(hypothesis_id, incident_id)
        );
        CREATE TABLE IF NOT EXISTS sse_results (
            sse_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT,
            hypothesis_id TEXT,
            feasibility TEXT,
            reason TEXT,
            payload TEXT
        );
        CREATE TABLE IF NOT EXISTS actions (
            action_id TEXT PRIMARY KEY,
            incident_id TEXT,
            action TEXT,
            target TEXT,
            score REAL,
            status TEXT,
            is_selected INTEGER DEFAULT 0,
            payload TEXT
        );
        CREATE TABLE IF NOT EXISTS cycles (
            cycle_id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT,
            started_at TEXT,
            finished_at TEXT,
            total_ms REAL,
            recommendation TEXT,
            severity TEXT,
            recommendation_reason TEXT,
            recommendation_confidence REAL,
            execution_mode TEXT DEFAULT 'SIMULATION_ONLY',
            payload TEXT
        );
        CREATE TABLE IF NOT EXISTS live_auth_contexts (
            context_key TEXT PRIMARY KEY,
            user_id TEXT,
            source_host TEXT,
            target_host TEXT,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            first_failed_at TEXT,
            last_event_at TEXT,
            threshold INTEGER NOT NULL,
            time_window_seconds INTEGER NOT NULL,
            state TEXT NOT NULL,
            payload TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_source ON events(telemetry_source);
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(confidence);
        CREATE INDEX IF NOT EXISTS idx_events_native_id ON events(native_event_id);
        CREATE INDEX IF NOT EXISTS idx_events_record_id ON events(event_record_id);
        CREATE INDEX IF NOT EXISTS idx_live_auth_contexts_user ON live_auth_contexts(user_id, source_host, target_host);
        """)
        _ensure_columns(conn, "events", {
            "native_event_id": "INTEGER",
            "event_record_id": "INTEGER",
            "severity": "TEXT",
            "recommended_action": "TEXT",
            "recommendation_reason": "TEXT",
            "execution_mode": "TEXT DEFAULT 'SIMULATION_ONLY'",
        })
        _ensure_columns(conn, "incidents", {
            "severity": "TEXT",
            "recommended_action": "TEXT",
            "recommendation_reason": "TEXT",
            "execution_mode": "TEXT DEFAULT 'SIMULATION_ONLY'",
        })
        _ensure_columns(conn, "actions", {"is_selected": "INTEGER DEFAULT 0"})
        _ensure_columns(conn, "cycles", {
            "severity": "TEXT",
            "recommendation_reason": "TEXT",
            "recommendation_confidence": "REAL",
            "execution_mode": "TEXT DEFAULT 'SIMULATION_ONLY'",
        })
        conn.commit()


def persist_event(event: dict, event_id: str):
    source = event.get("telemetry_source", "unknown")
    with _LOCK:
        conn = connect()
        conn.execute("""INSERT OR REPLACE INTO events
            (event_id,timestamp,telemetry_source,user_id,source_host,target_host,event_type,action,outcome,raw_time,payload,native_event_id,event_record_id,severity,recommended_action,recommendation_reason,execution_mode)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            event_id, str(event.get("timestamp") or event.get("time_raw")), source, event.get("user"), event.get("source"),
            event.get("target"), event.get("event_type"), event.get("action"), event.get("outcome"),
            str(event.get("time_raw")), json.dumps(event), event.get("event_id"), event.get("record_number"), event.get("severity"),
            event.get("recommended_action"), event.get("recommendation_reason"), "SIMULATION_ONLY",
        ))
        orientation = event.get("auth_orientation")
        if orientation == "Process":
            conn.execute("INSERT OR REPLACE INTO process_events(event_id,process_name) VALUES(?,?)", (event_id, event.get("process_name")))
        elif orientation == "DNS":
            conn.execute("INSERT OR REPLACE INTO dns_events(event_id,queried_target) VALUES(?,?)", (event_id, event.get("target")))
        elif orientation == "NetworkFlow":
            conn.execute("INSERT OR REPLACE INTO network_flows(event_id,protocol) VALUES(?,?)", (event_id, event.get("protocol")))
        else:
            conn.execute("INSERT OR REPLACE INTO auth_events(event_id,auth_type,logon_type,auth_orientation) VALUES(?,?,?,?)", (
                event_id, event.get("auth_type"), event.get("logon_type"), orientation,
            ))
        conn.commit()


def persist_incident(eio: dict):
    iid = eio["incident_id"]
    risk = eio.get("risk_indicators", {})
    with _LOCK:
        conn = connect()
        conn.execute("""INSERT OR REPLACE INTO incidents
            (incident_id,created_at,actor_id,source_host,target_host,confidence,severity,recommended_action,recommendation_reason,execution_mode,payload)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (
            iid, eio.get("enrichment_meta", {}).get("enriched_at"), eio.get("actor", {}).get("id"),
            eio.get("source_entity", {}).get("host_or_ip"), eio.get("target_entity", {}).get("host_or_ip"),
            risk.get("confidence_of_flags", 0), eio.get("severity"), eio.get("recommended_action"),
            eio.get("recommendation_reason"), "SIMULATION_ONLY", json.dumps(eio),
        ))
        for ev in eio.get("source_events", []):
            native_id = ev.get("event_id_native") or ev.get("event_id")
            row = conn.execute("SELECT event_id FROM events WHERE event_record_id=? ORDER BY rowid DESC LIMIT 1", (native_id,)).fetchone()
            event_ref = row[0] if row else str(ev.get("event_id"))
            conn.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)", (iid, event_ref))
        conn.commit()


def persist_reasoning(incident_id: str, reasoning):
    data = reasoning.model_dump(mode="json") if hasattr(reasoning, "model_dump") else reasoning
    with _LOCK:
        conn = connect()
        for h in data.get("hypotheses", []):
            conn.execute("INSERT OR REPLACE INTO hypotheses(hypothesis_id,incident_id,description,confidence,mitre_techniques) VALUES(?,?,?,?,?)", (
                h.get("id"), incident_id, h.get("description"), h.get("confidence"), json.dumps(h.get("mitre_techniques", [])),
            ))
        for s in data.get("structural_validation", []):
            conn.execute("INSERT INTO sse_results(incident_id,hypothesis_id,feasibility,reason,payload) VALUES(?,?,?,?,?)", (
                incident_id, s.get("hypothesis_id"), s.get("feasible"), s.get("reason"), json.dumps(s),
            ))
        selected = data.get("ranked_actions", [{}])[0].get("action") if data.get("ranked_actions") else None
        for idx, a in enumerate(data.get("ranked_actions", []), start=1):
            action_id = f"{incident_id}-{idx}-{a.get('action')}"
            conn.execute("INSERT OR REPLACE INTO actions(action_id,incident_id,action,target,score,status,is_selected,payload) VALUES(?,?,?,?,?,?,?,?)", (
                action_id, incident_id, a.get("action"), a.get("target"), a.get("composite_score"),
                "RECOMMENDED" if a.get("action") == selected else "CANDIDATE",
                1 if a.get("action") == selected else 0, json.dumps(a),
            ))
        t = data.get("timing_ms", {})
        conn.execute("INSERT INTO cycles(incident_id,started_at,finished_at,total_ms,recommendation,severity,recommendation_reason,recommendation_confidence,execution_mode,payload) VALUES(?,?,?,?,?,?,?,?,?,?)", (
            incident_id, None, None, t.get("total_ms"), data.get("recommendation"), data.get("severity"),
            data.get("recommendation_reason"), data.get("recommendation_confidence"), data.get("execution_mode", "SIMULATION_ONLY"), json.dumps(data),
        ))
        conn.execute("UPDATE incidents SET severity=?, recommended_action=?, recommendation_reason=?, execution_mode=? WHERE incident_id=?", (
            data.get("severity"), data.get("recommendation"), data.get("recommendation_reason"), data.get("execution_mode", "SIMULATION_ONLY"), incident_id
        ))
        conn.commit()


def persist_live_auth_context(context: dict) -> None:
    """Persist the current read-only Windows authentication correlation state."""
    key = context.get("context_key")
    if not key:
        return
    with _LOCK:
        # Tests and fresh installations may remove the SQLite file after the module
        # is imported. Ensure the full schema (including live_auth_contexts) exists
        # before writing the correlation state.
        init_db()
        conn = connect()
        conn.execute("""INSERT OR REPLACE INTO live_auth_contexts
            (context_key,user_id,source_host,target_host,failed_attempts,first_failed_at,last_event_at,threshold,time_window_seconds,state,payload)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (
            key, context.get("user_id"), context.get("source_host"), context.get("target_host"),
            int(context.get("failed_attempts", 0)), context.get("first_failed_at"), context.get("last_event_at"),
            int(context.get("threshold", 3)), int(context.get("time_window_seconds", 300)),
            context.get("state", "OBSERVING"), json.dumps(context),
        ))
        conn.commit()



def update_incident_recommendation(incident_id: str, reasoning) -> None:
    """Persist the latest advisory metadata on the correlated incident."""
    data = reasoning.model_dump(mode="json") if hasattr(reasoning, "model_dump") else reasoning
    with _LOCK:
        conn = connect()
        conn.execute(
            "UPDATE incidents SET severity=?, recommended_action=?, recommendation_reason=?, execution_mode=? WHERE incident_id=?",
            (data.get("severity"), data.get("recommendation"), data.get("recommendation_reason"), data.get("execution_mode", "SIMULATION_ONLY"), incident_id),
        )
        conn.commit()


def update_event_recommendation(incident_id: str | None, record_number: int | str | None, reasoning) -> None:
    """Persist the recommendation current when one raw event arrived.

    Keyed by (incident_id, record_number) so history is not overwritten across
    identical native event IDs, and never stamps ISOLATE_HOST onto a benign event.
    """
    data = reasoning.model_dump(mode="json") if hasattr(reasoning, "model_dump") else reasoning
    rec = data.get("recommendation", "MONITOR_ONLY")
    sev = data.get("severity", "LOW")
    reason_text = data.get("recommendation_reason", "")

    with _LOCK:
        conn = connect()
        rows = []
        if incident_id and record_number is not None:
            rows = conn.execute(
                "SELECT e.rowid, e.event_id, e.payload FROM events e JOIN incident_events ie ON e.event_id = ie.event_id WHERE ie.incident_id=? AND e.event_record_id=?",
                (str(incident_id), str(record_number))
            ).fetchall()
        if not rows and record_number is not None:
            rows = conn.execute(
                "SELECT rowid, event_id, payload FROM events WHERE event_record_id=? ORDER BY rowid DESC LIMIT 1",
                (str(record_number),)
            ).fetchall()

        for row in rows:
            rowid, ev_id, payload_str = row[0], row[1], row[2]
            is_threat = False
            try:
                ev_payload = json.loads(payload_str) if payload_str else {}
                seq = ev_payload.get("live_auth_sequence", {})
                det = ev_payload.get("details", {})
                is_threat = bool(
                    seq.get("threshold_met")
                    or det.get("suspicious_process")
                    or det.get("suspicious_network")
                    or (ev_payload.get("event_id") == 4625 and seq.get("failed_logons_last_window", 0) >= 3)
                )
            except Exception:
                pass

            if "ISOLATE_HOST" in str(rec) and not is_threat:
                conn.execute(
                    "UPDATE events SET severity='LOW', recommended_action=COALESCE(recommended_action, 'MONITOR_ONLY'), recommendation_reason=?, execution_mode='SIMULATION_ONLY' WHERE rowid=?",
                    (reason_text, rowid)
                )
            else:
                conn.execute(
                    "UPDATE events SET severity=?, recommended_action=?, recommendation_reason=?, execution_mode='SIMULATION_ONLY' WHERE rowid=?",
                    (sev, rec, reason_text, rowid)
                )
        conn.commit()



def query_table(table: str, limit: int = 50):
    allowed = {"events","auth_events","process_events","network_flows","dns_events","incidents","incident_events","hypotheses","sse_results","actions","cycles","live_auth_contexts"}
    if table not in allowed:
        raise ValueError("Invalid table")
    init_db()
    conn = connect()
    rows = [dict(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT ?", (max(1, min(int(limit), 500)),))]
    return rows


def reset_db():
    global _CONN
    with _LOCK:
        if _CONN is not None:
            try:
                _CONN.close()
            except Exception:
                pass
            _CONN = None
        if DB_PATH.exists():
            DB_PATH.unlink()
        init_db()
