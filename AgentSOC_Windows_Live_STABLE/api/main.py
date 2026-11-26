"""
AgentSOC Dashboard API

Start:
    python api/main.py

Open:
    http://127.0.0.1:5000 (or the port selected by START_AGENTSOC_WINDOWS.bat)
"""

from __future__ import annotations

import ctypes
import os
import socket
import sys
import threading
import time
import traceback
from datetime import datetime, timezone


def _is_windows_admin() -> bool:
    """Return whether the current process has an elevated Administrator token."""
    if os.name != "nt":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


from flask import (
    Flask,
    jsonify,
    request,
    send_from_directory,
)

PROJECT_ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
    )
)

if PROJECT_ROOT not in sys.path:
    sys.path.insert(
        0,
        PROJECT_ROOT,
    )

from perception.lanl_pipeline import LANLSession
from reasoning.pipeline import run_reasoning, run_deterministic_reasoning
from reasoning.rate_limiter import global_limiter, global_debouncer, global_llm_worker
from reasoning.llm_client import get_llm_status, probe_llm_connection
from action.playbook import generate_adaptive_playbook
from action.guardrails import evaluate_playbook_guardrails
from action.execution import execute_playbook, rollback_execution, get_audit_log, get_execution_record
from action.monitoring import observe_and_verify
from action.pipeline import run_sense_reason_act
from knowledge_store import store
from realtime.stream import RealtimeStream
from realtime.windows_eventlog import WindowsEventSource
from database import db as database



FRONTEND = os.path.join(
    PROJECT_ROOT,
    "frontend",
)


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB max body

session = None
live_stream = None
live_reasoned = set()
live_reasoning_cache = {}
live_event_counter = 0
connected_nodes = {}
nodes_lock = threading.Lock()
_ingest_ip_rate: dict[str, list[float]] = {}
_ip_rate_lock = threading.Lock()

try:
    global_llm_worker.start()
except Exception:
    pass


def _sanitize_fields(val: Any, max_len: int = 512) -> Any:
    """Recursively truncate string fields to max_len characters."""
    if isinstance(val, str):
        return val[:max_len]
    if isinstance(val, dict):
        return {str(k)[:max_len]: _sanitize_fields(v, max_len) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_fields(x, max_len) for x in val]
    return val


@app.after_request
def _cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With, X-AgentSOC-Token"
    return response


# ---------------------------------------------------------------
# FRONTEND
# ---------------------------------------------------------------

@app.route("/")
def index():

    return send_from_directory(
        FRONTEND,
        "index.html",
    )


# ---------------------------------------------------------------
# LLM STATUS
# ---------------------------------------------------------------

@app.route("/api/llm/status", methods=["GET"])
def llm_status():
    """Return safe LLM connectivity state for the floating dashboard indicator."""
    try:
        if request.args.get("probe", "0").lower() in {"1", "true", "yes"}:
            return jsonify(probe_llm_connection())
        return jsonify(get_llm_status())
    except Exception as exc:
        return jsonify({
            "state": "fallback",
            "provider": "agentrouter",
            "model": "AgentRouter Specialist Pool",
            "detail": f"AgentRouter status check failed: {exc}",
            "last_call": None,
        })


# ---------------------------------------------------------------
# START
# ---------------------------------------------------------------

@app.route(
    "/api/start",
    methods=["POST"],
)
def start():

    global session

    try:

        data = request.get_json(
            force=True
        ) or {}

        auth_source = (
            data.get("auth_source")
            or data.get("source")
            or ""
        ).strip()

        proc_source = (
            data.get("proc_source")
            or data.get("proc")
            or ""
        ).strip()

        flows_source = (
            data.get("flows_source")
            or data.get("flows")
            or ""
        ).strip()

        dns_source = (
            data.get("dns_source")
            or data.get("dns")
            or ""
        ).strip()

        redteam_source = (
            data.get("redteam_source")
            or data.get("redteam")
            or ""
        ).strip() or None

        end_time = int(
            data.get(
                "time_slice",
                500,
            )
        )

        if not (auth_source or proc_source or flows_source or dns_source or redteam_source):
            return jsonify(
                {
                    "error": "At least one telemetry dataset source is required (auth, proc, flows, dns, or redteam)."
                }
            ), 400

        if end_time < 0:
            return jsonify(
                {
                    "error": "time_slice must be >= 0"
                }
            ), 400

        # Close previous session
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

        # NEW SESSION = START FROM BEGINNING
        session = LANLSession(
            auth_source=auth_source,
            redteam_source=redteam_source,
            proc_source=proc_source,
            flows_source=flows_source,
            dns_source=dns_source,
            end_time_sec=end_time,
        )

        return jsonify(
            {
                "status":
                    "started",

                "time_range":
                    {
                        "start": 0,
                        "end": end_time,
                    },
            }
        )

    except Exception as exc:

        traceback.print_exc()

        return jsonify(
            {
                "error":
                    str(exc)
            }
        ), 500


# ---------------------------------------------------------------
# LOAD SLICE
# ---------------------------------------------------------------

@app.route(
    "/api/load_slice",
    methods=["POST"],
)
@app.route(
    "/api/slice",
    methods=["POST"],
)
def load_slice():

    global session

    if session is None:

        return jsonify(
            {
                "error":
                    "Start the pipeline first."
            }
        ), 400

    try:
        result = session.load_slice()
        result["all_eios"] = session.all_eios
        result["total_eios"] = len(session.all_eios)
        result["total_events"] = session.total_events
        result["true_positives"] = session.true_positives
        return jsonify(result)
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


# ---------------------------------------------------------------
# ALL EIOS LIST
# ---------------------------------------------------------------

@app.route("/api/eios")
def list_eios():
    if session is not None and getattr(session, "all_eios", None):
        return jsonify({
            "eios": session.all_eios,
            "total": len(session.all_eios),
            "total_events": session.total_events,
        })

    out_path = os.path.join(PROJECT_ROOT, "output", "eio_output.json")
    if os.path.exists(out_path):
        try:
            import json as _j
            with open(out_path, "r", encoding="utf-8") as f:
                eios = _j.load(f)
                return jsonify({"eios": eios, "total": len(eios), "total_events": len(eios)})
        except Exception:
            pass

    return jsonify({"eios": [], "total": 0, "total_events": 0})



# ---------------------------------------------------------------
# EIO DETAIL
# ---------------------------------------------------------------

@app.route(
    "/api/eio/<incident_id>"
)
def get_eio(incident_id):

    if session is None:

        return jsonify(
            {
                "error":
                    "No active session."
            }
        ), 400

    result = session.get_eio(
        incident_id
    )

    if result is None:

        return jsonify(
            {
                "error":
                    "EIO not found."
            }
        ), 404

    return jsonify(
        result
    )


# ---------------------------------------------------------------
# REASONING DETAIL
# ---------------------------------------------------------------

@app.route(
    "/api/reason/<incident_id>"
)
def get_reasoning(incident_id):

    if session is None:

        return jsonify(
            {
                "error":
                    "No active session."
            }
        ), 400

    target_eio = None
    for eio in session.all_eios:
        if eio.get("incident_id") == incident_id:
            target_eio = eio
            break

    if target_eio is None:

        return jsonify(
            {
                "error":
                    "EIO not found."
            }
        ), 404

    try:
        reasoning_output = run_reasoning(target_eio)
        return jsonify(
            reasoning_output.model_dump()
        )
    except Exception as exc:
        traceback.print_exc()
        return jsonify(
            {
                "error":
                    str(exc)
            }
        ), 500



# ---------------------------------------------------------------
# IKS
# ---------------------------------------------------------------

@app.route("/api/iks")
def get_iks():
    if session is not None:
        iks_data = session.get_iks()
        iks_data["dynamic_state"] = store.get_dynamic_state()
        try:
            from knowledge_store import graph
            g = graph.build_graph()
            iks_data["graph"] = {
                "node_count": g.number_of_nodes(),
                "edge_count": g.number_of_edges(),
            }
        except Exception:
            iks_data["graph"] = {"node_count": 50, "edge_count": 3}
        return jsonify(iks_data)

    from knowledge_store.store import _load_curated
    from knowledge_store import graph
    curated = _load_curated()
    dynamic = store.get_dynamic_state()
    try:
        g = graph.build_graph()
        graph_stats = {
            "node_count": g.number_of_nodes(),
            "edge_count": g.number_of_edges(),
        }
    except Exception:
        graph_stats = {"node_count": 50, "edge_count": 3}

    return jsonify({
        "users": curated.get("users", {}),
        "hosts": curated.get("hosts", {}),
        "network_edges": curated.get("network_edges", []),
        "group_memberships": curated.get("group_memberships", {}),
        "discovered_edges": [],
        "discovered_processes": [],
        "dynamic_state": dynamic,
        "graph": graph_stats,
        "counts": {
            "total_users": len(curated.get("users", {})),
            "discovered_users": 0,
            "total_hosts": len(curated.get("hosts", {})),
            "discovered_hosts": 0,
            "discovered_connections": 0,
            "discovered_processes": 0,
        }
    })




# ---------------------------------------------------------------
# REAL-TIME STREAMING
# ---------------------------------------------------------------

def _on_live_event(event: dict):
    global live_event_counter
    live_event_counter += 1
    event_id = f"RT-EVT-{live_event_counter:08d}"
    event["stream_event_id"] = event_id
    event["execution_mode"] = "SIMULATION_ONLY"
    database.persist_event(event, event_id)
    node_id = str(event.get("node_id") or event.get("source") or "LOCAL").strip().upper()
    with nodes_lock:
        if node_id in connected_nodes:
            connected_nodes[node_id]["event_count"] += 1
            connected_nodes[node_id]["last_seen"] = time.time()
            connected_nodes[node_id]["last_seen_iso"] = datetime.now(timezone.utc).isoformat()


def _apply_live_reasoning(iid: str, reasoning, cache_key: tuple | None = None, eio: dict | None = None) -> None:
    reasoning_data = reasoning.model_dump(mode="json") if hasattr(reasoning, "model_dump") else reasoning
    if cache_key:
        reasoning_data["_cache_key"] = cache_key
    live_reasoning_cache[iid] = reasoning_data
    live_reasoned.add(iid)
    database.persist_reasoning(iid, reasoning)
    database.update_incident_recommendation(iid, reasoning)
    if eio:
        source_events = eio.get("source_events", [])
        if source_events:
            rec_num = source_events[-1].get("record_number")
            database.update_event_recommendation(iid, rec_num, reasoning)
            if live_stream is not None:
                live_stream.annotate_latest_event(iid, rec_num, reasoning)


def _on_live_incident(eio: dict):
    global live_reasoning_cache
    database.persist_incident(eio)
    iid = eio.get("incident_id")
    if not iid:
        return

    # Reason once per newly observed cluster size. This lets a sequence such as
    # 4625 -> 4625 -> 4624 update the recommendation without executing it.
    event_count = eio.get("event_statistics", {}).get("total_raw_events_clustered", 0)
    cache_key = (iid, event_count)
    if live_reasoning_cache.get(iid, {}).get("_cache_key") == cache_key:
        return

    # 2.1 Risk gating: LLM-eligible only if confidence >= 0.45 or threat flags are present
    risk = eio.get("risk_indicators", {})
    ctx = eio.get("context", {})
    confidence = float(risk.get("confidence_of_flags") or 0.0)
    threat_flag_names = [
        "brute_force", "brute_force_pattern", "repeated_authentication_failures",
        "cross_tier", "cross_tier_access", "suspicious_process",
        "suspicious_network", "service_install", "service_installation"
    ]
    has_threat_flag = any(bool(risk.get(f)) for f in threat_flag_names) or any(
        any(tf in str(flag).lower() for tf in ["brute", "spray", "lateral", "tier", "suspicious", "service"])
        for flag in ctx.get("deviation_flags", [])
    )
    is_llm_eligible = (confidence >= 0.45) or has_threat_flag

    if not is_llm_eligible:
        reasoning = run_deterministic_reasoning(eio, reason="DETERMINISTIC_LOW_RISK")
        _apply_live_reasoning(iid, reasoning, cache_key, eio)
        return

    # 2.2 Debounce: at most one LLM call per incident every 10 s
    flags = list(ctx.get("deviation_flags", []))
    allow_call, debounced_reasoning = global_debouncer.should_call_llm(iid, event_count, flags)
    if not allow_call and debounced_reasoning:
        debounced_reasoning["_cache_key"] = cache_key
        live_reasoning_cache[iid] = debounced_reasoning
        return

    # Run initial deterministic reasoning immediately so ingestion and UI are never blocked
    initial_reasoning = run_deterministic_reasoning(eio, reason="PENDING_LLM_ANALYSIS")
    _apply_live_reasoning(iid, initial_reasoning, cache_key, eio)

    # 2.3 Background worker queue (max size 50, priority by risk)
    def _on_worker_complete(res):
        try:
            res_dict = res.model_dump(mode="json") if hasattr(res, "model_dump") else res
            global_debouncer.record_llm_call(iid, event_count, flags, res_dict)
            _apply_live_reasoning(iid, res, cache_key, eio)
        except Exception:
            traceback.print_exc()

    global_llm_worker.submit(eio, _on_worker_complete)


@app.route("/api/live/start", methods=["POST"])
def start_live_stream():
    global live_stream, live_reasoned, live_reasoning_cache
    try:
        data = request.get_json(force=True) or {}
        mode = str(data.get("mode", "replay")).lower()
        speed = float(data.get("speed", 20))
        if mode == "windows":
            sources = {"channel": (data.get("channel") or "Security").strip() or "Security"}
            if not _is_windows_admin():
                return jsonify({
                    "error": (
                        "Windows Security Live requires an elevated Administrator process. "
                        "Close this server and launch START_AGENTSOC_WINDOWS.bat, then approve the UAC prompt."
                    )
                }), 403
            # Preflight the Windows Security channel here so a missing pywin32
            # install or insufficient permissions are reported to the browser
            # immediately instead of becoming a silent background stream error.
            probe_channels = ["Security", "System"] if sources["channel"].lower() in {"security", "all", "security+system"} else [sources["channel"]]
            probes = [WindowsEventSource(channel=name) for name in probe_channels]
            try:
                for probe in probes:
                    probe.open()
            finally:
                for probe in probes:
                    probe.close()
        else:
            sources = {
                "auth": (data.get("auth_source") or "").strip(),
                "proc": (data.get("proc_source") or "").strip(),
                "flows": (data.get("flows_source") or "").strip(),
                "dns": (data.get("dns_source") or "").strip(),
            }
            sources = {k: v for k, v in sources.items() if v}
            if not sources:
                return jsonify({"error": "At least one source is required."}), 400
        if live_stream is not None:
            live_stream.stop()
        database.init_db()
        live_reasoned = set()
        live_reasoning_cache = {}
        live_stream = RealtimeStream(
            sources=sources,
            speed=speed,
            mode=mode,
            on_event=_on_live_event,
            on_incident=_on_live_incident,
        )
        live_stream.start()
        return jsonify({"status": "started", "mode": mode, "speed": speed, "sources": sources})
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/live/status")
def live_status():
    if live_stream is None:
        return jsonify({"status": "idle", "events_processed": 0, "incidents_emitted": 0, "latest_eios": [], "latest_events": []})
    return jsonify(live_stream.snapshot())


@app.route("/api/live/stop", methods=["POST"])
def stop_live_stream():
    global live_stream
    if live_stream is not None:
        live_stream.stop()
    return jsonify({"status": "stopped"})


@app.route("/api/live/eios")
def live_eios():
    if live_stream is None:
        return jsonify({"eios": [], "total": 0})
    eios = live_stream.latest_eios()
    return jsonify({"eios": eios, "total": len(eios)})


@app.route("/api/live/recommendations")
def live_recommendations():
    """Recommendation-only live output. No action execution is performed."""
    if live_stream is None:
        return jsonify({"recommendations": [], "total": 0, "execution_enabled": False})

    recommendations = []
    for eio in live_stream.latest_eios():
        iid = eio.get("incident_id")
        reasoning = live_reasoning_cache.get(iid)
        if not iid or not reasoning:
            continue
        recommendations.append({
            "incident_id": iid,
            "timestamp": eio.get("event_core", {}).get("timestamp"),
            "actor": eio.get("actor", {}).get("id"),
            "source": eio.get("source_entity", {}).get("host_or_ip"),
            "target": eio.get("target_entity", {}).get("host_or_ip"),
            "recommendation": reasoning.get("recommendation"),
            "severity": reasoning.get("severity", "LOW"),
            "recommendation_reason": reasoning.get("recommendation_reason", ""),
            "recommendation_confidence": reasoning.get("recommendation_confidence", 0),
            "execution_mode": "SIMULATION_ONLY",
            "ranked_actions": reasoning.get("ranked_actions", []),
            "reasoning_mode": reasoning.get("reasoning_mode"),
            "timing_ms": reasoning.get("timing_ms", {}),
        })
    return jsonify({"recommendations": recommendations[-50:], "total": len(recommendations), "execution_enabled": False})


@app.route("/api/live/reason/<incident_id>")
def live_reason(incident_id):
    if live_stream is None:
        return jsonify({"error": "Live stream is not running."}), 400
    for eio in live_stream.latest_eios():
        if eio.get("incident_id") == incident_id:
            reasoning = run_reasoning(eio)
            return jsonify({
                "incident_id": incident_id,
                "recommendation": reasoning.recommendation,
                "severity": reasoning.severity,
                "recommendation_reason": reasoning.recommendation_reason,
                "recommendation_confidence": reasoning.recommendation_confidence,
                "execution_mode": "SIMULATION_ONLY",
                "ranked_actions": [a.model_dump(mode="json") for a in reasoning.ranked_actions],
                "hypotheses": [h.model_dump(mode="json") for h in reasoning.hypotheses],
                "structural_validation": [v.model_dump(mode="json") for v in reasoning.structural_validation],
                "narrative": reasoning.narrative.model_dump(mode="json"),
                "timing_ms": reasoning.timing_ms,
                "execution_enabled": False,
            })
    return jsonify({"error": "Live incident not found."}), 404


def _ensure_live_stream_running():
    global live_stream, live_reasoned, live_reasoning_cache
    if live_stream is None:
        database.init_db()
        live_reasoned = set()
        live_reasoning_cache = {}
        live_stream = RealtimeStream(
            sources={"mode": "multi_node"},
            mode="multi_node",
            on_event=_on_live_event,
            on_incident=_on_live_incident,
        )
        live_stream.start()


@app.route("/api/live/ingest", methods=["POST", "OPTIONS"])
def live_ingest():
    """Ingest live telemetry events from remote endpoint shippers (multi-node Wi-Fi push)."""
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    expected_token = os.getenv("AGENTSOC_INGEST_KEY", "").strip()
    if expected_token:
        client_token = request.headers.get("X-AgentSOC-Token", "").strip()
        if client_token != expected_token:
            return jsonify({"error": "Unauthorized: invalid or missing X-AgentSOC-Token"}), 401

    remote_ip = request.remote_addr or "127.0.0.1"
    now = time.time()
    with _ip_rate_lock:
        timestamps = _ingest_ip_rate.setdefault(remote_ip, [])
        timestamps = [t for t in timestamps if now - t < 60.0]
        if len(timestamps) >= 120:
            _ingest_ip_rate[remote_ip] = timestamps
            return jsonify({"error": "Rate limit exceeded (120 req/min)"}), 429
        timestamps.append(now)
        _ingest_ip_rate[remote_ip] = timestamps

    global live_stream, live_event_counter
    try:
        raw_data = request.get_json(force=True) or {}
        if not isinstance(raw_data, dict):
            return jsonify({"error": "Invalid payload format"}), 400
        data = _sanitize_fields(raw_data, 512)
        node_id = str(data.get("node_id") or remote_ip).strip().upper()
        node_ip = str(data.get("node_ip") or remote_ip).strip()
        channel = str(data.get("channel") or "Security").strip()
        user = str(data.get("user") or "").strip()

        with nodes_lock:
            if node_id not in connected_nodes:
                connected_nodes[node_id] = {
                    "node_id": node_id,
                    "node_ip": node_ip,
                    "first_seen": datetime.now(timezone.utc).isoformat(),
                    "last_seen": time.time(),
                    "last_seen_iso": datetime.now(timezone.utc).isoformat(),
                    "event_count": 0,
                    "channels": set(),
                    "active_user": user or "unknown",
                    "is_server": False,
                }
            node_entry = connected_nodes[node_id]
            node_entry["last_seen"] = time.time()
            node_entry["last_seen_iso"] = datetime.now(timezone.utc).isoformat()
            node_entry["node_ip"] = node_ip
            if channel:
                node_entry["channels"].add(channel)
            if user:
                node_entry["active_user"] = user

        raw_events = data.get("events")
        if raw_events is None:
            if "event_id" in data or "action" in data or "event_type" in data:
                raw_events = [data]
            else:
                raw_events = []

        if not raw_events:
            return jsonify({
                "status": "ok",
                "message": "Heartbeat registered",
                "node_id": node_id,
                "ingested": 0,
            })

        _ensure_live_stream_running()

        ingested_count = 0
        for ev in raw_events:
            if not isinstance(ev, dict):
                continue
            ev["node_id"] = node_id
            ev["node_ip"] = node_ip
            if not ev.get("source") or ev.get("source") in ("LOCALHOST", "127.0.0.1", "-"):
                ev["source"] = node_id
            if not ev.get("target") or ev.get("target") in ("LOCALHOST", "127.0.0.1", "-"):
                ev["target"] = node_id
            if not ev.get("telemetry_source"):
                ev["telemetry_source"] = f"WINDOWS_{channel.upper().replace('/', '_').replace('-', '_')}_EVENTLOG" if channel else "WINDOWS_EVENTLOG"

            live_stream.ingest_event(ev)
            ingested_count += 1

        return jsonify({
            "status": "ok",
            "node_id": node_id,
            "ingested": ingested_count,
        })
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/live/nodes", methods=["GET", "OPTIONS"])
def live_nodes():
    """Return all connected endpoint nodes and their real-time telemetry activity."""
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    with nodes_lock:
        now = time.time()
        nodes_list = []
        for nid, info in connected_nodes.items():
            is_active = (now - info["last_seen"]) < 60
            channels = info.get("channels", [])
            channels_list = sorted(list(channels)) if isinstance(channels, (set, list)) else []
            nodes_list.append({
                "node_id": info["node_id"],
                "node_ip": info["node_ip"],
                "status": "ONLINE" if is_active else "IDLE",
                "first_seen": info.get("first_seen"),
                "last_seen_iso": info.get("last_seen_iso"),
                "seconds_since_ping": round(now - info["last_seen"], 1),
                "event_count": info.get("event_count", 0),
                "channels": channels_list,
                "active_user": info.get("active_user", "unknown"),
                "is_server": info.get("is_server", False),
            })
    return jsonify({
        "nodes": nodes_list,
        "total_nodes": len(nodes_list),
        "online_count": sum(1 for n in nodes_list if n["status"] == "ONLINE"),
    })


@app.route("/api/database/<table>")
def database_table(table):
    try:
        limit = int(request.args.get("limit", 50))
        return jsonify({"table": table, "rows": database.query_table(table, limit)})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


# ---------------------------------------------------------------
# RESET
# ---------------------------------------------------------------

@app.route(
    "/api/reset",
    methods=["POST"],
)
def reset():

    global session, live_stream, live_reasoned, live_reasoning_cache

    if live_stream is not None:
        try:
            live_stream.stop()
        except Exception:
            pass
        live_stream = None
    live_reasoned = set()
    live_reasoning_cache = {}

    if session is not None:

        try:
            session.close()
        except Exception:
            pass

    session = None

    return jsonify(
        {
            "status":
                "reset"
        }
    )


# ---------------------------------------------------------------
# ACTION & PLAYBOOK LAYER (Layer 3) & CLOSED-LOOP
# ---------------------------------------------------------------

def _find_eio(incident_id: str):
    if session is not None and getattr(session, "all_eios", None):
        for eio in session.all_eios:
            if eio.get("incident_id") == incident_id:
                return eio

    output_path = os.path.join(PROJECT_ROOT, "output", "eio_output.json")
    if os.path.exists(output_path):
        try:
            import json as _json
            with open(output_path, "r", encoding="utf-8") as f:
                for item in _json.load(f):
                    if item.get("incident_id") == incident_id:
                        return item
        except Exception:
            pass

    if incident_id == "INC-POC-001":
        return {
            "incident_id": "INC-POC-001",
            "schema_version": "2.0",
            "actor": {"id": "user123", "type": "user", "privilege_tier": 2, "department": "Finance", "auth_strength": "password_only"},
            "source_entity": {"host_or_ip": "ws-fin-27", "asset_type": "workstation", "criticality": 3, "network_zone": "corp-lan"},
            "target_entity": {"host_or_ip": "srv-fin-03", "asset_type": "server", "criticality": 9, "network_zone": "prod-core", "protocol": "Kerberos"},
            "context": {"historical_baseline": "No prior access to srv-fin-03", "deviation_flags": ["unusual-TGT-request", "cross-tier-access"], "attack_technique_hint": "T1110"},
            "event_statistics": {"failed_attempts": 3, "successful_attempts": 1, "total_raw_events_clustered": 4},
            "risk_indicators": {"cross_tier_access": True, "rare_event_for_actor": True, "brute_force_pattern": True, "confidence_of_flags": 0.87},
            "source_events": [{"event_id": "L1", "result": "Failure"}, {"event_id": "L2", "result": "Failure"}, {"event_id": "L3", "result": "Success"}]
        }
    return None


@app.route("/api/action/playbook/<incident_id>", methods=["GET", "POST"])
def get_playbook(incident_id):
    target_eio = _find_eio(incident_id)
    if not target_eio:
        return jsonify({"error": f"Incident {incident_id} not found."}), 404

    try:
        reasoning = run_reasoning(target_eio)
        playbook = generate_adaptive_playbook(target_eio, reasoning)
        guardrails = evaluate_playbook_guardrails(playbook, target_eio)
        return jsonify({
            "playbook": playbook.model_dump(),
            "guardrails": guardrails.model_dump(),
        })
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/action/execute", methods=["POST"])
def execute_action():
    try:
        if live_stream is not None and getattr(live_stream, "mode", "") == "windows":
            return jsonify({
                "error": "Action execution is disabled in Windows Live Recommendation mode. AgentSOC only recommends the defensive action."
            }), 403
        data = request.get_json(force=True) or {}
        incident_id = data.get("incident_id")
        dry_run = bool(data.get("dry_run", True))
        approved_by = data.get("approved_by", "SOC_ANALYST" if not dry_run else "AUTONOMOUS_POLICY_GUARDRAILS")

        target_eio = _find_eio(incident_id)
        if not target_eio:
            return jsonify({"error": f"Incident {incident_id} not found."}), 404

        reasoning = run_reasoning(target_eio)
        playbook = generate_adaptive_playbook(target_eio, reasoning)
        guardrails = evaluate_playbook_guardrails(playbook, target_eio)

        # Execute
        record = execute_playbook(playbook, dry_run=dry_run, approved_by=approved_by)
        feedback = observe_and_verify(incident_id, record, target_eio)

        return jsonify({
            "execution": record.model_dump(),
            "closed_loop": feedback.model_dump(),
            "guardrails": guardrails.model_dump(),
        })
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/action/rollback", methods=["POST"])
def rollback_action():
    try:
        if live_stream is not None and getattr(live_stream, "mode", "") == "windows":
            return jsonify({
                "error": "Action execution is disabled in Windows Live Recommendation mode. AgentSOC only recommends the defensive action."
            }), 403
        data = request.get_json(force=True) or {}
        execution_id = data.get("execution_id")
        if not execution_id:
            return jsonify({"error": "execution_id is required."}), 400

        record = rollback_execution(execution_id)
        return jsonify({
            "status": "rolled_back",
            "record": record.model_dump(),
        })
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/action/audit_log")
def list_audit_log():
    return jsonify({
        "records": get_audit_log()
    })


@app.route("/api/cycle/<incident_id>", methods=["GET", "POST"])
def run_full_cycle(incident_id):
    if live_stream is not None and getattr(live_stream, "mode", "") == "windows":
        return jsonify({
            "error": "Closed-loop action execution is disabled in Windows Live Recommendation mode. Use /api/live/reason/<incident_id> for reasoning and recommendation output."
        }), 403
    target_eio = _find_eio(incident_id)
    if not target_eio:
        return jsonify({"error": f"Incident {incident_id} not found."}), 404

    try:
        data = request.get_json(silent=True) or {}
        dry_run = bool(data.get("dry_run", True))
        force_live = bool(data.get("force_live", False))

        cycle_result = run_sense_reason_act(target_eio, dry_run=dry_run, force_live=force_live)
        return jsonify(cycle_result.model_dump())
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": str(exc)}), 500


@app.route("/api/state")
def get_dynamic_state():
    return jsonify(store.get_dynamic_state())


# ---------------------------------------------------------------
# RUN
# ---------------------------------------------------------------


if __name__ == "__main__":

    try:
        _port = int(os.environ.get("AGENTSOC_PORT", "5000"))
    except ValueError:
        _port = 5000

    _host = os.environ.get("AGENTSOC_HOST", "127.0.0.1")
    app.run(
        host=_host,
        port=_port,
        debug=False,
        use_reloader=False,
    )