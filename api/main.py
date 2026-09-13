"""
AgentSOC Dashboard API

Start:
    python api/main.py

Open:
    http://127.0.0.1:5000
"""

from __future__ import annotations

import os
import sys
import traceback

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
from reasoning.pipeline import run_reasoning
from action.playbook import generate_adaptive_playbook
from action.guardrails import evaluate_playbook_guardrails
from action.execution import execute_playbook, rollback_execution, get_audit_log, get_execution_record
from action.monitoring import observe_and_verify
from action.pipeline import run_sense_reason_act
from knowledge_store import store



FRONTEND = os.path.join(
    PROJECT_ROOT,
    "frontend",
)


app = Flask(__name__)

session = None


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
# RESET
# ---------------------------------------------------------------

@app.route(
    "/api/reset",
    methods=["POST"],
)
def reset():

    global session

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

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
    )