"""
action/pipeline.py

Sense-Reason-Act Complete Cycle Orchestrator.
Unifies all 8 stages of the AgentSOC operational workflow:
(1) Alert normalization & context enrichment (Perception Layer)
(2) Narrative Counterfactual Engine - NCE (Reasoning Layer)
(3) Structural Simulation Engine - SSE (Reasoning Layer)
(4) Risk Scoring and Evaluation Module - RSEM (Reasoning Layer)
(5) Adaptive Playbook Synthesis & Policy Guardrails Evaluation (Action Layer)
(6) Policy-Constrained Playbook Execution (Action Layer)
(7) Real-Time Monitoring & Post-Execution Verification (Action Layer)
(8) Dynamic Knowledge Store State Update (Supporting Component)
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from datetime import datetime, timezone

from action.execution import execute_playbook
from action.guardrails import evaluate_playbook_guardrails
from action.monitoring import observe_and_verify
from action.playbook import generate_adaptive_playbook
from action.schema import (
    AuthorizationStatus,
    SenseReasonActCycleResult,
)
from reasoning.pipeline import run_reasoning


def run_sense_reason_act(
    eio: dict,
    dry_run: bool = True,
    force_live: bool = False,
) -> SenseReasonActCycleResult:
    """
    Executes the continuous 8-step Sense-Reason-Act closed loop for a given
    Enriched Incident Object (EIO).
    """
    cycle_start = time.perf_counter()
    cycle_id = f"CYC-{uuid.uuid4().hex[:8].upper()}"
    incident_id = eio.get("incident_id", "INC-UNKNOWN")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Step 1: Perception Layer (Already embodied in the EIO structure)
    perception_summary = {
        "incident_id": incident_id,
        "actor": eio.get("actor", {}),
        "source": eio.get("source_entity", {}),
        "target": eio.get("target_entity", {}),
        "deviation_flags": eio.get("context", {}).get("deviation_flags", []),
        "risk_indicators": eio.get("risk_indicators", {}),
    }

    # Steps 2, 3, 4: Agentic Reasoning Layer (NCE -> SSE -> RSEM)
    reasoning_output = run_reasoning(eio)
    timing_ms = dict(reasoning_output.timing_ms)

    reasoning_summary = {
        "hypotheses_count": len(reasoning_output.hypotheses),
        "feasible_count": sum(1 for v in reasoning_output.structural_validation if v.feasible.value in ("feasible", "conditional")),
        "top_recommendation": reasoning_output.recommendation,
        "narrative": reasoning_output.narrative.model_dump(),
    }

    # Step 5A: Adaptive Playbook Synthesis (Action Layer)
    pb_start = time.perf_counter()
    playbook = generate_adaptive_playbook(eio, reasoning_output)
    pb_ms = (time.perf_counter() - pb_start) * 1000.0
    timing_ms["playbook_ms"] = round(pb_ms, 2)

    # Step 5B: Policy and Safety Guardrails Evaluation (Action Layer)
    gr_start = time.perf_counter()
    guardrails = evaluate_playbook_guardrails(playbook, eio)
    gr_ms = (time.perf_counter() - gr_start) * 1000.0
    timing_ms["guardrails_ms"] = round(gr_ms, 2)

    # Determine execution modality
    should_run_live = force_live or (not dry_run and guardrails.authorization_status == AuthorizationStatus.AUTONOMOUS_APPROVED)
    actual_dry_run = not should_run_live

    # Step 6: Policy-Constrained Playbook Execution (Action Layer)
    exec_start = time.perf_counter()
    approved_by = "HUMAN_ANALYST_OVERRIDE" if force_live else (
        "AUTONOMOUS_POLICY_GUARDRAILS" if guardrails.authorization_status == AuthorizationStatus.AUTONOMOUS_APPROVED else "DRY_RUN_SIMULATOR"
    )
    execution_record = execute_playbook(playbook, dry_run=actual_dry_run, approved_by=approved_by)
    exec_ms = (time.perf_counter() - exec_start) * 1000.0
    timing_ms["execution_ms"] = round(exec_ms, 2)

    # Steps 7 & 8: Real-Time Monitoring & Knowledge Store State Update (Supporting Components)
    mon_start = time.perf_counter()
    closed_loop = observe_and_verify(incident_id, execution_record, eio)
    mon_ms = (time.perf_counter() - mon_start) * 1000.0
    timing_ms["monitoring_ms"] = round(mon_ms, 2)

    total_cycle_ms = (time.perf_counter() - cycle_start) * 1000.0
    timing_ms["total_ms"] = round(total_cycle_ms, 2)

    return SenseReasonActCycleResult(
        cycle_id=cycle_id,
        incident_id=incident_id,
        timestamp=now_iso,
        perception_summary=perception_summary,
        reasoning_summary=reasoning_summary,
        playbook=playbook,
        guardrails=guardrails,
        execution=execution_record,
        closed_loop=closed_loop,
        timing_ms=timing_ms,
    )


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2:
        print("Usage: python -m action.pipeline <incident_id> [--live]")
        sys.exit(1)

    target_id = sys.argv[1]
    is_live = "--live" in sys.argv

    # Load from cached output or test fixture
    from perception.schema import EnrichedIncidentObject
    import os

    output_path = os.path.join(os.path.dirname(__file__), "..", "output", "eio_output.json")
    target_eio = None
    if os.path.exists(output_path):
        with open(output_path, "r") as f:
            eios = json.load(f)
            for item in eios:
                if item.get("incident_id") == target_id:
                    target_eio = item
                    break

    if not target_eio:
        # Golden fallback mock matching paper
        target_eio = {
            "incident_id": target_id,
            "actor": {"id": "user123", "privilege_tier": 2, "auth_strength": "password_only"},
            "source_entity": {"host_or_ip": "ws-fin-27", "criticality": 3, "network_zone": "corp-lan"},
            "target_entity": {"host_or_ip": "srv-fin-03", "criticality": 9, "network_zone": "prod-core", "protocol": "Kerberos"},
            "context": {"deviation_flags": ["unusual-TGT-request", "cross-tier-access"]},
            "event_statistics": {"failed_attempts": 3, "successful_attempts": 1, "total_raw_events_clustered": 4},
            "risk_indicators": {"cross_tier_access": True, "brute_force_pattern": True},
        }

    print(f"[*] Executing AgentSOC Sense-Reason-Act cycle for: {target_id} (Live={is_live})...")
    result = run_sense_reason_act(target_eio, dry_run=not is_live, force_live=is_live)

    print("\n" + "=" * 65)
    print(f"  [+] AgentSOC Closed-Loop Cycle: {result.cycle_id}")
    print(f"  Incident: {result.incident_id} | Time: {result.timing_ms['total_ms']} ms")
    print("=" * 65)
    print(f"  Top Recommendation: {result.reasoning_summary['top_recommendation']}")
    print(f"  Playbook Intent:    {result.playbook.primary_intent}")
    print(f"  Steps ({result.playbook.total_steps}):")
    for s in result.playbook.steps:
        print(f"    [{s.step_number}] {s.action.value} -> {s.target} (Contain: {s.containment*100:.0f}%, Disruption: {s.business_impact*100:.0f}%)")
    print(f"  Guardrails Status:  {result.guardrails.authorization_status.value}")
    print(f"  Execution Status:   {result.execution.status.value}")
    print(f"  Closed-Loop Status: {result.closed_loop.summary}")
    print("=" * 65 + "\n")

