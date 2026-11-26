"""
tests/test_action.py

Unit and integration tests for Layer 3 (Action & Playbook Layer) and the
continuous Sense-Reason-Act closed-loop architecture.
"""

from __future__ import annotations

import pytest
import time
from action.schema import (
    ActionPrimitive,
    AuthorizationStatus,
    ExecutionStatus,
)
from action.playbook import generate_adaptive_playbook
from action.guardrails import evaluate_playbook_guardrails
from action.execution import execute_playbook, rollback_execution, get_audit_log
from action.monitoring import observe_and_verify
from action.pipeline import run_sense_reason_act
from knowledge_store import store
from reasoning.pipeline import run_reasoning


@pytest.fixture
def poc_incident_fixture():
    """Matches Table II of the AgentSOC paper."""
    return {
        "incident_id": "INC-POC-001",
        "schema_version": "2.0",
        "actor": {
            "id": "user123",
            "type": "user",
            "privilege_tier": 2,
            "department": "Finance",
            "auth_strength": "password_only"
        },
        "source_entity": {
            "host_or_ip": "ws-fin-27",
            "asset_type": "workstation",
            "criticality": 3,
            "network_zone": "corp-lan"
        },
        "target_entity": {
            "host_or_ip": "srv-fin-03",
            "asset_type": "server",
            "criticality": 9,
            "network_zone": "prod-core",
            "protocol": "Kerberos"
        },
        "context": {
            "historical_baseline": "No prior access to srv-fin-03",
            "deviation_flags": ["unusual-TGT-request", "cross-tier-access", "brute-force-then-success"],
            "attack_technique_hint": "T1110"
        },
        "event_statistics": {
            "failed_attempts": 3,
            "successful_attempts": 1,
            "total_raw_events_clustered": 4
        },
        "risk_indicators": {
            "cross_tier_access": True,
            "rare_event_for_actor": True,
            "brute_force_pattern": True,
            "confidence_of_flags": 0.87
        },
        "source_events": [
            {"event_id": "L1", "result": "Failure"},
            {"event_id": "L2", "result": "Failure"},
            {"event_id": "L3", "result": "Success"}
        ]
    }


def test_adaptive_playbook_generation(poc_incident_fixture, monkeypatch):
    """Verifies that an adaptive multi-step playbook is synthesized from the reasoning output."""
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    reasoning = run_reasoning(poc_incident_fixture)
    playbook = generate_adaptive_playbook(poc_incident_fixture, reasoning)

    assert playbook.incident_id == "INC-POC-001"
    assert playbook.total_steps >= 3
    assert "Lateral Movement" in playbook.primary_intent or "Containment" in playbook.primary_intent

    # Step 1 should isolate workstation
    assert playbook.steps[0].action == ActionPrimitive.ISOLATE_HOST
    assert playbook.steps[0].target == "ws-fin-27"
    assert playbook.steps[0].rollback_action == "UNISOLATE_HOST"

    # Step 2 should revoke compromised user session
    assert playbook.steps[1].action == ActionPrimitive.REVOKE_SESSION
    assert playbook.steps[1].target == "user123"
    assert playbook.steps[1].rollback_action == "RESTORE_SESSION"

    # Step 3 should enable MFA
    assert playbook.steps[2].action == ActionPrimitive.ENABLE_MFA
    assert playbook.steps[2].target == "user123"

    assert playbook.estimated_containment >= 0.70
    assert playbook.projected_business_disruption <= 0.35


def test_policy_guardrails_evaluation(poc_incident_fixture, monkeypatch):
    """Verifies policy guardrail classification: autonomous approval vs escalation."""
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    reasoning = run_reasoning(poc_incident_fixture)
    playbook = generate_adaptive_playbook(poc_incident_fixture, reasoning)
    evaluation = evaluate_playbook_guardrails(playbook, poc_incident_fixture)

    # Workstation isolation and user revocation are within policy limits
    assert evaluation.authorization_status == AuthorizationStatus.AUTONOMOUS_APPROVED
    assert evaluation.requires_human_approval is False
    assert len(evaluation.policy_checks) >= 4

    # Now create a risky playbook targeting critical database directly
    from action.schema import PlaybookStep
    risky_step = PlaybookStep(
        step_number=1,
        action=ActionPrimitive.ISOLATE_HOST,
        target="srv-fin-03",  # Criticality 9!
        target_type="host",
        description="Direct shutdown of finance DB",
        rollback_action="UNISOLATE_HOST",
        containment=0.95,
        business_impact=0.85,
        composite_score=0.41,
    )
    risky_playbook = playbook.model_copy(update={"steps": [risky_step], "projected_business_disruption": 0.85})
    risky_eval = evaluate_playbook_guardrails(risky_playbook, poc_incident_fixture)

    # Should escalate to human analyst
    assert risky_eval.authorization_status == AuthorizationStatus.ESCALATED_TO_ANALYST
    assert risky_eval.requires_human_approval is True
    assert risky_eval.threshold_exceeded is True


def test_dry_run_execution_and_rollback(poc_incident_fixture, monkeypatch):
    """Tests dry-run execution, live execution state change, and subsequent rollback."""
    store.reset_dynamic_state()
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    reasoning = run_reasoning(poc_incident_fixture)
    playbook = generate_adaptive_playbook(poc_incident_fixture, reasoning)

    # 1. Test Dry-Run
    dry_rec = execute_playbook(playbook, dry_run=True)
    assert dry_rec.status == ExecutionStatus.DRY_RUN
    assert dry_rec.dry_run is True
    assert len(dry_rec.steps_executed) == playbook.total_steps
    # In dry-run, knowledge store state should NOT mutate
    assert store.get_host_status("ws-fin-27") == "ACTIVE"

    # 2. Test Live Execution
    live_rec = execute_playbook(playbook, dry_run=False, approved_by="ANALYST_APPROVE_TEST")
    assert live_rec.status == ExecutionStatus.SUCCESS
    assert live_rec.dry_run is False
    assert store.get_host_status("ws-fin-27") == "ISOLATED"
    assert store.get_user_status("user123") in ("SESSION_REVOKED", "MFA_ENFORCED")


    # 3. Test Rollback
    rollback_rec = rollback_execution(live_rec.execution_id)
    assert rollback_rec.status == ExecutionStatus.ROLLED_BACK
    assert store.get_host_status("ws-fin-27") == "ACTIVE"
    assert store.get_user_status("user123") == "ACTIVE"


def test_closed_loop_feedback(poc_incident_fixture, monkeypatch):
    """Tests real-time monitoring and closed-loop knowledge store validation."""
    store.reset_dynamic_state()
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    reasoning = run_reasoning(poc_incident_fixture)
    playbook = generate_adaptive_playbook(poc_incident_fixture, reasoning)
    live_rec = execute_playbook(playbook, dry_run=False)

    feedback = observe_and_verify("INC-POC-001", live_rec, poc_incident_fixture)
    assert feedback.threat_contained is True
    assert feedback.drift_detected is False
    assert len(feedback.knowledge_store_mutations) >= 1
    assert "Threat progression halted" in feedback.summary


def test_end_to_end_sense_reason_act_cycle(poc_incident_fixture, monkeypatch):
    """
    Tests the complete continuous 8-step Sense-Reason-Act loop (Paper Section III-E).
    Asserts sub-second performance (< 1000 ms) and all stages present.
    """
    store.reset_dynamic_state()
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    start = time.perf_counter()
    cycle = run_sense_reason_act(poc_incident_fixture, dry_run=True)
    duration = time.perf_counter() - start

    assert duration < 1.0, f"Cycle took {duration:.2f}s, expected sub-second runtime"
    assert cycle.incident_id == "INC-POC-001"
    assert "ISOLATE_HOST" in cycle.reasoning_summary["top_recommendation"]
    assert cycle.playbook.total_steps >= 3
    assert cycle.guardrails.authorization_status == AuthorizationStatus.AUTONOMOUS_APPROVED
    assert cycle.execution.status == ExecutionStatus.DRY_RUN
    assert cycle.closed_loop.threat_contained is True

    # Assert Table VI timing metric coverage
    assert "nce_ms" in cycle.timing_ms
    assert "sse_ms" in cycle.timing_ms
    assert "rsem_ms" in cycle.timing_ms
    assert "playbook_ms" in cycle.timing_ms
    assert "guardrails_ms" in cycle.timing_ms
    assert "execution_ms" in cycle.timing_ms
    assert "monitoring_ms" in cycle.timing_ms
    assert "total_ms" in cycle.timing_ms
