"""
tests/test_reasoning.py

Golden test case for Layer 2 Agentic Reasoning Layer.
Reproduces and asserts the logic described in Tables III, IV, V, and VI
of the AgentSOC paper.
"""

from __future__ import annotations

import os
import time
import pytest

from reasoning.pipeline import run_reasoning
from reasoning.schema import Feasibility, ActionType


@pytest.fixture
def golden_eio_fixture():
    """
    Mock EIO matching Section IV-B of the AgentSOC paper:
    - User user123 (Finance, Tier 2, password_only auth strength)
    - Source ws-fin-27 (workstation, criticality 3, zone corp-lan)
    - Target srv-fin-03 (server, criticality 9, zone prod-core)
    - Brute-force pattern and cross-tier access risk flags
    """
    return {
        "incident_id": "INC-9999",
        "schema_version": "2.0",
        "ingestion": {
            "source_system": "LANL-auth-sim",
            "log_category": "auth",
            "raw_event_ref": "raw:user123:ws-fin-27:12345"
        },
        "event_core": {
            "timestamp": "2026-07-24T09:12:38Z",
            "event_time_raw": "12345",
            "event_type": "Authentication Attempt",
            "action": "login",
            "outcome": "success",
            "severity_raw": "medium"
        },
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
            "historical_baseline": "No prior access observed (0 prior accesses)",
            "deviation_flags": ["first_observed_user_destination_access", "critical_destination_asset", "brute-force-then-success"],
            "related_incident_ids": [],
            "attack_technique_hint": "T1110"
        },
        "event_statistics": {
            "observation_window": "5 minutes",
            "failed_attempts": 3,
            "successful_attempts": 1,
            "total_raw_events_clustered": 4
        },
        "risk_indicators": {
            "cross_tier_access": True,
            "off_hours": False,
            "geo_anomaly": False,
            "rare_event_for_actor": True,
            "brute_force_pattern": True,
            "confidence_of_flags": 0.87
        },
        "details": {
            "auth_protocol": "Kerberos",
            "logon_type": "Network",
            "ticket_type": "TGT"
        },
        "source_events": [
            {"event_id": "LANL-1", "event_time": "12320", "result": "Failure"},
            {"event_id": "LANL-2", "event_time": "12340", "result": "Failure"},
            {"event_id": "LANL-3", "event_time": "12345", "result": "Success"}
        ],
        "enrichment_meta": {
            "enriched_at": "2026-07-24T09:12:40Z",
            "enrichment_sources_used": ["IAM", "CMDB", "behavioral-baseline"],
            "enrichment_version": "2.0"
        }
    }


def test_offline_golden_pipeline_reproduction(monkeypatch, golden_eio_fixture):
    """
    Asserts offline reasoning fallback behaves exactly like Tables III-VI:
    1. Brute-force and cross-tier hypotheses are marked feasible.
    2. Benign/misconfiguration hypothesis is marked infeasible due to no service/task.
    3. Action ranking orders: ISOLATE ws-fin-27 > REVOKE user123/RESTRICT > MONITOR.
    4. Execution is sub-second.
    """
    # Force offline fallback mode by clearing API keys
    monkeypatch.setenv("AGENTROUTER_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")

    # Execute
    start_time = time.perf_counter()
    output = run_reasoning(golden_eio_fixture)
    elapsed = time.perf_counter() - start_time

    # 1. Assert timing constraints
    assert elapsed < 1.0, f"Offline pipeline run took too long: {elapsed:.2f} seconds"
    assert "nce_ms" in output.timing_ms
    assert "sse_ms" in output.timing_ms
    assert "rsem_ms" in output.timing_ms
    assert "total_ms" in output.timing_ms

    # 2. Assert Hypothesis generation (NCE Offline Fallback)
    # Fallback should produce brute force, lateral movement, and benign hypotheses.
    assert len(output.hypotheses) >= 2
    for h in output.hypotheses:
        assert h.fallback_used is True

    # Find the benign hypothesis
    benign_hyp = next((h for h in output.hypotheses if not h.mitre_techniques), None)
    assert benign_hyp is not None, "Benign explanation must be present in hypothesis set"

    # 3. Assert Structural Simulation Engine (SSE) classifications (Table IV)
    # The benign hypothesis must be marked INFEASIBLE (no service/task associated with user123)
    val_map = {val.hypothesis_id: val for val in output.structural_validation}
    assert benign_hyp.id in val_map
    assert val_map[benign_hyp.id].feasible == Feasibility.INFEASIBLE
    assert "No service/task associated with user123" in val_map[benign_hyp.id].reason

    # The attack hypothesis (e.g. credential misuse or lateral movement) must be FEASIBLE
    attack_hyp = next((h for h in output.hypotheses if h.mitre_techniques), None)
    assert attack_hyp.id in val_map
    assert val_map[attack_hyp.id].feasible == Feasibility.FEASIBLE
    assert "group allows" in val_map[attack_hyp.id].reason

    # 4. Assert RSEM Mitigation Ranking (Table V)
    # Ordering must be: ISOLATE_HOST on source > REVOKE_SESSION / RESTRICT_PRIVILEGES > MONITOR_ONLY
    ranked_types = [r.action for r in output.ranked_actions]

    # Verify ISOLATE_HOST is higher than account-disable mechanisms
    idx_isolate = ranked_types.index(ActionType.ISOLATE_HOST)
    idx_revoke = ranked_types.index(ActionType.REVOKE_SESSION)
    idx_restrict = ranked_types.index(ActionType.RESTRICT_PRIVILEGES)
    idx_monitor = ranked_types.index(ActionType.MONITOR_ONLY)

    assert idx_isolate < idx_revoke, "Isolate host must rank above revoke session"
    assert idx_revoke < idx_monitor, "Revoke session must rank above monitor only"
    assert idx_restrict < idx_monitor, "Restrict privileges must rank above monitor only"

    # 4. Assert RSEM Mitigation Ranking (Table V)
    # Ordering must be: ISOLATE_HOST on source > REVOKE_SESSION / RESTRICT_PRIVILEGES > MONITOR_ONLY
    ranked_action_names = [a.action for a in output.ranked_actions]
    assert ranked_action_names[0] == ActionType.ISOLATE_HOST
    assert ActionType.MONITOR_ONLY in ranked_action_names
    assert output.ranked_actions[-1].action == ActionType.MONITOR_ONLY

    # 5. Assert Top Recommendation String
    assert output.recommendation == "ISOLATE_HOST on ws-fin-27"

    # 6. Assert Grounded What/Why/How Narrative
    assert output.narrative.what_happened != ""
    assert "user123" in output.narrative.what_happened
    assert output.narrative.why_suspicious_or_benign != ""
    assert output.narrative.how_attack_progresses != ""
    assert output.narrative.how_to_remediate != ""

    # 7. Assert Explicit Mathematical Formulas at Each Level
    assert output.formulas.perception.final_score == pytest.approx(0.87, abs=0.01)
    assert len(output.formulas.perception.calculation_steps) >= 3
    assert len(output.formulas.nce.hypotheses_evaluation) >= 2
    assert output.formulas.sse.graph_reachability is True
    assert len(output.formulas.rsem.action_evaluations) >= 4
    assert output.formulas.rsem.alpha == 0.70
    assert output.formulas.rsem.beta == 0.30
    assert output.ranked_actions[0].calculation_detail != ""


@pytest.mark.skipif(
    not os.getenv("AGENTROUTER_API_KEY"),
    reason="Live AgentRouter tests require AGENTROUTER_API_KEY environment variable"
)
def test_live_agentrouter_pipeline_path(golden_eio_fixture):
    """
    Live test against configured AgentRouter MCP endpoint.
    Verifies that the specialist agent generates valid AttackHypotheses that pass pydantic validation.
    """
    output = run_reasoning(golden_eio_fixture)
    assert output.incident_id == "INC-9999"
    assert len(output.hypotheses) >= 2
    assert output.narrative.what_happened != ""
    assert output.formulas.rsem.threat_confidence_used > 0
    if output.reasoning_mode == "AGENTROUTER_SPECIALIST":
        for h in output.hypotheses:
            assert h.fallback_used is False, "Fallback should not be used when AgentRouter responds successfully"
    else:
        assert output.reasoning_mode == "OFFLINE_FALLBACK"


def test_agentrouter_provider_configuration(monkeypatch):
    import reasoning.agentrouter_client as ar_module
    import reasoning.llm_client as client

    monkeypatch.setenv("LLM_PROVIDER", "agentrouter")
    monkeypatch.setenv("AGENTROUTER_API_KEY", "test-agentrouter-key")
    monkeypatch.setenv("AGENTROUTER_URL", "https://www.agent-router.org/mcp")

    class FakeResponse:
        status_code = 200
        text = ''
        def json(self):
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{"type": "text", "text": "ACK"}]
                }
            }

    def fake_post(url, headers, json, timeout):
        assert url == "https://www.agent-router.org/mcp"
        assert headers["Authorization"] == "Bearer test-agentrouter-key"
        assert json["method"] == "tools/call"
        return FakeResponse()

    monkeypatch.setattr(ar_module.requests, "post", fake_post)
    # Reset client api_key so it re-reads from env
    client.agentrouter_client.api_key = "test-agentrouter-key"
    client.agentrouter_client.base_url = "https://www.agent-router.org/mcp"

    result, error = client.send_chat_completion([{"role": "user", "content": "ACK"}])
    assert result == "ACK"
    assert error is None

