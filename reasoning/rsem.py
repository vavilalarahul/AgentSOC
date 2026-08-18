"""
reasoning/rsem.py

Risk Scoring and Evaluation Module (RSEM).
Ranks defensive actions to mitigate the identified threat while minimizing business disruption.

Design decisions:
- Deterministic, rule-based ranking (no LLM calls) to guarantee sub-millisecond execution.
- Evaluates candidate actions: ISOLATE_HOST, REVOKE_SESSION, RESTRICT_PRIVILEGES,
  ENABLE_MFA, QUARANTINE_ACCESS, MONITOR_ONLY.
- Computes containment and business disruption impact.
- Ranks using: composite_score = alpha * containment - beta * business_impact
- Tunable constants: ALPHA = 0.7, BETA = 0.3.
  - Raising ALPHA focuses on mitigation strength (containment) regardless of business pain.
  - Raising BETA focuses on minimizing disruption, favoring less invasive actions like MONITOR_ONLY.
"""

from __future__ import annotations

import time

from reasoning.schema import ActionType, RankedAction, Feasibility, StructuralValidation


# Named, tunable constants matching Eq. 1 of the paper
ALPHA = 0.7
BETA = 0.3

# Inherent containment strengths of actions
INHERENT_STRENGTHS = {
    ActionType.ISOLATE_HOST: 0.95,
    ActionType.REVOKE_SESSION: 0.85,
    ActionType.RESTRICT_PRIVILEGES: 0.80,
    ActionType.QUARANTINE_ACCESS: 0.70,
    ActionType.ENABLE_MFA: 0.60,
    ActionType.MONITOR_ONLY: 0.15,
}


def run_rsem(
    eio: dict,
    surviving_validations: list[StructuralValidation],
    hypotheses_map: dict
) -> tuple[list[RankedAction], str, float]:
    """
    Ranks applicable defensive actions based on the surviving threat hypotheses.
    Returns:
        (ranked_actions, top_recommendation_string, elapsed_ms)
    """
    start_time = time.perf_counter()

    # 1. Determine max confidence of surviving threat hypotheses
    surviving_hyps = []
    for val in surviving_validations:
        if val.feasible in (Feasibility.FEASIBLE, Feasibility.CONDITIONAL):
            hyp = hypotheses_map.get(val.hypothesis_id)
            if hyp:
                surviving_hyps.append(hyp)

    if not surviving_hyps:
        # No active threat hypothesis, only monitor
        elapsed = (time.perf_counter() - start_time) * 1000.0
        monitor_action = RankedAction(
            action=ActionType.MONITOR_ONLY,
            target=eio.get("target_entity", {}).get("host_or_ip", "unknown"),
            containment=0.15,
            business_impact=0.01,
            composite_score=ALPHA * 0.15 - BETA * 0.01
        )
        return [monitor_action], f"MONITOR_ONLY on {monitor_action.target}", elapsed

    max_confidence = max(h.confidence for h in surviving_hyps)

    # 2. Extract asset information for impact and applicability calculations
    actor_id = eio.get("actor", {}).get("id")
    actor_tier = eio.get("actor", {}).get("privilege_tier", 3)
    auth_strength = eio.get("actor", {}).get("auth_strength", "unknown")

    source_host = eio.get("source_entity", {}).get("host_or_ip")
    source_criticality = eio.get("source_entity", {}).get("criticality", 3)

    target_host = eio.get("target_entity", {}).get("host_or_ip")

    actions = []

    # ISOLATE_HOST: isolate source host
    containment_isolate = INHERENT_STRENGTHS[ActionType.ISOLATE_HOST] * max_confidence
    # Business impact scales with source asset criticality (e.g. workstation vs server)
    impact_isolate = source_criticality * 0.05
    score_isolate = ALPHA * containment_isolate - BETA * impact_isolate
    actions.append(
        RankedAction(
            action=ActionType.ISOLATE_HOST,
            target=source_host,
            containment=round(containment_isolate, 4),
            business_impact=round(impact_isolate, 4),
            composite_score=round(score_isolate, 4)
        )
    )

    # REVOKE_SESSION: revoke actor account session
    containment_revoke = INHERENT_STRENGTHS[ActionType.REVOKE_SESSION] * max_confidence
    # Disruption of account block scales with user privilege tier (tier 1 is most disruptive)
    impact_revoke = (6 - actor_tier) * 0.06
    score_revoke = ALPHA * containment_revoke - BETA * impact_revoke
    actions.append(
        RankedAction(
            action=ActionType.REVOKE_SESSION,
            target=actor_id,
            containment=round(containment_revoke, 4),
            business_impact=round(impact_revoke, 4),
            composite_score=round(score_revoke, 4)
        )
    )

    # RESTRICT_PRIVILEGES: restrict user permissions
    containment_restrict = INHERENT_STRENGTHS[ActionType.RESTRICT_PRIVILEGES] * max_confidence
    impact_restrict = (6 - actor_tier) * 0.05
    score_restrict = ALPHA * containment_restrict - BETA * impact_restrict
    actions.append(
        RankedAction(
            action=ActionType.RESTRICT_PRIVILEGES,
            target=actor_id,
            containment=round(containment_restrict, 4),
            business_impact=round(impact_restrict, 4),
            composite_score=round(score_restrict, 4)
        )
    )

    # QUARANTINE_ACCESS: restrict communication on network source
    containment_quarantine = INHERENT_STRENGTHS[ActionType.QUARANTINE_ACCESS] * max_confidence
    impact_quarantine = source_criticality * 0.04
    score_quarantine = ALPHA * containment_quarantine - BETA * impact_quarantine
    actions.append(
        RankedAction(
            action=ActionType.QUARANTINE_ACCESS,
            target=source_host,
            containment=round(containment_quarantine, 4),
            business_impact=round(impact_quarantine, 4),
            composite_score=round(score_quarantine, 4)
        )
    )

    # ENABLE_MFA: force MFA setup for the user (only if not already using strong auth)
    if auth_strength not in ("mfa", "cert"):
        containment_mfa = INHERENT_STRENGTHS[ActionType.ENABLE_MFA] * max_confidence
        impact_mfa = 0.10  # low impact, just authentication nudge
        score_mfa = ALPHA * containment_mfa - BETA * impact_mfa
        actions.append(
            RankedAction(
                action=ActionType.ENABLE_MFA,
                target=actor_id,
                containment=round(containment_mfa, 4),
                business_impact=round(impact_mfa, 4),
                composite_score=round(score_mfa, 4)
            )
        )

    # MONITOR_ONLY: low containment, near-zero impact
    containment_monitor = INHERENT_STRENGTHS[ActionType.MONITOR_ONLY] * max_confidence
    impact_monitor = 0.02
    score_monitor = ALPHA * containment_monitor - BETA * impact_monitor
    actions.append(
        RankedAction(
            action=ActionType.MONITOR_ONLY,
            target=target_host,
            containment=round(containment_monitor, 4),
            business_impact=round(impact_monitor, 4),
            composite_score=round(score_monitor, 4)
        )
    )

    # 3. Sort actions descending by composite score
    actions.sort(key=lambda a: a.composite_score, reverse=True)

    # Formulate top recommendation
    top_action = actions[0]
    recommendation = f"{top_action.action.value} on {top_action.target}"

    elapsed = (time.perf_counter() - start_time) * 1000.0
    return actions, recommendation, elapsed


if __name__ == "__main__":
    # Quick sanity check
    from reasoning.schema import AttackHypothesis
    mock_eio = {
        "actor": {"id": "user123", "privilege_tier": 2, "auth_strength": "password_only"},
        "source_entity": {"host_or_ip": "ws-fin-27", "criticality": 3},
        "target_entity": {"host_or_ip": "srv-fin-03"}
    }
    mock_validations = [
        StructuralValidation(hypothesis_id="H1", feasible=Feasibility.FEASIBLE, reason="ok"),
        StructuralValidation(hypothesis_id="H2", feasible=Feasibility.FEASIBLE, reason="ok"),
    ]
    mock_hyps = {
        "H1": AttackHypothesis(id="H1", description="desc", mitre_techniques=[], confidence=0.75, evidence=""),
        "H2": AttackHypothesis(id="H2", description="desc", mitre_techniques=[], confidence=0.70, evidence="")
    }
    actions, rec, elapsed = run_rsem(mock_eio, mock_validations, mock_hyps)
    print(f"RSEM complete in {elapsed:.4f} ms. Recommendation: {rec}")
    for act in actions:
        print(act)
