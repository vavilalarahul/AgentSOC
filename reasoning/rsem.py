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

from reasoning.schema import ActionType, RankedAction, Feasibility, StructuralValidation, RSEMFormulaBreakdown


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
) -> tuple[list[RankedAction], str, RSEMFormulaBreakdown, float]:
    """
    Ranks applicable defensive actions based on the surviving threat hypotheses.
    Returns:
        (ranked_actions, top_recommendation_string, rsem_formula, elapsed_ms)
    """
    start_time = time.perf_counter()

    # 1. Determine max confidence of surviving threat hypotheses
    surviving_hyps = []
    for val in surviving_validations:
        if val.feasible in (Feasibility.FEASIBLE, Feasibility.CONDITIONAL):
            hyp = hypotheses_map.get(val.hypothesis_id)
            if hyp and "benign" not in hyp.description.lower():
                surviving_hyps.append(hyp)

    if not surviving_hyps:
        # No active threat hypothesis, only monitor
        elapsed = (time.perf_counter() - start_time) * 1000.0
        tgt = eio.get("target_entity", {}).get("host_or_ip", "unknown")
        comp_score = round(ALPHA * 0.15 - BETA * 0.01, 4)
        detail = f"{ALPHA:.2f} × 0.150 - {BETA:.2f} × 0.010 = {comp_score:.3f}"
        monitor_action = RankedAction(
            action=ActionType.MONITOR_ONLY,
            target=tgt,
            containment=0.15,
            business_impact=0.01,
            composite_score=comp_score,
            calculation_detail=detail
        )
        rsem_formula = RSEMFormulaBreakdown(
            alpha=ALPHA,
            beta=BETA,
            threat_confidence_used=0.0,
            action_evaluations=[{
                "action": "MONITOR_ONLY",
                "target": tgt,
                "containment": 0.15,
                "business_impact": 0.01,
                "composite_score": comp_score,
                "calculation": detail,
            }],
            calculation_steps=[
                "1. Threat Assessment: No structurally feasible threat hypotheses identified.",
                f"2. Objective Optimization: Utility U(MONITOR_ONLY) = {detail}",
                "3. Recommendation: Proceed with passive monitoring."
            ]
        )
        return [monitor_action], f"MONITOR_ONLY on {monitor_action.target}", rsem_formula, elapsed

    max_confidence = max(h.confidence for h in surviving_hyps)

    # 2. Extract asset information for impact and applicability calculations
    actor_id = eio.get("actor", {}).get("id")
    actor_tier = eio.get("actor", {}).get("privilege_tier", 3)
    auth_strength = eio.get("actor", {}).get("auth_strength", "unknown")

    source_host = eio.get("source_entity", {}).get("host_or_ip")
    source_criticality = eio.get("source_entity", {}).get("criticality", 3)

    target_host = eio.get("target_entity", {}).get("host_or_ip")

    actions = []
    action_evals = []

    # ISOLATE_HOST
    containment_isolate = INHERENT_STRENGTHS[ActionType.ISOLATE_HOST] * max_confidence
    impact_isolate = source_criticality * 0.05
    score_isolate = ALPHA * containment_isolate - BETA * impact_isolate
    calc_iso = f"{ALPHA:.2f} × {containment_isolate:.3f} - {BETA:.2f} × {impact_isolate:.3f} = {score_isolate:.3f}"
    actions.append(
        RankedAction(
            action=ActionType.ISOLATE_HOST,
            target=source_host,
            containment=round(containment_isolate, 4),
            business_impact=round(impact_isolate, 4),
            composite_score=round(score_isolate, 4),
            calculation_detail=calc_iso
        )
    )
    action_evals.append({
        "action": "ISOLATE_HOST",
        "target": source_host,
        "containment": round(containment_isolate, 4),
        "business_impact": round(impact_isolate, 4),
        "composite_score": round(score_isolate, 4),
        "calculation": calc_iso,
    })

    # REVOKE_SESSION
    containment_revoke = INHERENT_STRENGTHS[ActionType.REVOKE_SESSION] * max_confidence
    impact_revoke = (6 - actor_tier) * 0.06
    score_revoke = ALPHA * containment_revoke - BETA * impact_revoke
    calc_rev = f"{ALPHA:.2f} × {containment_revoke:.3f} - {BETA:.2f} × {impact_revoke:.3f} = {score_revoke:.3f}"
    actions.append(
        RankedAction(
            action=ActionType.REVOKE_SESSION,
            target=actor_id,
            containment=round(containment_revoke, 4),
            business_impact=round(impact_revoke, 4),
            composite_score=round(score_revoke, 4),
            calculation_detail=calc_rev
        )
    )
    action_evals.append({
        "action": "REVOKE_SESSION",
        "target": actor_id,
        "containment": round(containment_revoke, 4),
        "business_impact": round(impact_revoke, 4),
        "composite_score": round(score_revoke, 4),
        "calculation": calc_rev,
    })

    # RESTRICT_PRIVILEGES
    containment_restrict = INHERENT_STRENGTHS[ActionType.RESTRICT_PRIVILEGES] * max_confidence
    impact_restrict = (6 - actor_tier) * 0.05
    score_restrict = ALPHA * containment_restrict - BETA * impact_restrict
    calc_res = f"{ALPHA:.2f} × {containment_restrict:.3f} - {BETA:.2f} × {impact_restrict:.3f} = {score_restrict:.3f}"
    actions.append(
        RankedAction(
            action=ActionType.RESTRICT_PRIVILEGES,
            target=actor_id,
            containment=round(containment_restrict, 4),
            business_impact=round(impact_restrict, 4),
            composite_score=round(score_restrict, 4),
            calculation_detail=calc_res
        )
    )
    action_evals.append({
        "action": "RESTRICT_PRIVILEGES",
        "target": actor_id,
        "containment": round(containment_restrict, 4),
        "business_impact": round(impact_restrict, 4),
        "composite_score": round(score_restrict, 4),
        "calculation": calc_res,
    })

    # QUARANTINE_ACCESS
    containment_quarantine = INHERENT_STRENGTHS[ActionType.QUARANTINE_ACCESS] * max_confidence
    impact_quarantine = source_criticality * 0.04
    score_quarantine = ALPHA * containment_quarantine - BETA * impact_quarantine
    calc_quar = f"{ALPHA:.2f} × {containment_quarantine:.3f} - {BETA:.2f} × {impact_quarantine:.3f} = {score_quarantine:.3f}"
    actions.append(
        RankedAction(
            action=ActionType.QUARANTINE_ACCESS,
            target=source_host,
            containment=round(containment_quarantine, 4),
            business_impact=round(impact_quarantine, 4),
            composite_score=round(score_quarantine, 4),
            calculation_detail=calc_quar
        )
    )
    action_evals.append({
        "action": "QUARANTINE_ACCESS",
        "target": source_host,
        "containment": round(containment_quarantine, 4),
        "business_impact": round(impact_quarantine, 4),
        "composite_score": round(score_quarantine, 4),
        "calculation": calc_quar,
    })

    # ENABLE_MFA
    if auth_strength not in ("mfa", "cert"):
        containment_mfa = INHERENT_STRENGTHS[ActionType.ENABLE_MFA] * max_confidence
        impact_mfa = 0.10
        score_mfa = ALPHA * containment_mfa - BETA * impact_mfa
        calc_mfa = f"{ALPHA:.2f} × {containment_mfa:.3f} - {BETA:.2f} × {impact_mfa:.3f} = {score_mfa:.3f}"
        actions.append(
            RankedAction(
                action=ActionType.ENABLE_MFA,
                target=actor_id,
                containment=round(containment_mfa, 4),
                business_impact=round(impact_mfa, 4),
                composite_score=round(score_mfa, 4),
                calculation_detail=calc_mfa
            )
        )
        action_evals.append({
            "action": "ENABLE_MFA",
            "target": actor_id,
            "containment": round(containment_mfa, 4),
            "business_impact": round(impact_mfa, 4),
            "composite_score": round(score_mfa, 4),
            "calculation": calc_mfa,
        })

    # MONITOR_ONLY
    containment_monitor = INHERENT_STRENGTHS[ActionType.MONITOR_ONLY] * max_confidence
    impact_monitor = 0.02
    score_monitor = ALPHA * containment_monitor - BETA * impact_monitor
    calc_mon = f"{ALPHA:.2f} × {containment_monitor:.3f} - {BETA:.2f} × {impact_monitor:.3f} = {score_monitor:.3f}"
    actions.append(
        RankedAction(
            action=ActionType.MONITOR_ONLY,
            target=target_host,
            containment=round(containment_monitor, 4),
            business_impact=round(impact_monitor, 4),
            composite_score=round(score_monitor, 4),
            calculation_detail=calc_mon
        )
    )
    action_evals.append({
        "action": "MONITOR_ONLY",
        "target": target_host,
        "containment": round(containment_monitor, 4),
        "business_impact": round(impact_monitor, 4),
        "composite_score": round(score_monitor, 4),
        "calculation": calc_mon,
    })

    # 3. Sort actions descending by composite score
    actions.sort(key=lambda a: a.composite_score, reverse=True)

    # Formulate top recommendation
    top_action = actions[0]
    recommendation = f"{top_action.action.value} on {top_action.target}"

    calc_steps = [
        f"1. Threat Confidence Parameter: Max Surviving Confidence C_max = {max_confidence:.3f}",
        f"2. Objective Weighting Parameters: Alpha (Containment Weight) = {ALPHA:.2f}, Beta (Disruption Penalty) = {BETA:.2f}",
        f"3. Optimal Decision Selection: Argmax U(A) = '{top_action.action.value}' with Composite Score {top_action.composite_score:.3f}",
    ]

    rsem_formula = RSEMFormulaBreakdown(
        alpha=ALPHA,
        beta=BETA,
        threat_confidence_used=round(max_confidence, 4),
        action_evaluations=action_evals,
        calculation_steps=calc_steps,
    )

    elapsed = (time.perf_counter() - start_time) * 1000.0
    return actions, recommendation, rsem_formula, elapsed


if __name__ == "__main__":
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
    actions, rec, rsem_form, elapsed = run_rsem(mock_eio, mock_validations, mock_hyps)
    print(f"RSEM complete in {elapsed:.4f} ms. Recommendation: {rec}")
    for act in actions:
        print(act)

