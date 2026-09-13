"""
action/guardrails.py

Policy and Safety Guardrails (Layer 3).
Evaluates synthesized playbooks against business impact thresholds, operational
dependencies, and compliance requirements before execution authorization.
"""

from __future__ import annotations

from typing import Any
from action.schema import (
    ActionPrimitive,
    AdaptivePlaybook,
    AuthorizationStatus,
    GuardrailEvaluation,
)


# Configurable enterprise policy thresholds
MAX_AUTONOMOUS_DISRUPTION = 0.35
MAX_AUTONOMOUS_SINGLE_IMPACT = 0.40
CRITICAL_ASSET_THRESHOLD = 8
RESTRICTED_ADMIN_TIERS = {0, 1}


def evaluate_playbook_guardrails(
    playbook: AdaptivePlaybook,
    eio: dict
) -> GuardrailEvaluation:
    """
    Evaluates each step and the cumulative impact of an AdaptivePlaybook against
    enterprise safety policies. Determines whether the playbook can execute
    autonomously or must be escalated to a human analyst.
    """
    policy_checks: list[dict[str, Any]] = []
    threshold_exceeded = False
    escalation_reasons: list[str] = []

    actor_tier = eio.get("actor", {}).get("privilege_tier", 2)
    src_crit = eio.get("source_entity", {}).get("criticality", 3)
    tgt_crit = eio.get("target_entity", {}).get("criticality", 5)

    max_crit_touched = max(src_crit, tgt_crit)
    max_impact = max((s.business_impact for s in playbook.steps), default=0.0)

    # 1. Check aggregate business disruption threshold
    check_agg_impact = playbook.projected_business_disruption <= MAX_AUTONOMOUS_DISRUPTION
    policy_checks.append({
        "rule": "MAX_AGGREGATE_DISRUPTION",
        "threshold": MAX_AUTONOMOUS_DISRUPTION,
        "actual": playbook.projected_business_disruption,
        "passed": check_agg_impact,
        "description": "Aggregate projected business disruption across all playbook steps must remain within limits."
    })
    if not check_agg_impact:
        threshold_exceeded = True
        escalation_reasons.append(
            f"Aggregate disruption ({playbook.projected_business_disruption:.2f}) exceeds autonomous limit ({MAX_AUTONOMOUS_DISRUPTION:.2f})."
        )

    # 2. Check maximum single step business impact
    check_single_impact = max_impact <= MAX_AUTONOMOUS_SINGLE_IMPACT
    policy_checks.append({
        "rule": "MAX_SINGLE_ACTION_IMPACT",
        "threshold": MAX_AUTONOMOUS_SINGLE_IMPACT,
        "actual": max_impact,
        "passed": check_single_impact,
        "description": "No individual action may exceed the maximum disruption threshold without analyst concurrence."
    })
    if not check_single_impact:
        threshold_exceeded = True
        escalation_reasons.append(
            f"Step impact ({max_impact:.2f}) exceeds single-action autonomous limit ({MAX_AUTONOMOUS_SINGLE_IMPACT:.2f})."
        )

    # 3. Check for direct containment on mission-critical target servers
    direct_crit_server_isolation = False
    for step in playbook.steps:
        if step.action == ActionPrimitive.ISOLATE_HOST and step.target == eio.get("target_entity", {}).get("host_or_ip"):
            if tgt_crit >= CRITICAL_ASSET_THRESHOLD:
                direct_crit_server_isolation = True

    policy_checks.append({
        "rule": "CRITICAL_SERVER_ISOLATION_GUARD",
        "threshold": CRITICAL_ASSET_THRESHOLD,
        "target_criticality": tgt_crit,
        "passed": not direct_crit_server_isolation,
        "description": "Direct isolation of high-criticality core servers requires human analyst authorization."
    })
    if direct_crit_server_isolation:
        threshold_exceeded = True
        escalation_reasons.append(
            f"Action proposes direct isolation of critical production asset (criticality {tgt_crit}/10)."
        )

    # 4. Check for high-privilege administrative accounts (Tier 0 / Tier 1)
    high_priv_action = False
    if actor_tier in RESTRICTED_ADMIN_TIERS:
        for step in playbook.steps:
            if step.action in (ActionPrimitive.REVOKE_SESSION, ActionPrimitive.RESTRICT_PRIVILEGES):
                high_priv_action = True

    policy_checks.append({
        "rule": "TIER0_TIER1_ADMIN_ESCALATION",
        "restricted_tiers": list(RESTRICTED_ADMIN_TIERS),
        "actor_tier": actor_tier,
        "passed": not high_priv_action,
        "description": "Remediating Tier 0 / Tier 1 domain administrators requires explicit SOC lead sign-off."
    })
    if high_priv_action:
        threshold_exceeded = True
        escalation_reasons.append(
            f"Remediation targets high-privilege account (Tier {actor_tier}). Analyst oversight required."
        )

    # 5. Determine authorization outcome
    if threshold_exceeded:
        status = AuthorizationStatus.ESCALATED_TO_ANALYST
        requires_human = True
        rationale = "Guardrails violated: " + "; ".join(escalation_reasons)
    else:
        status = AuthorizationStatus.AUTONOMOUS_APPROVED
        requires_human = False
        rationale = (
            f"All policy guardrails satisfied. Projected disruption ({playbook.projected_business_disruption:.2f}) "
            f"is below threshold ({MAX_AUTONOMOUS_DISRUPTION:.2f}). Safe for autonomous execution."
        )

    return GuardrailEvaluation(
        incident_id=playbook.incident_id,
        playbook_id=playbook.playbook_id,
        authorization_status=status,
        max_criticality_touched=max_crit_touched,
        max_business_impact=max_impact,
        threshold_exceeded=threshold_exceeded,
        policy_checks=policy_checks,
        decision_rationale=rationale,
        requires_human_approval=requires_human,
    )
