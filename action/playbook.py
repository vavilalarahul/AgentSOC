"""
action/playbook.py

Adaptive Playbook Generator (Layer 3).
Synthesizes contextual, multi-step defensive workflows by pairing structurally
feasible attack paths from SSE with risk-ranked actions from RSEM.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from action.schema import (
    ActionPrimitive,
    PlaybookStep,
    AdaptivePlaybook,
)
from reasoning.schema import Feasibility, ReasoningOutput


# Mapping of action primitives to reverse/rollback operations
ROLLBACK_ACTIONS = {
    ActionPrimitive.ISOLATE_HOST: "UNISOLATE_HOST",
    ActionPrimitive.REVOKE_SESSION: "RESTORE_SESSION",
    ActionPrimitive.RESTRICT_PRIVILEGES: "RESTORE_PRIVILEGES",
    ActionPrimitive.ENABLE_MFA: "REVERT_MFA_REQUIREMENT",
    ActionPrimitive.QUARANTINE_ACCESS: "UNQUARANTINE_ACCESS",
    ActionPrimitive.MONITOR_ONLY: "RESET_TELEMETRY_INTERVAL",
}


def generate_adaptive_playbook(eio: dict, reasoning: ReasoningOutput) -> AdaptivePlaybook:
    """
    Synthesizes an AdaptivePlaybook tailored to the specific threat context,
    surviving hypotheses, and RSEM decision utility rankings.
    """
    incident_id = eio.get("incident_id", "INC-UNKNOWN")
    actor_id = eio.get("actor", {}).get("id", "unknown_user")
    src_host = eio.get("source_entity", {}).get("host_or_ip", "unknown_source")
    tgt_host = eio.get("target_entity", {}).get("host_or_ip", "unknown_target")
    tgt_crit = eio.get("target_entity", {}).get("criticality", 5)

    # 1. Identify surviving structurally feasible threat hypotheses
    val_map = {v.hypothesis_id: v.feasible for v in reasoning.structural_validation}
    surviving_threats = [
        h for h in reasoning.hypotheses
        if val_map.get(h.id) in (Feasibility.FEASIBLE, Feasibility.CONDITIONAL)
        and "benign" not in h.description.lower()
    ]

    has_lateral = any("lateral" in h.description.lower() for h in surviving_threats)
    has_priv_esc = any("privilege" in h.description.lower() or "escalation" in h.description.lower() for h in surviving_threats)
    has_brute = eio.get("risk_indicators", {}).get("brute_force_pattern", False)

    steps: list[PlaybookStep] = []
    step_num = 1

    # Look up ranked action scores from RSEM
    ranked_lookup = {r.action.value: r for r in reasoning.ranked_actions}

    def _get_scores(action_type: ActionPrimitive, fallback_contain: float, fallback_impact: float):
        entry = ranked_lookup.get(action_type.value)
        if entry:
            return entry.containment, entry.business_impact, entry.composite_score
        comp = round(0.7 * fallback_contain - 0.3 * fallback_impact, 3)
        return fallback_contain, fallback_impact, comp

    if not surviving_threats:
        # Benign or uncurated - passive monitoring workflow
        c, i, comp = _get_scores(ActionPrimitive.MONITOR_ONLY, 0.15, 0.01)
        steps.append(
            PlaybookStep(
                step_number=1,
                action=ActionPrimitive.MONITOR_ONLY,
                target=tgt_host,
                target_type="host",
                description=f"Maintain baseline passive telemetry for {tgt_host} (no active threat validated).",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.MONITOR_ONLY],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        primary_intent = "Passive Baseline Monitoring (Benign / Infeasible Threat)"

    elif has_lateral:
        # Multi-stage Lateral Movement Containment
        primary_intent = "Lateral Movement Containment and Identity Hardening"

        # Step 1: Isolate Source Workstation
        c, i, comp = _get_scores(ActionPrimitive.ISOLATE_HOST, 0.92, 0.15)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.ISOLATE_HOST,
                target=src_host,
                target_type="host",
                description=f"Sever network bridge on host {src_host} via EDR to prevent lateral pivoting, preserving management access.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.ISOLATE_HOST],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        # Step 2: Revoke Compromised Actor Session
        c, i, comp = _get_scores(ActionPrimitive.REVOKE_SESSION, 0.84, 0.30)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.REVOKE_SESSION,
                target=actor_id,
                target_type="user",
                description=f"Invalidate active Kerberos TGT and TGS tickets for {actor_id} in domain controller.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.REVOKE_SESSION],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        # Step 3: Enforce MFA
        c, i, comp = _get_scores(ActionPrimitive.ENABLE_MFA, 0.60, 0.20)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.ENABLE_MFA,
                target=actor_id,
                target_type="user",
                description=f"Require hardware token step-up authentication for {actor_id} before new tokens can be issued.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.ENABLE_MFA],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        # Step 4: Quarantine Access to Target Asset if Criticality >= 7
        if tgt_crit >= 7:
            c, i, comp = _get_scores(ActionPrimitive.QUARANTINE_ACCESS, 0.70, 0.35)
            steps.append(
                PlaybookStep(
                    step_number=step_num,
                    action=ActionPrimitive.QUARANTINE_ACCESS,
                    target=tgt_host,
                    target_type="host",
                    description=f"Apply microsegmentation firewall filter on high-criticality asset {tgt_host} (crit: {tgt_crit}/10).",
                    rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.QUARANTINE_ACCESS],
                    containment=c,
                    business_impact=i,
                    composite_score=comp,
                )
            )

    elif has_priv_esc:
        primary_intent = "Privilege Escalation Containment & Token Revocation"

        # Step 1: Restrict Privileges
        c, i, comp = _get_scores(ActionPrimitive.RESTRICT_PRIVILEGES, 0.80, 0.25)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.RESTRICT_PRIVILEGES,
                target=actor_id,
                target_type="user",
                description=f"Strip elevated admin and finance role tokens from {actor_id} pending SOC investigation.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.RESTRICT_PRIVILEGES],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        # Step 2: Revoke Session
        c, i, comp = _get_scores(ActionPrimitive.REVOKE_SESSION, 0.84, 0.30)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.REVOKE_SESSION,
                target=actor_id,
                target_type="user",
                description=f"Terminate active sessions for {actor_id}.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.REVOKE_SESSION],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        # Step 3: Enable MFA
        c, i, comp = _get_scores(ActionPrimitive.ENABLE_MFA, 0.60, 0.20)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.ENABLE_MFA,
                target=actor_id,
                target_type="user",
                description=f"Enforce mandatory multi-factor authentication for {actor_id}.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.ENABLE_MFA],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )

    else:
        # Generic suspicious anomalous authentication
        primary_intent = "Suspicious Authentication Investigation & Precautionary Lock"

        c, i, comp = _get_scores(ActionPrimitive.REVOKE_SESSION, 0.84, 0.30)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.REVOKE_SESSION,
                target=actor_id,
                target_type="user",
                description=f"Revoke active token sessions for {actor_id}.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.REVOKE_SESSION],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )
        step_num += 1

        c, i, comp = _get_scores(ActionPrimitive.ENABLE_MFA, 0.60, 0.20)
        steps.append(
            PlaybookStep(
                step_number=step_num,
                action=ActionPrimitive.ENABLE_MFA,
                target=actor_id,
                target_type="user",
                description=f"Enforce MFA challenge on next authentication attempt for {actor_id}.",
                rollback_action=ROLLBACK_ACTIONS[ActionPrimitive.ENABLE_MFA],
                containment=c,
                business_impact=i,
                composite_score=comp,
            )
        )

    # Compute aggregate workflow scores
    total_steps = len(steps)
    est_containment = max(s.containment for s in steps) if steps else 0.0
    proj_disruption = sum(s.business_impact for s in steps) / total_steps if steps else 0.0

    return AdaptivePlaybook(
        playbook_id=f"PB-{incident_id}",
        incident_id=incident_id,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        primary_intent=primary_intent,
        steps=steps,
        total_steps=total_steps,
        estimated_containment=round(est_containment, 3),
        projected_business_disruption=round(proj_disruption, 3),
        rollback_available=True,
    )
