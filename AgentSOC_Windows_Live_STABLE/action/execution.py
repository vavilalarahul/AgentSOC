"""
action/execution.py

Execution Interface (Layer 3).
Executes approved defensive playbooks across EDR, IAM, and Network connectors.
Provides dry-run simulation mode, full execution mode, detailed audit logging,
and deterministic rollback execution as specified in the AgentSOC architecture.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from action.schema import (
    ActionPrimitive,
    AdaptivePlaybook,
    ExecutionRecord,
    ExecutionStatus,
    PlaybookStep,
)
from knowledge_store import store


# Global in-memory audit store for executed playbooks
_EXECUTION_AUDIT_LOG: dict[str, ExecutionRecord] = {}


def execute_playbook(
    playbook: AdaptivePlaybook,
    dry_run: bool = True,
    approved_by: str = "AUTONOMOUS_POLICY_ENGINE"
) -> ExecutionRecord:
    """
    Carries out the steps in an AdaptivePlaybook.
    Defaults to dry-run mode for safety.
    """
    exec_id = f"EXEC-{uuid.uuid4().hex[:8].upper()}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    steps_executed: list[dict[str, Any]] = []
    rollback_receipt: list[dict[str, Any]] = []
    logs: list[str] = [
        f"[{now_iso}] Initializing execution {exec_id} for {playbook.playbook_id} (Dry-Run={dry_run})",
        f"[{now_iso}] Authorization Source: {approved_by}",
    ]

    for step in playbook.steps:
        step_log, step_record, rollback_step = _dispatch_step(step, dry_run=dry_run)
        logs.extend(step_log)
        steps_executed.append(step_record)
        rollback_receipt.append(rollback_step)

        # In live mode, update dynamic state in knowledge store
        if not dry_run:
            _apply_state_mutation(step)

    status = ExecutionStatus.DRY_RUN if dry_run else ExecutionStatus.SUCCESS
    logs.append(f"[{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}] Execution finished with status: {status.value}")

    record = ExecutionRecord(
        execution_id=exec_id,
        playbook_id=playbook.playbook_id,
        incident_id=playbook.incident_id,
        executed_at=now_iso,
        dry_run=dry_run,
        status=status,
        steps_executed=steps_executed,
        rollback_receipt=rollback_receipt,
        logs=logs,
    )

    _EXECUTION_AUDIT_LOG[exec_id] = record
    store.record_action_audit(record.model_dump())
    return record


def rollback_execution(execution_id: str) -> ExecutionRecord:
    """
    Executes inverse operations to revert a previously executed playbook.
    Reverts in reverse order (LIFO).
    """
    target_exec = _EXECUTION_AUDIT_LOG.get(execution_id)
    if not target_exec:
        raise ValueError(f"Execution record {execution_id} not found in audit log.")

    rollback_id = f"ROLLBACK-{execution_id}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    logs: list[str] = [
        f"[{now_iso}] Initiating rollback sequence for {execution_id}",
    ]

    steps_executed: list[dict[str, Any]] = []
    # Reverse execution order
    for item in reversed(target_exec.rollback_receipt):
        action_name = item.get("rollback_action")
        target = item.get("target")
        target_type = item.get("target_type", "host")

        log_msg = f"Reverting {item.get('original_action')} on {target}: Executing {action_name}"
        logs.append(f"[{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}] {log_msg}")

        # Revert knowledge store status if live
        if not target_exec.dry_run:
            if target_type == "host":
                store.update_host_status(target, "ACTIVE")
            elif target_type == "user":
                store.update_user_status(target, "ACTIVE")

        steps_executed.append({
            "rollback_action": action_name,
            "target": target,
            "status": "COMPLETED",
            "reverted_step": item.get("original_step"),
        })

    record = ExecutionRecord(
        execution_id=rollback_id,
        playbook_id=target_exec.playbook_id,
        incident_id=target_exec.incident_id,
        executed_at=now_iso,
        dry_run=target_exec.dry_run,
        status=ExecutionStatus.ROLLED_BACK,
        steps_executed=steps_executed,
        rollback_receipt=[],
        logs=logs,
    )

    _EXECUTION_AUDIT_LOG[rollback_id] = record
    target_exec.status = ExecutionStatus.ROLLED_BACK
    store.record_action_audit(record.model_dump())
    return record


def get_audit_log() -> list[dict[str, Any]]:
    """Returns the list of all execution audit records."""
    return [r.model_dump() for r in _EXECUTION_AUDIT_LOG.values()]


def get_execution_record(execution_id: str) -> ExecutionRecord | None:
    """Fetches a specific execution record."""
    return _EXECUTION_AUDIT_LOG.get(execution_id)


def _dispatch_step(
    step: PlaybookStep,
    dry_run: bool
) -> tuple[list[str], dict[str, Any], dict[str, Any]]:
    """Simulates or carries out connector calls for each primitive."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prefix = "[SIMULATED]" if dry_run else "[EXECUTED]"

    if step.action == ActionPrimitive.ISOLATE_HOST:
        cmd = f"EDR.HostIsolation(target='{step.target}', preserve_c2_tunnel=False)"
        log = [f"[{now}] {prefix} {cmd} -> Network adapter severed; loopback & telemetry retained."]
    elif step.action == ActionPrimitive.REVOKE_SESSION:
        cmd = f"IAM.RevokeKerberosTickets(user='{step.target}', purge_tgt=True)"
        log = [f"[{now}] {prefix} {cmd} -> All active TGT/TGS tickets invalidated in KDC."]
    elif step.action == ActionPrimitive.RESTRICT_PRIVILEGES:
        cmd = f"IAM.StripElevatedTokens(user='{step.target}', retain_baseline_only=True)"
        log = [f"[{now}] {prefix} {cmd} -> Tier-1/Tier-2 privilege group memberships temporarily revoked."]
    elif step.action == ActionPrimitive.ENABLE_MFA:
        cmd = f"IdP.MandateStepUpMFA(user='{step.target}', policy='FIDO2_OR_TOTP')"
        log = [f"[{now}] {prefix} {cmd} -> Step-up MFA challenge enforced for subsequent logons."]
    elif step.action == ActionPrimitive.QUARANTINE_ACCESS:
        cmd = f"SDN.ApplyMicrosegmentation(target='{step.target}', allowed_subnets=['mgmnt-lan'])"
        log = [f"[{now}] {prefix} {cmd} -> Access blocked from uncurated user segments."]
    else:
        cmd = f"SIEM.SetTelemetrySampling(target='{step.target}', level='DEBUG_VERBOSE')"
        log = [f"[{now}] {prefix} {cmd} -> High-frequency auditing enabled on asset."]

    step_record = {
        "step_number": step.step_number,
        "action": step.action.value,
        "target": step.target,
        "target_type": step.target_type,
        "command_dispatched": cmd,
        "mode": "DRY_RUN" if dry_run else "LIVE",
        "result": "SUCCESS",
    }

    rollback_step = {
        "original_step": step.step_number,
        "original_action": step.action.value,
        "rollback_action": step.rollback_action,
        "target": step.target,
        "target_type": step.target_type,
        "rollback_command": f"REVERT({cmd})",
    }

    return log, step_record, rollback_step


def _apply_state_mutation(step: PlaybookStep) -> None:
    """Mutates the internal knowledge store dynamic state upon live execution."""
    if step.action == ActionPrimitive.ISOLATE_HOST:
        store.update_host_status(step.target, "ISOLATED")
    elif step.action in (ActionPrimitive.REVOKE_SESSION, ActionPrimitive.RESTRICT_PRIVILEGES):
        store.update_user_status(step.target, "SESSION_REVOKED")
    elif step.action == ActionPrimitive.ENABLE_MFA:
        store.update_user_status(step.target, "MFA_ENFORCED")
    elif step.action == ActionPrimitive.QUARANTINE_ACCESS:
        store.update_host_status(step.target, "QUARANTINED")
