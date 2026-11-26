"""
action/schema.py

Data contracts and Pydantic schemas for Layer 3 (Action & Playbook Layer)
and the closed-loop Sense-Reason-Act workflow as defined in AgentSOC:
"A Multi-Layer Agentic AI Framework for Security Operations Automation".
"""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, ConfigDict


class ActionPrimitive(str, Enum):
    ISOLATE_HOST = "ISOLATE_HOST"
    REVOKE_SESSION = "REVOKE_SESSION"
    RESTRICT_PRIVILEGES = "RESTRICT_PRIVILEGES"
    ENABLE_MFA = "ENABLE_MFA"
    QUARANTINE_ACCESS = "QUARANTINE_ACCESS"
    MONITOR_ONLY = "MONITOR_ONLY"


class ExecutionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    DRY_RUN = "DRY_RUN"
    ROLLED_BACK = "ROLLED_BACK"


class AuthorizationStatus(str, Enum):
    AUTONOMOUS_APPROVED = "AUTONOMOUS_APPROVED"
    ESCALATED_TO_ANALYST = "ESCALATED_TO_ANALYST"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    REJECTED = "REJECTED"


class PlaybookStep(BaseModel):
    model_config = ConfigDict(extra="ignore")

    step_number: int
    action: ActionPrimitive
    target: str
    description: str
    rollback_action: str
    target_type: str = "host"  # "host", "user", or "network"
    containment: float = Field(ge=0.0, le=1.0)
    business_impact: float = Field(ge=0.0, le=1.0)
    composite_score: float


class AdaptivePlaybook(BaseModel):
    model_config = ConfigDict(extra="ignore")

    playbook_id: str
    incident_id: str
    generated_at: str
    primary_intent: str
    steps: list[PlaybookStep]
    total_steps: int
    estimated_containment: float = Field(ge=0.0, le=1.0)
    projected_business_disruption: float = Field(ge=0.0, le=1.0)
    rollback_available: bool = True


class GuardrailEvaluation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    incident_id: str
    playbook_id: str
    authorization_status: AuthorizationStatus
    max_criticality_touched: int
    max_business_impact: float
    threshold_exceeded: bool
    policy_checks: list[dict[str, Any]]
    decision_rationale: str
    requires_human_approval: bool


class ExecutionRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    execution_id: str
    playbook_id: str
    incident_id: str
    executed_at: str
    dry_run: bool
    status: ExecutionStatus
    steps_executed: list[dict[str, Any]]
    rollback_receipt: list[dict[str, Any]]
    logs: list[str]


class ClosedLoopFeedback(BaseModel):
    model_config = ConfigDict(extra="ignore")

    incident_id: str
    execution_id: str
    verification_timestamp: str
    threat_contained: bool
    drift_detected: bool
    knowledge_store_mutations: list[str]
    post_execution_status: dict[str, Any]
    summary: str


class SenseReasonActCycleResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cycle_id: str
    incident_id: str
    timestamp: str
    perception_summary: dict[str, Any]
    reasoning_summary: dict[str, Any]
    playbook: AdaptivePlaybook
    guardrails: GuardrailEvaluation
    execution: ExecutionRecord
    closed_loop: ClosedLoopFeedback
    timing_ms: dict[str, float]
