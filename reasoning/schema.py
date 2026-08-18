"""
reasoning/schema.py

Enforced pydantic implementation of the Layer 2 (Agentic Reasoning Layer) contracts.
This is the reasoning layer's output contract: every output that leaves the reasoning pipeline
must validate against ReasoningOutput before it's returned or serialized to the analyst.
"""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field, field_validator


class Feasibility(str, Enum):
    FEASIBLE = "feasible"
    CONDITIONAL = "conditional"
    INFEASIBLE = "infeasible"


class ActionType(str, Enum):
    ISOLATE_HOST = "ISOLATE_HOST"
    REVOKE_SESSION = "REVOKE_SESSION"
    RESTRICT_PRIVILEGES = "RESTRICT_PRIVILEGES"
    ENABLE_MFA = "ENABLE_MFA"
    QUARANTINE_ACCESS = "QUARANTINE_ACCESS"
    MONITOR_ONLY = "MONITOR_ONLY"


class AttackHypothesis(BaseModel):
    id: str                       # e.g., "H1", "H2"
    description: str
    mitre_techniques: list[str]   # MITRE ATT&CK ID list, e.g. ["T1110"]
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str                 # short rationale tied to actual risk_indicators/deviation_flags
    fallback_used: bool = False   # True if LLM call failed and rule-based fallback was used

    @field_validator("mitre_techniques")
    @classmethod
    def _validate_mitre_ids(cls, v: list[str]) -> list[str]:
        for tech in v:
            if not tech.startswith("T") or not tech[1:].replace(".", "").isdigit():
                raise ValueError(
                    f"mitre_techniques contains '{tech}' which doesn't look like a MITRE ATT&CK ID "
                    "(expected e.g. 'T1110' or 'T1078.002')"
                )
        return v


class StructuralValidation(BaseModel):
    hypothesis_id: str
    feasible: Feasibility
    reason: str


class RankedAction(BaseModel):
    action: ActionType
    target: str                   # host_or_ip or user id being acted on
    containment: float = Field(ge=0.0, le=1.0)
    business_impact: float = Field(ge=0.0, le=1.0)
    composite_score: float


class ReasoningOutput(BaseModel):
    incident_id: str               # must match the source EIO's incident_id
    hypotheses: list[AttackHypothesis]
    structural_validation: list[StructuralValidation]
    ranked_actions: list[RankedAction]
    recommendation: str             # e.g. "Isolate ws-fin-27"
    timing_ms: dict                 # {"nce_ms":..., "sse_ms":..., "rsem_ms":..., "total_ms":...}

    @field_validator("incident_id")
    @classmethod
    def _validate_incident_id(cls, v: str) -> str:
        if not v.startswith("INC-"):
            raise ValueError(f"incident_id '{v}' must start with 'INC-' (e.g. 'INC-0001')")
        return v

    class Config:
        extra = "forbid"


def validate_reasoning_output(raw: dict) -> ReasoningOutput:
    """
    Validate a raw dict against the ReasoningOutput contract.
    Raises pydantic.ValidationError if validation fails.
    """
    return ReasoningOutput.model_validate(raw)


if __name__ == "__main__":
    # Smoke test with a worked example mirroring Table V/VI from the paper
    example = {
        "incident_id": "INC-0001",
        "hypotheses": [
            {
                "id": "H1",
                "description": "Lateral movement from ws-fin-27 to srv-fin-03 via compromised Kerberos ticket",
                "mitre_techniques": ["T1078.002", "T1110"],
                "confidence": 0.74,
                "evidence": "Rare destination access by user123, cross-tier risk, brute-force pattern observed.",
                "fallback_used": False
            }
        ],
        "structural_validation": [
            {
                "hypothesis_id": "H1",
                "feasible": "feasible",
                "reason": "Network path exists; group allows SMB/Kerberos pivot"
            }
        ],
        "ranked_actions": [
            {
                "action": "ISOLATE_HOST",
                "target": "ws-fin-27",
                "containment": 0.92,
                "business_impact": 0.15,
                "composite_score": 0.60
            }
        ],
        "recommendation": "ISOLATE_HOST ws-fin-27",
        "timing_ms": {
            "nce_ms": 120.0,
            "sse_ms": 5.0,
            "rsem_ms": 1.0,
            "total_ms": 126.0
        }
    }
    ro = validate_reasoning_output(example)
    print("Valid ReasoningOutput:", ro.incident_id)
    print(ro.model_dump_json(indent=2))
