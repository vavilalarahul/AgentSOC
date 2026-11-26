"""
reasoning/schema.py

Enforced pydantic implementation of the Layer 2 (Agentic Reasoning Layer) contracts.
This is the reasoning layer's output contract: every output that leaves the reasoning pipeline
must validate against ReasoningOutput before it's returned or serialized to the analyst.
"""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field, field_validator, ConfigDict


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
    calculation_detail: str = ""   # e.g., "0.7 * 0.70 - 0.3 * 0.15 = 0.445"


class IncidentNarrative(BaseModel):
    what_happened: str = ""
    why_suspicious_or_benign: str = ""
    how_attack_progresses: str = ""
    how_to_remediate: str = ""
    reasoning_mode: str = "AI_AGENT"  # "AI_AGENT" | "OFFLINE_FALLBACK"
    model_name: str = "LLM Grounded Reasoning"


class PerceptionFormulaBreakdown(BaseModel):
    formula_name: str = "Multi-Factor Deviation Scoring"
    formula_latex: str = r"S_{\text{perception}} = \left(\sum_{i=1}^{k} w_i \cdot \mathbb{I}(\text{flag}_i)\right) \times \left(1 + \frac{C_{\text{target}}}{10}\right)"
    active_flags: list[dict] = Field(default_factory=list)
    raw_flag_weight_sum: float = 0.0
    target_criticality: int = 1
    criticality_multiplier: float = 1.0
    final_score: float = 0.0
    calculation_steps: list[str] = Field(default_factory=list)


class NCEFormulaBreakdown(BaseModel):
    formula_name: str = "Bayesian Multi-Hypothesis Evidence Likelihood"
    formula_latex: str = r"P(H_m \mid \mathcal{E}) = \frac{P(H_m) \prod_j P(e_j \mid H_m)}{\sum_k P(H_k) \prod_j P(e_j \mid H_k)}"
    hypotheses_evaluation: list[dict] = Field(default_factory=list)
    calculation_steps: list[str] = Field(default_factory=list)


class SSEFormulaBreakdown(BaseModel):
    formula_name: str = "Graph-Constrained Topology Path Feasibility"
    formula_latex: str = r"\text{Feasibility}(H) = \mathbb{I}(\text{PathExists}(G, s, t, p)) \cdot \mathbb{I}(\text{Curated}(u, s, t)) \cdot \mathbb{I}(\text{PrivilegeValid}(\text{Tier}_u, C_t))"
    graph_reachability: bool = True
    curated_status: bool = True
    privilege_valid: bool = True
    calculation_steps: list[str] = Field(default_factory=list)


class RSEMFormulaBreakdown(BaseModel):
    formula_name: str = "Multi-Objective Decision Utility Optimization"
    formula_latex: str = r"U(A) = \alpha \cdot \text{Containment}(A) - \beta \cdot \text{BusinessDisruption}(A)"
    alpha: float = 0.70
    beta: float = 0.30
    threat_confidence_used: float = 0.0
    action_evaluations: list[dict] = Field(default_factory=list)
    calculation_steps: list[str] = Field(default_factory=list)


class FormulaBreakdowns(BaseModel):
    perception: PerceptionFormulaBreakdown = Field(default_factory=PerceptionFormulaBreakdown)
    nce: NCEFormulaBreakdown = Field(default_factory=NCEFormulaBreakdown)
    sse: SSEFormulaBreakdown = Field(default_factory=SSEFormulaBreakdown)
    rsem: RSEMFormulaBreakdown = Field(default_factory=RSEMFormulaBreakdown)


class ReasoningOutput(BaseModel):
    incident_id: str               # must match the source EIO's incident_id
    hypotheses: list[AttackHypothesis]
    structural_validation: list[StructuralValidation]
    ranked_actions: list[RankedAction]
    recommendation: str             # e.g. "ISOLATE_HOST on ws-fin-27"
    recommendation_reason: str = ""
    severity: str = "LOW"
    recommendation_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    execution_mode: str = "SIMULATION_ONLY"
    timing_ms: dict = Field(default_factory=dict)
    narrative: IncidentNarrative = Field(default_factory=IncidentNarrative)
    formulas: FormulaBreakdowns = Field(default_factory=FormulaBreakdowns)
    reasoning_mode: str = "AI_AGENT"  # "AI_AGENT" | "OFFLINE_FALLBACK"
    model_name: str = "LLM Grounded Reasoning"

    @field_validator("incident_id")
    @classmethod
    def _validate_incident_id(cls, v: str) -> str:
        if not v.startswith("INC-"):
            raise ValueError(f"incident_id '{v}' must start with 'INC-' (e.g. 'INC-0001')")
        return v

    model_config = ConfigDict(extra="allow")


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
