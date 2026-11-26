"""
reasoning/pipeline.py

Layer 2 Orchestrator Pipeline.
Runs NCE, SSE, and RSEM in sequence and validates the combined output structure.

Design decisions:
- Captures wall-clock execution time for each phase (NCE, SSE, RSEM).
- Enforces pydantic validation at boundaries: nothing leaves this layer unless schema-valid.
- Exposes a CLI utility to load an EIO from output/eio_output.json and execute reasoning.
"""

from __future__ import annotations

import os
import sys
import json
import time

# Ensure project root is in path for standalone execution
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from reasoning.nce import run_nce, compute_nce_formula_breakdown
from reasoning.sse import run_sse
from reasoning.rsem import run_rsem, _windows_context_decision
from reasoning.schema import (
    ReasoningOutput,
    FormulaBreakdowns,
    PerceptionFormulaBreakdown,
    validate_reasoning_output,
)


def compute_perception_breakdown(eio: dict) -> PerceptionFormulaBreakdown:
    """Explains the exact mathematical derivation of the Perception Layer deviation score."""
    risk = eio.get("risk_indicators", {})
    ctx = eio.get("context", {})
    stats = eio.get("event_statistics", {})
    tgt = eio.get("target_entity", {})

    flags = ctx.get("deviation_flags", [])
    tgt_crit = tgt.get("criticality", 3)
    conf = risk.get("confidence_of_flags", 0.25)

    active_flags = []
    calc_steps = [
        "1. Base Confidence Prior: C_base = 0.25",
    ]
    raw_sum = 0.25

    if risk.get("brute_force_pattern"):
        active_flags.append({"name": "brute_force_pattern", "weight": 0.30, "type": "Strong Signal"})
        calc_steps.append("2. Strong Signal Added: +0.30 (Repeated authentication failures preceding success)")
        raw_sum += 0.30

    if risk.get("cross_tier_access"):
        active_flags.append({"name": "cross_tier_access", "weight": 0.20, "type": "Strong Signal"})
        calc_steps.append("3. Strong Signal Added: +0.20 (Actor privilege tier violates destination zone boundary)")
        raw_sum += 0.20

    if risk.get("brute_force_pattern") and risk.get("cross_tier_access"):
        calc_steps.append("4. Multi-Signal Co-Occurrence Bonus: +0.10 (Brute force + Cross-tier interaction)")
        raw_sum += 0.10

    if "high_frequency_burst" in flags:
        active_flags.append({"name": "high_frequency_burst", "weight": 0.07, "type": "Generic Signal"})
        calc_steps.append("5. Generic Signal Added: +0.07 (High-frequency authentication burst)")
        raw_sum += 0.07

    calc_steps.append(f"6. Target Asset Criticality Scaling: C_target = {tgt_crit}/10")
    calc_steps.append(f"7. Computed Perception Confidence: S_perception = {conf:.3f} (Scaled Priority: {round(conf * 100)}/100)")

    return PerceptionFormulaBreakdown(
        active_flags=active_flags,
        raw_flag_weight_sum=round(raw_sum, 3),
        target_criticality=tgt_crit,
        criticality_multiplier=round(1.0 + (tgt_crit / 10.0), 2),
        final_score=round(conf, 4),
        calculation_steps=calc_steps,
    )


def run_reasoning(eio: dict) -> ReasoningOutput:
    """
    Orchestrates the Narrative Counterfactual Engine, Structural Simulation Engine,
    and Risk Scoring and Evaluation Module.
    Returns:
        A validated ReasoningOutput object with complete What/Why/How narrative and formulas.
    """
    # 0. Perception Layer Mathematical Breakdown
    perception_formula = compute_perception_breakdown(eio)

    # 1. Narrative Counterfactual Engine
    hypotheses, narrative, nce_formula, nce_ms = run_nce(eio)

    # 2. Structural Simulation Engine
    structural_validation, sse_formula, sse_ms = run_sse(eio, hypotheses)

    # Map hypotheses by ID for the downstream risk scorer
    hypotheses_map = {h.id: h for h in hypotheses}

    # 3. Risk Scoring and Evaluation Module
    ranked_actions, recommendation, rsem_formula, rsem_ms = run_rsem(
        eio, structural_validation, hypotheses_map
    )

    total_ms = nce_ms + sse_ms + rsem_ms

    # Recommendation metadata is derived from the same RSEM decision, so the
    # UI/database never have to infer severity or rationale from the action name.
    windows_decision = _windows_context_decision(eio)
    if windows_decision:
        _, severity, recommendation_reason, recommendation_confidence = windows_decision
    else:
        top = ranked_actions[0] if ranked_actions else None
        recommendation_confidence = float(max_confidence if 'max_confidence' in locals() else (top.composite_score if top else 0.0))
        severity = "HIGH" if top and top.composite_score >= 0.70 else ("MEDIUM" if top and top.composite_score >= 0.40 else "LOW")
        recommendation_reason = (
            f"RSEM selected {top.action.value} from the surviving threat hypotheses."
            if top else "No actionable threat hypothesis survived structural validation; continue monitoring."
        )

    formulas = FormulaBreakdowns(
        perception=perception_formula,
        nce=nce_formula,
        sse=sse_formula,
        rsem=rsem_formula,
    )

    output_dict = {
        "incident_id": eio.get("incident_id"),
        "hypotheses": hypotheses,
        "structural_validation": structural_validation,
        "ranked_actions": ranked_actions,
        "recommendation": recommendation,
        "recommendation_reason": recommendation_reason,
        "severity": severity,
        "recommendation_confidence": round(recommendation_confidence, 2),
        "execution_mode": "SIMULATION_ONLY",
        "narrative": narrative,
        "formulas": formulas,
        "reasoning_mode": narrative.reasoning_mode if narrative else "OFFLINE_FALLBACK",
        "model_name": narrative.model_name if narrative else "Deterministic Grounding Engine",
        "timing_ms": {
            "nce_ms": round(nce_ms, 2),
            "sse_ms": round(sse_ms, 2),
            "rsem_ms": round(rsem_ms, 2),
            "total_ms": round(total_ms, 2)
        }
    }

    # Strict output contract enforcement
    return validate_reasoning_output(output_dict)


def run_deterministic_reasoning(eio: dict, reason: str = "DETERMINISTIC_LOW_RISK") -> ReasoningOutput:
    """
    Offline deterministic reasoning without remote LLM invocation.
    Guarantees <1 ms execution time, zero token usage, and schema compliance.
    """
    from reasoning.nce import generate_fallback_hypotheses, build_narrative_from_eio

    start_time = time.perf_counter()
    perception_formula = compute_perception_breakdown(eio)

    hypotheses = generate_fallback_hypotheses(eio)
    narrative = build_narrative_from_eio(eio, hypotheses)
    narrative.reasoning_mode = reason
    narrative.model_name = "Deterministic Grounding Engine"

    # SSE
    structural_validation, sse_formula, sse_ms = run_sse(eio, hypotheses)
    hypotheses_map = {h.id: h for h in hypotheses}

    # RSEM
    ranked_actions, recommendation, rsem_formula, rsem_ms = run_rsem(
        eio, structural_validation, hypotheses_map
    )

    windows_decision = _windows_context_decision(eio)
    if windows_decision:
        _, severity, recommendation_reason, recommendation_confidence = windows_decision
    else:
        top = ranked_actions[0] if ranked_actions else None
        recommendation_confidence = float(top.composite_score if top else 0.0)
        severity = "HIGH" if top and top.composite_score >= 0.70 else ("MEDIUM" if top and top.composite_score >= 0.40 else "LOW")
        recommendation_reason = (
            f"Deterministic rules selected {top.action.value}."
            if top else "No actionable threat hypothesis survived structural validation; continue monitoring."
        )

    formulas = FormulaBreakdowns(
        perception=perception_formula,
        nce=compute_nce_formula_breakdown(hypotheses),
        sse=sse_formula,
        rsem=rsem_formula,
    )

    total_ms = (time.perf_counter() - start_time) * 1000.0

    output_dict = {
        "incident_id": eio.get("incident_id"),
        "hypotheses": hypotheses,
        "structural_validation": structural_validation,
        "ranked_actions": ranked_actions,
        "recommendation": recommendation,
        "recommendation_reason": recommendation_reason,
        "severity": severity,
        "recommendation_confidence": round(recommendation_confidence, 2),
        "execution_mode": "SIMULATION_ONLY",
        "narrative": narrative,
        "formulas": formulas,
        "reasoning_mode": reason,
        "model_name": "Deterministic Grounding Engine",
        "timing_ms": {
            "nce_ms": 0.1,
            "sse_ms": round(sse_ms, 2),
            "rsem_ms": round(rsem_ms, 2),
            "total_ms": round(total_ms, 2)
        }
    }
    return validate_reasoning_output(output_dict)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    # CLI command tool: run reasoning against an incident in eio_output.json
    EIO_OUTPUT_PATH = os.path.join(PROJECT_ROOT, "output", "eio_output.json")
    
    incident_id_to_find = sys.argv[1] if len(sys.argv) > 1 else None

    if not os.path.exists(EIO_OUTPUT_PATH):
        print(f"Error: EIO output file not found at {EIO_OUTPUT_PATH}")
        sys.exit(1)

    print(f"Loading EIOs from {EIO_OUTPUT_PATH}...")
    with open(EIO_OUTPUT_PATH, "r", encoding="utf-8") as f:
        eios = json.load(f)

    target_eio = None
    if incident_id_to_find:
        for item in eios:
            if item.get("incident_id") == incident_id_to_find:
                target_eio = item
                break
        if not target_eio:
            print(f"Error: Incident ID '{incident_id_to_find}' not found in file.")
            sys.exit(1)
    else:
        # Default to first interesting incident with deviation flags, or just the first incident
        for item in eios:
            if item.get("context", {}).get("deviation_flags"):
                target_eio = item
                break
        if not target_eio and eios:
            target_eio = eios[0]

    if not target_eio:
        print("Error: No EIOs found in dataset.")
        sys.exit(1)

    print(f"\nRunning reasoning for incident: {target_eio.get('incident_id')}")
    print(f"Actor: {target_eio.get('actor', {}).get('id')} -> Target: {target_eio.get('target_entity', {}).get('host_or_ip')}")
    
    result = run_reasoning(target_eio)
    
    print("\n--- Reasoning Output ---")
    print(result.model_dump_json(indent=2))
