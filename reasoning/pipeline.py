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

from reasoning.nce import run_nce
from reasoning.sse import run_sse
from reasoning.rsem import run_rsem
from reasoning.schema import ReasoningOutput, validate_reasoning_output


def run_reasoning(eio: dict) -> ReasoningOutput:
    """
    Orchestrates the Narrative Counterfactual Engine, Structural Simulation Engine,
    and Risk Scoring and Evaluation Module.
    Returns:
        A validated ReasoningOutput object.
    """
    # 1. Narrative Counterfactual Engine
    hypotheses, nce_ms = run_nce(eio)

    # 2. Structural Simulation Engine
    structural_validation, sse_ms = run_sse(eio, hypotheses)

    # Map hypotheses by ID for the downstream risk scorer
    hypotheses_map = {h.id: h for h in hypotheses}

    # 3. Risk Scoring and Evaluation Module (only evaluates feasible/conditional)
    ranked_actions, recommendation, rsem_ms = run_rsem(eio, structural_validation, hypotheses_map)

    total_ms = nce_ms + sse_ms + rsem_ms

    output_dict = {
        "incident_id": eio.get("incident_id"),
        "hypotheses": hypotheses,
        "structural_validation": structural_validation,
        "ranked_actions": ranked_actions,
        "recommendation": recommendation,
        "timing_ms": {
            "nce_ms": round(nce_ms, 2),
            "sse_ms": round(sse_ms, 2),
            "rsem_ms": round(rsem_ms, 2),
            "total_ms": round(total_ms, 2)
        }
    }

    # Strict output contract enforcement
    return validate_reasoning_output(output_dict)


if __name__ == "__main__":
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
