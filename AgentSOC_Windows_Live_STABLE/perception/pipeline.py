"""
perception/pipeline.py

Main orchestration pipeline for the AgentSOC Perception Layer.

Pipeline:

    Raw Log File
          │
          ▼
    load_normalized()
          │
          ▼
    cluster_events()
          │
          ▼
    enrich_all()
          │
          ▼
    flags_all()
          │
          ▼
    validate_eio()
          │
          ▼
    Validated Enriched Incident Objects (EIOs)

This module intentionally contains almost no security logic.
Each processing stage is delegated to its respective module.
"""

from __future__ import annotations

import os
import sys
import json
from pathlib import Path

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from perception.normalize import load_normalized
from perception.cluster import cluster_events
from perception.enrich import enrich_all
from perception.flags import flags_all
from perception.schema import validate_eio


def run_pipeline(log_file: str) -> list[dict]:
    """
    Execute the complete Perception Layer pipeline.

    Parameters
    ----------
    log_file : str
        Path to the normalized LANL authentication log.

    Returns
    -------
    list[dict]
        List of validated Enriched Incident Objects.
    """

    # ------------------------------------------------------------------
    # Stage 1 : Normalize
    # ------------------------------------------------------------------

    rows = list(load_normalized(log_file))

    # ------------------------------------------------------------------
    # Stage 2 : Cluster
    # ------------------------------------------------------------------

    clusters = cluster_events(rows)

    # ------------------------------------------------------------------
    # Stage 3 : Enrichment
    # ------------------------------------------------------------------

    enriched = enrich_all(clusters)

    # ------------------------------------------------------------------
    # Stage 4 : Risk / Deviation Flags
    # ------------------------------------------------------------------

    flagged = flags_all(enriched)

    # ------------------------------------------------------------------
    # Stage 5 : Schema Validation
    # ------------------------------------------------------------------

    validated_incidents = []

    for incident in flagged:

        # Remove internal pipeline metadata
        incident.pop("_seen_before", None)
        incident.pop("_prior_access_count", None)
        incident.pop("_target_criticality_known", None)
        incident.pop("_logon_only_events", None)

        validated = validate_eio(incident)

        # Convert Pydantic model back into a dictionary
        validated_incidents.append(
            validated.model_dump(mode="json")
        )

    return validated_incidents


def save_output(incidents: list[dict], output_file: str) -> None:
    """
    Save validated incidents as formatted JSON.
    """

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(
            incidents,
            f,
            indent=2,
            ensure_ascii=False,
        )


def process_log(
    input_file: str,
    output_file: str | None = None,
) -> list[dict]:
    """
    High-level helper.

    Runs the pipeline and optionally saves
    the resulting EIOs to disk.
    """

    incidents = run_pipeline(input_file)

    if output_file:
        save_output(incidents, output_file)

    return incidents


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="Run the AgentSOC Perception Pipeline"
    )

    parser.add_argument(
        "input",
        help="Path to normalized LANL log file",
    )

    parser.add_argument(
        "-o",
        "--output",
        default="output/eio_output.json",
        help="Output JSON file",
    )

    args = parser.parse_args()

    incidents = process_log(
        args.input,
        args.output,
    )

    print("=" * 60)
    print("Perception Pipeline Complete")
    print("=" * 60)
    print(f"Input File          : {args.input}")
    print(f"Output File         : {args.output}")
    print(f"Normalized Events   : {sum(1 for _ in load_normalized(args.input))}")
    print(f"Incident Objects    : {len(incidents)}")
    print("=" * 60)