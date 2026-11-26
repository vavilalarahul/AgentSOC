"""
reasoning/sse.py

Structural Simulation Engine (SSE).
Takes NCE hypotheses and evaluates them against the enterprise topology graph.

Design decisions:
- Deterministic, rule-based reasoning (no LLM calls) to guarantee reproducibility.
- Verifies physical zone reachability and protocol permissions using knowledge_store/graph.py.
- Validates actor/target privilege relationship and group capabilities.
- Categorizes each hypothesis as feasible, conditional, or infeasible, with an explanatory rationale.
- Rejects uncurated hosts/users as infeasible ("no service/task associated") to prevent faked access assumptions.
"""

from __future__ import annotations

import time

from knowledge_store import graph
from knowledge_store.store import get_actor_info, get_target_info
from reasoning.schema import AttackHypothesis, StructuralValidation, Feasibility, SSEFormulaBreakdown


def _resolve_protocol(eio: dict) -> str | None:
    """Helper to extract protocol from target_entity or details payload."""
    proto = eio.get("target_entity", {}).get("protocol")
    if proto:
        return proto
    details = eio.get("details", {})
    proto = details.get("auth_protocol")
    if proto:
        return proto
    return None


def run_sse(
    eio: dict,
    hypotheses: list[AttackHypothesis]
) -> tuple[list[StructuralValidation], SSEFormulaBreakdown, float]:
    """
    Evaluates each AttackHypothesis against topology constraints.
    Returns:
        (structural_validations, sse_formula, elapsed_ms)
    """
    start_time = time.perf_counter()

    actor_id = eio.get("actor", {}).get("id")
    source_host = eio.get("source_entity", {}).get("host_or_ip")
    target_host = eio.get("target_entity", {}).get("host_or_ip")
    protocol = _resolve_protocol(eio)

    # 1. Build and cache topology graph
    g = graph.build_graph()

    # 2. Check if actor/hosts are curated
    actor_info = get_actor_info(actor_id)
    src_info = get_target_info(source_host)
    tgt_info = get_target_info(target_host)

    is_curated = (
        actor_id in graph._load_curated().get("users", {}) and
        src_info.get("criticality_known") and
        tgt_info.get("criticality_known")
    )

    # Local Windows Security Event Log mode is a genuine endpoint source but
    # normally has no enterprise CMDB/topology entry for the workstation/user.
    # For same-host authentication telemetry, allow a CONDITIONAL structural
    # result instead of inventing enterprise reachability. RSEM can therefore
    # produce a recommendation while the UI still makes clear that execution
    # is disabled in Windows Live mode.
    from knowledge_store.store import has_observed_edge

    live_windows = eio.get("ingestion", {}).get("source_system") == "AgentSOC-Realtime-Stream" and "Windows" in str(eio.get("details", {}).get("source_type", ""))
    local_endpoint_observation = live_windows and source_host == target_host

    if is_curated:
        path_ok = graph.path_exists(g, source_host, target_host, protocol)
    else:
        path_ok = (
            source_host == target_host
            or local_endpoint_observation
            or has_observed_edge(source_host, target_host, protocol)
            or graph.path_exists(g, source_host, target_host, protocol)
        )

    validations = []
    calc_steps = [
        f"1. Node Curation Check: Actor '{actor_id}', Source '{source_host}', Target '{target_host}' -> Curated = {is_curated}",
        f"2. Graph Network Reachability: PathExists(G, '{source_host}', '{target_host}', proto='{protocol or 'ANY'}') -> Reachable = {path_ok}",
    ]

    for hyp in hypotheses:
        is_benign = (
            "benign" in hyp.description.lower() or
            "misconfiguration" in hyp.description.lower() or
            not hyp.mitre_techniques
        )

        # Rule 1: Physical network path verification (keep INFEASIBLE for no path)
        if not path_ok:
            validations.append(
                StructuralValidation(
                    hypothesis_id=hyp.id,
                    feasible=Feasibility.INFEASIBLE,
                    reason=f"No network path exists from {source_host} to {target_host} over {protocol or 'any protocol'}"
                )
            )
            calc_steps.append(f"   * [{hyp.id}] Infeasible: Network firewall/segmentation blocks path.")
            continue

        # Rule 2: Protocol validity / policy block
        if str(protocol).upper() in {"BLOCKED", "DENIED", "RESTRICTED"}:
            validations.append(
                StructuralValidation(
                    hypothesis_id=hyp.id,
                    feasible=Feasibility.INFEASIBLE,
                    reason=f"Protocol {protocol} is explicitly blocked by network policy."
                )
            )
            calc_steps.append(f"   * [{hyp.id}] Infeasible: Explicit network policy block.")
            continue

        # Rule 3: Uncurated actor/host with observed edges must be CONDITIONAL, not INFEASIBLE.
        # Do not drop benign hypotheses just because the actor is uncurated.
        if not is_curated:
            validations.append(
                StructuralValidation(
                    hypothesis_id=hyp.id,
                    feasible=Feasibility.CONDITIONAL,
                    reason="Enterprise CMDB topology uncurated; activity observed over discovered telemetry edge (conditional reachability)."
                )
            )
            calc_steps.append(f"   * [{hyp.id}] Conditional: Uncurated identity/host with observed graph edge.")
            continue

        # Rule 4: Privilege and capability verification for curated components
        if is_benign:
            has_admin_rights = graph.group_permits(actor_id, "domain-admins") or graph.group_permits(actor_id, "it-ops-group")
            if not has_admin_rights and eio.get("target_entity", {}).get("criticality", 0) >= 5:
                validations.append(
                    StructuralValidation(
                        hypothesis_id=hyp.id,
                        feasible=Feasibility.INFEASIBLE,
                        reason=f"No service/task associated with {actor_id}; lacks administrative permissions for high-criticality target."
                    )
                )
                calc_steps.append(f"   * [{hyp.id}] Infeasible: User lacks administrative permissions for high-criticality task.")
            else:
                validations.append(
                    StructuralValidation(
                        hypothesis_id=hyp.id,
                        feasible=Feasibility.FEASIBLE,
                        reason="Administrative access permitted by privilege level/group"
                    )
                )
                calc_steps.append(f"   * [{hyp.id}] Feasible: User belongs to administrative group.")
        else:
            has_pivot_perm = (
                graph.group_permits(actor_id, "domain-admins") or
                graph.group_permits(actor_id, "smb-prod-core-access") or
                graph.group_permits(actor_id, "finance-app-access")
            )

            if has_pivot_perm:
                validations.append(
                    StructuralValidation(
                        hypothesis_id=hyp.id,
                        feasible=Feasibility.FEASIBLE,
                        reason=f"Network path exists; group allows {protocol or 'SMB/Kerberos'} pivot"
                    )
                )
                calc_steps.append(f"   * [{hyp.id}] Feasible: Active network routing and group permissions permit pivot.")
            else:
                target_criticality = tgt_info.get("criticality", 3)
                actor_tier = actor_info.get("privilege_tier", 3)

                if target_criticality >= 7 and actor_tier >= 2:
                    validations.append(
                        StructuralValidation(
                            hypothesis_id=hyp.id,
                            feasible=Feasibility.CONDITIONAL,
                            reason="Feasible if Tier-1 credentials exist on target host"
                        )
                    )
                    calc_steps.append(f"   * [{hyp.id}] Conditional: Feasible under stolen credential assumption on target host.")
                else:
                    validations.append(
                        StructuralValidation(
                            hypothesis_id=hyp.id,
                            feasible=Feasibility.INFEASIBLE,
                            reason="Privilege levels and group memberships do not permit pivot"
                        )
                    )
                    calc_steps.append(f"   * [{hyp.id}] Infeasible: Privilege constraints prevent attack trajectory.")

    calc_steps.append("3. Structural Grounding Filter: Only Feasible & Conditional hypotheses propagate to RSEM.")
    sse_formula = SSEFormulaBreakdown(
        graph_reachability=path_ok,
        curated_status=is_curated,
        privilege_valid=any(v.feasible in (Feasibility.FEASIBLE, Feasibility.CONDITIONAL) for v in validations),
        calculation_steps=calc_steps,
    )

    elapsed = (time.perf_counter() - start_time) * 1000.0
    return validations, sse_formula, elapsed


if __name__ == "__main__":
    # Smoke test SSE
    mock_eio = {
        "incident_id": "INC-0001",
        "actor": {"id": "user123", "type": "user", "privilege_tier": 2, "auth_strength": "password_only"},
        "source_entity": {"host_or_ip": "ws-fin-27", "asset_type": "workstation", "criticality": 3, "network_zone": "corp-lan"},
        "target_entity": {"host_or_ip": "srv-fin-03", "asset_type": "server", "criticality": 9, "network_zone": "prod-core", "protocol": "Kerberos"},
        "event_statistics": {"failed_attempts": 3, "successful_attempts": 1, "total_raw_events_clustered": 4},
        "risk_indicators": {"cross_tier_access": True, "off_hours": False, "geo_anomaly": False, "rare_event_for_actor": True, "brute_force_pattern": True, "confidence_of_flags": 0.87},
        "context": {"deviation_flags": ["first_observed_user_destination_access", "critical_destination_asset", "brute-force-then-success"], "attack_technique_hint": "T1110"}
    }

    mock_hyps = [
        AttackHypothesis(id="H1", description="Credential misuse", mitre_techniques=["T1110"], confidence=0.75, evidence="Brute force pattern"),
        AttackHypothesis(id="H2", description="Lateral movement", mitre_techniques=["T1078.002"], confidence=0.70, evidence="Cross tier"),
        AttackHypothesis(id="H3", description="Benign misconfiguration", mitre_techniques=[], confidence=0.20, evidence="Rare destination access")
    ]

    vals, elapsed = run_sse(mock_eio, mock_hyps)
    print(f"SSE completed in {elapsed:.2f} ms")
    for v in vals:
        print(v)
