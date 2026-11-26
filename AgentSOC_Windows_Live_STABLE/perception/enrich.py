"""
perception/enrich.py

Situational Contextualization. Takes the Cluster objects from cluster.py
and, using knowledge_store.store, resolves actor/entity/context fields
into the shape schema.py's EnrichedIncidentObject expects.

Scope boundary (deliberate): this module does NOT set deviation_flags or
risk_indicators — those are flags.py's job, since deriving them requires
looking at enrichment output as a whole (privilege tier vs. criticality,
etc.), not just raw lookups. enrich_cluster() returns a schema-shaped dict
with risk_indicators zeroed out / deviation_flags empty as a neutral stub,
so the object is still schema-valid at this stage and testable on its own
before flags.py runs.
"""

from __future__ import annotations

import sys
import os
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from knowledge_store.store import get_actor_info, get_target_info  # noqa: E402

# LANL's time_raw is relative seconds from an arbitrary start, not a real
# calendar date. We anchor it to a fixed synthetic epoch so event_core.timestamp
# is a valid ISO-8601 value (required by schema.py) while event_time_raw keeps
# the true native value for anyone who needs it. The epoch itself carries no
# meaning -- it's a placeholder, not a claim about when the real capture happened.
SYNTHETIC_EPOCH = datetime(2015, 5, 1, 0, 0, 0)


def _event_timestamp(event: dict) -> str:
    # Genuine live sources may provide a real ISO timestamp. Preserve it.
    # Historical LANL events only have relative seconds, so retain the
    # existing synthetic anchor for those records.
    if event.get("timestamp"):
        return str(event["timestamp"])
    dt = SYNTHETIC_EPOCH + timedelta(seconds=int(event["time_raw"]))
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _stub_risk_indicators() -> dict:
    """Neutral placeholder — flags.py overwrites this with real derived values."""
    return {
        "cross_tier_access": False,
        "off_hours": False,
        "geo_anomaly": False,
        "rare_event_for_actor": False,
        "brute_force_pattern": False,
        "confidence_of_flags": 0.0,
    }


def _build_details(events: list) -> tuple[dict, str]:
    """Infer the `details` dict and log_category from normalized events.
    Returns (details_dict, log_category_str)."""
    # Windows Event Log events (any channel: Security, System, Application, PowerShell, etc.)
    win_events = [
        e for e in events
        if str(e.get("telemetry_source", "")).startswith("WINDOWS_") or e.get("source_type") == "windows_event_log"
    ]
    if win_events:
        ids = [e.get("event_id") for e in win_events if e.get("event_id") is not None]
        process_names = [e.get("process_name") for e in win_events if e.get("process_name")]
        service_names = [
            e.get("details", {}).get("service_name")
            for e in win_events
            if e.get("details", {}).get("service_name")
        ]
        network_events = [e for e in win_events if e.get("event_id") in (5156, 5158)]
        suspicious_processes = [
            e.get("process_name") for e in win_events
            if e.get("details", {}).get("suspicious_process") and e.get("process_name")
        ]
        suspicious_networks = [
            {
                "source": e.get("source"),
                "target": e.get("target"),
                "destination_port": e.get("destination_port"),
                "protocol": e.get("protocol"),
            }
            for e in network_events
            if e.get("details", {}).get("suspicious_network")
        ]
        channel = win_events[0].get("channel", "Security")
        source_type = "Windows Security Event Log" if channel.lower() == "security" else f"Windows {channel} Event Log"

        return (
            {
                "event_ids": ids,
                "channel": channel,
                "source_type": source_type,
                "event_details": [e.get("details", {}) for e in win_events],
                "process_names": list(dict.fromkeys(process_names)),
                "service_names": list(dict.fromkeys(service_names)),
                "suspicious_processes": list(dict.fromkeys(suspicious_processes)),
                "suspicious_networks": suspicious_networks,
            },
            "auth",
        )


    # Process events: 5-column format sets auth_orientation='Process'
    proc_events = [e for e in events if e.get("auth_orientation") == "Process"]
    if proc_events:
        proc_names = list(dict.fromkeys(
            e["process_name"] for e in proc_events if e.get("process_name")
        ))
        return (
            {
                "process_name": proc_names[0] if proc_names else "unknown",
                "all_processes": proc_names,
                "action": proc_events[0].get("action", "process_start"),
            },
            "process",
        )

    # DNS events
    dns_events = [e for e in events if e.get("auth_orientation") == "DNS"]
    if dns_events:
        return ({"query_type": "DNS lookup"}, "dns")

    # Network flow events (9-column non-auth)
    flow_events = [e for e in events if e.get("auth_orientation") == "NetworkFlow"]
    if flow_events:
        proto = flow_events[0].get("protocol", "TCP")
        return ({"protocol": proto, "direction": "outbound"}, "netflow")

    # Default: authentication (Kerberos)
    return (
        {"auth_protocol": "Kerberos", "logon_type": "Network", "ticket_type": "TGT"},
        "auth",
    )


def enrich_cluster(cluster, incident_index: int, seen_before: bool) -> dict:
    """
    Build a schema-shaped EIO dict from one Cluster.
    `seen_before` — whether this (user, target) pair has appeared in an
    earlier cluster in this run; caller tracks that across the whole batch
    (see enrich_all) since it depends on processing order, not on any
    single cluster in isolation.
    """
    actor_info = get_actor_info(cluster.user)
    target_info = get_target_info(cluster.target)

    last_event = sorted(cluster.events, key=lambda e: int(e["time_raw"]))[-1]
    source_host = cluster.events[0]["source"]
    source_info = get_target_info(source_host)

    details, log_category = _build_details(cluster.events)

    baseline = (
        f"{cluster.user} has prior access to {cluster.target} (seen earlier in this batch)"
        if seen_before 
        else f"No prior access to {cluster.target} observed in this batch (0 prior accesses)"
    )

    return {
        "incident_id": f"INC-{incident_index:04d}",
        "schema_version": "2.0",
        "ingestion": {
            "source_system": "LANL-auth-sim",
            "log_category": log_category,
            "raw_event_ref": f"raw:{cluster.user}:{cluster.target}:{cluster.start_time}-{cluster.end_time}",
        },
        "event_core": {
            "timestamp": _event_timestamp(last_event),
            "event_time_raw": last_event["time_raw"],
            "event_type": last_event["event_type"],
            "action": last_event["action"],
            "outcome": last_event["outcome"],
            "severity_raw": None,
        },
        "actor": {
            "type": actor_info["type"],
            "id": cluster.user,
            "privilege_tier": actor_info["privilege_tier"],
            "department": actor_info["department"],
            "auth_strength": actor_info["auth_strength"],
        },
        "source_entity": {
            "host_or_ip": source_host,
            "asset_type": source_info["asset_type"],
            "criticality": source_info["criticality"],
            "network_zone": source_info["network_zone"],
        },
        "target_entity": {
            "host_or_ip": cluster.target,
            "asset_type": target_info["asset_type"],
            "criticality": target_info["criticality"],
            "network_zone": target_info["network_zone"],
        },
        "context": {
            "historical_baseline": baseline,
            "deviation_flags": [],  # filled by flags.py
            "related_incident_ids": [],
            "attack_technique_hint": None,  # filled by flags.py
        },
        "event_statistics": cluster.to_event_statistics(),
        "risk_indicators": _stub_risk_indicators(),  # filled by flags.py
        "details": details,
        "source_events": cluster.to_source_events(),
        "enrichment_meta": {
            "enriched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "enrichment_sources_used": ["IAM", "CMDB", "behavioral-baseline"],
            "enrichment_version": "2.0",
        },
        "_seen_before": seen_before,   # Internal pipeline metadata; removed before schema validation
        # Internal pipeline metadata; removed before schema validation.
        # target_entity.criticality always has a number (schema requires
        # it), but for uncurated hosts that number is a hash-derived guess,
        # not a real judgment. flags.py must only let cross_tier fire on a
        # KNOWN criticality -- otherwise it's scoring against noise dressed
        # up as data (see knowledge_store/store.py get_target_info docstring).
        "_target_criticality_known": target_info["criticality_known"],
        # Internal pipeline metadata; removed before schema validation.
        # Restricted to auth_orientation == "LogOn" -- see cluster.py's
        # logon_only_events() docstring. flags.py must detect brute-force
        # and high-frequency signals from actual login attempts only, not
        # from LogOff/TGS/TGT/AuthMap events mixed into the same cluster.
        "_logon_only_events": cluster.logon_only_events(),
    }


def enrich_all(clusters: list) -> list[dict]:
    """
    Enrich every cluster, tracking (user, target) pairs seen so far —
    IN CHRONOLOGICAL ORDER — so historical_baseline reflects "has this
    pair appeared earlier in this run," not just "does it appear more
    than once anywhere in the batch."

    Tracks a COUNT per pair, not just a boolean seen/not-seen — flags.py
    uses the count as negative evidence (an established, repeated access
    pattern should reduce suspicion, not just fail to add to it).
    """
    clusters_sorted = sorted(clusters, key=lambda c: c.start_time)
    prior_access_counts: dict[tuple[str, str], int] = {}
    enriched = []

    for i, cluster in enumerate(clusters_sorted, start=1):
        key = (cluster.user, cluster.target)
        prior_count = prior_access_counts.get(key, 0)
        seen_before = prior_count > 0
        eio = enrich_cluster(cluster, i, seen_before)
        eio["_prior_access_count"] = prior_count  # internal; stripped before schema validation
        enriched.append(eio)
        prior_access_counts[key] = prior_count + 1

    return enriched


if __name__ == "__main__":
    from perception.cluster import cluster_events
    from perception.normalize import load_normalized, RAW_CACHE_PATH

    rows = list(load_normalized(RAW_CACHE_PATH))
    clusters = cluster_events(rows)
    print(f"Loaded {len(rows)} rows -> {len(clusters)} clusters")

    enriched = enrich_all(clusters)
    print(f"Enriched {len(enriched)} incidents")

    example = max(enriched, key=lambda e: e["event_statistics"]["total_raw_events_clustered"])
    import json
    preview = {k: v for k, v in example.items() if k != "_seen_before"}
    print("\nLargest cluster's enriched EIO (pre-flags.py):")
    print(json.dumps(preview, indent=2)[:1500])