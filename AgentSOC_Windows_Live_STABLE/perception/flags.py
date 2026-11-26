"""
perception/flags.py

Deviation flag + risk indicator derivation — the last Perception Layer
stage. Takes the schema-shaped-but-stubbed dicts from enrich.py and fills
in context.deviation_flags, context.attack_technique_hint, and
risk_indicators with real derived values.

Kept separate from enrich.py deliberately: enrich.py only does lookups
(one entity at a time), flags.py makes judgments that need the whole
enriched picture (actor tier vs. target criticality, sequence of
failures/successes, etc.).

Known limitation, stated plainly rather than faked: geo_anomaly is always
False here. LANL's auth dataset carries no geolocation data, so there is
nothing to compare against — this mirrors the paper's own stated scope
limits (Section III: zero-day and some signal types are out of scope).
"""

from __future__ import annotations

from datetime import datetime

from config import FAILED_LOGIN_THRESHOLD

# Thresholds — deliberately named constants, not magic numbers, so they're
# easy to tune later and easy to point to in a writeup.
CRITICAL_ASSET_THRESHOLD = 7          # target_entity.criticality >= this -> "critical destination"
HIGH_FREQUENCY_EVENT_COUNT = 20       # total_raw_events_clustered >= this, all successes -> notable burst

# --- Confidence scoring constants -------------------------------------
# Design note (replaces a flat additive formula — see git history):
#   1. STRONG signals (brute_force, cross_tier) are specific/diagnostic on
#      their own and each contribute a large, direct weight.
#   2. GENERIC signals (rare_event, high_frequency, off_hours) are weak
#      and non-specific individually, so their combined contribution is
#      CAPPED — several generic flags firing together can never outscore
#      a single strong, specific one. This fixes "count of flags fired"
#      being conflated with "how diagnostic the evidence actually is."
#   3. INTERACTION BONUS: when 2+ strong signals co-occur, the combination
#      is more dangerous than the sum of its parts (e.g. brute-forced
#      credentials THEN used to cross a privilege boundary is worse than
#      either alone) — modeled as an explicit bonus, not just addition.
#   4. NEGATIVE EVIDENCE: an established, repeated access pattern for this
#      (user, target) pair is real evidence AGAINST a threat, not neutral.
#      Previously seen_before only ever failed to add to the score; now a
#      genuinely familiar pattern actively lowers it.
CONFIDENCE_BASE = 0.25
STRONG_SIGNAL_WEIGHTS = {"brute_force": 0.30, "cross_tier": 0.20}
# rare_event deliberately excluded from scoring: in a single-batch run
# every (user, target) pair is "never seen before" by construction, since
# there is no prior history to compare against yet. It fired on 100% of
# incidents in the real sample -- a tautology, not evidence. Still surfaced
# in deviation_flags/rare_event_for_actor for visibility, just not scored.
# Revisit once cross-batch/temporal history exists to make it meaningful.
GENERIC_SIGNAL_WEIGHTS = {"high_frequency": 0.07, "off_hours": 0.05}
GENERIC_SIGNAL_CAP = 0.10              # weak signals combined can't exceed this
STRONG_INTERACTION_BONUS = 0.10        # applied when 2+ strong signals co-occur
ESTABLISHED_PATTERN_THRESHOLD = 3      # prior_access_count >= this -> "established", strong negative evidence
ESTABLISHED_PATTERN_PENALTY = 0.15
FAMILIAR_PATTERN_PENALTY = 0.05        # 1-2 prior accesses -> mild negative evidence


def _is_brute_force_sequence(source_events: list[dict]) -> bool:
    """
    True brute force needs ORDER: failure(s) followed by a success, not
    just "at least one of each somewhere in the cluster." Sorted already
    by enrich.py's to_source_events(), but we don't assume that here.
    """
    ordered = sorted(source_events, key=lambda e: int(e["event_time"]))
    saw_failure = False
    for ev in ordered:
        if ev["result"] == "Failure":
            saw_failure = True
        elif ev["result"] == "Success" and saw_failure:
            return True
    return False


def _is_off_hours(timestamp_iso: str, eio: dict | None = None) -> bool:
    """
    In LIVE mode compute off_hours from event real time converted to LOCAL time.
    Default business hours 08:00-18:00, configurable via AGENTSOC_BUSINESS_HOURS.
    Remains False for LANL replay because LANL timestamps are synthetic.
    """
    if not eio or not timestamp_iso:
        return False
    is_live = (
        eio.get("ingestion", {}).get("source_system") == "AgentSOC-Realtime-Stream"
        and "LANL" not in str(eio.get("ingestion", {}).get("raw_event_ref", ""))
        and "Windows" in str(eio.get("details", {}).get("source_type", ""))
    )
    if not is_live:
        return False

    try:
        import os
        import re
        val = str(timestamp_iso).strip().replace("Z", "+00:00")
        val = re.sub(r"(\.\d{6})\d+", r"\1", val)
        dt = datetime.fromisoformat(val)
        local_dt = dt.astimezone()

        if local_dt.weekday() in (5, 6):
            return True

        b_hours = os.getenv("AGENTSOC_BUSINESS_HOURS", "08:00-18:00").strip()
        parts = b_hours.split("-")
        if len(parts) == 2:
            start_h, start_m = map(int, parts[0].split(":"))
            end_h, end_m = map(int, parts[1].split(":"))
        else:
            start_h, start_m = 8, 0
            end_h, end_m = 18, 0

        event_minutes = local_dt.hour * 60 + local_dt.minute
        start_minutes = start_h * 60 + start_m
        end_minutes = end_h * 60 + end_m

        return event_minutes < start_minutes or event_minutes >= end_minutes
    except Exception:
        return False


def derive_flags(eio: dict) -> dict:
    """
    Mutates and returns eio with context.deviation_flags,
    context.attack_technique_hint, and risk_indicators filled in with
    real derived values instead of enrich.py's neutral stubs.
    """
    stats = eio["event_statistics"]
    actor = eio["actor"]
    target = eio["target_entity"]
    seen_before = eio.get("_seen_before", False)
    prior_access_count = eio.get("_prior_access_count", 0)
    target_criticality_known = eio.get("_target_criticality_known", False)
    # LogOn-only view -- see cluster.py's logon_only_events() /
    # enrich.py's _logon_only_events docstrings. Falls back to full
    # source_events if absent (e.g. hand-built test fixtures that predate
    # this field) so existing callers/tests don't silently break.
    logon_events = eio.get("_logon_only_events", eio["source_events"])

    rare_event = not seen_before
    # Gated on target_criticality_known: an uncurated host's criticality
    # is a hash-derived filler value with no real basis, so it must never
    # be allowed to trigger "critical destination" -- that would just be
    # scoring a coin flip as if it were topology-aware reasoning. Only a
    # criticality value that actually came from the curated core counts.
    critical_target = target_criticality_known and (target["criticality"] or 0) >= CRITICAL_ASSET_THRESHOLD
    cross_tier = critical_target and rare_event

    # Both brute_force and high_frequency reason over LogOn events only --
    # LogOff/TGS/TGT/AuthMap events mixed into the same cluster are not
    # login attempts and must not be able to fake or dilute either signal
    # (e.g. a LogOff "Success" right after a failed LogOn is not a
    # successful brute-force; a burst padded with routine TGS ticket
    # renewals is not necessarily a high-frequency access burst).
    live_sequence = eio.get("details", {}).get("live_auth_sequence", {})
    brute_force = bool(live_sequence.get("threshold_met")) if live_sequence else _is_brute_force_sequence(logon_events)

    logon_failed = sum(1 for e in logon_events if e["result"] == "Failure")
    logon_total = len(logon_events)
    high_frequency = (
        logon_total >= HIGH_FREQUENCY_EVENT_COUNT
        and logon_failed == 0
    )

    off_hours = _is_off_hours(eio["event_core"]["timestamp"], eio)

    geo_anomaly = False  # see module docstring — no geo data available in this dataset

    win_details = eio.get("details", {})
    event_ids = set(win_details.get("event_ids", []))
    suspicious_process = bool(win_details.get("suspicious_processes"))
    suspicious_network = bool(win_details.get("suspicious_networks"))
    privileged_activity = 4672 in event_ids
    service_install = bool(event_ids.intersection({4697, 7045}))

    deviation_flags = []
    if rare_event:
        deviation_flags.append("first_observed_user_destination_access")
    if critical_target:
        deviation_flags.append("critical_destination_asset")
    if brute_force:
        deviation_flags.append("brute-force-then-success")
    if high_frequency:
        deviation_flags.append("high_frequency_repeated_access")
    if logon_failed >= FAILED_LOGIN_THRESHOLD and not brute_force:
        deviation_flags.append("repeated_authentication_failures")
    if suspicious_process:
        deviation_flags.append("suspicious_process_creation")
    if suspicious_network:
        deviation_flags.append("suspicious_network_activity")
    if privileged_activity:
        deviation_flags.append("special_privileges_assigned")
    if service_install:
        deviation_flags.append("service_installation_observed")
    if off_hours:
        deviation_flags.append("off_hours_activity")
    if actor["type"] == "unknown":
        deviation_flags.append("unauthenticated_actor")

    # MITRE hint priority: most specific/severe signal wins if multiple fire
    if brute_force:
        attack_technique_hint = "T1110"       # Brute Force
    elif suspicious_process:
        attack_technique_hint = "T1059"       # Command and Scripting Interpreter
    elif service_install:
        attack_technique_hint = "T1543"       # Create or Modify System Process
    elif suspicious_network:
        attack_technique_hint = "T1049"       # System Network Connections Discovery / network context signal
    elif cross_tier:
        attack_technique_hint = "T1078.002"   # Valid Accounts: Domain Accounts
    elif high_frequency:
        attack_technique_hint = "T1078"       # Valid Accounts
    else:
        attack_technique_hint = None

    # --- Confidence scoring ------------------------------------------
    # See module-level constants block for the full rationale. Shape:
    #   base + strong_signals + capped_generic_signals + interaction_bonus
    #        - familiarity_penalty, clipped to [0.02, 0.99]

    strong_fired = {
        "brute_force": brute_force,
        "cross_tier": cross_tier,
        "suspicious_process": suspicious_process,
        "suspicious_network": suspicious_network,
        "service_install": service_install,
    }
    strong_weights = {
        **STRONG_SIGNAL_WEIGHTS,
        "suspicious_process": 0.18,
        "suspicious_network": 0.16,
        "service_install": 0.20,
    }
    strong_sum = sum(
        weight for name, weight in strong_weights.items() if strong_fired[name]
    )
    strong_count = sum(1 for fired in strong_fired.values() if fired)

    generic_fired = {"high_frequency": high_frequency, "off_hours": off_hours}
    generic_raw_sum = sum(
        weight for name, weight in GENERIC_SIGNAL_WEIGHTS.items() if generic_fired[name]
    )
    generic_capped = min(generic_raw_sum, GENERIC_SIGNAL_CAP)

    interaction_bonus = STRONG_INTERACTION_BONUS if strong_count >= 2 else 0.0

    if prior_access_count >= ESTABLISHED_PATTERN_THRESHOLD:
        familiarity_penalty = ESTABLISHED_PATTERN_PENALTY
    elif prior_access_count >= 1:
        familiarity_penalty = FAMILIAR_PATTERN_PENALTY
    else:
        familiarity_penalty = 0.0

    confidence = (
        CONFIDENCE_BASE + strong_sum + generic_capped + interaction_bonus - familiarity_penalty
    )
    confidence = max(0.02, min(confidence, 0.99))

    eio["context"]["deviation_flags"] = deviation_flags
    eio["context"]["attack_technique_hint"] = attack_technique_hint
    eio["risk_indicators"] = {
        "cross_tier_access": cross_tier,
        "off_hours": off_hours,
        "geo_anomaly": geo_anomaly,
        "rare_event_for_actor": rare_event,
        "brute_force_pattern": brute_force,
        "repeated_authentication_failures": logon_failed >= FAILED_LOGIN_THRESHOLD and not brute_force,
        "suspicious_process": suspicious_process,
        "suspicious_network": suspicious_network,
        "privileged_activity": privileged_activity,
        "service_installation": service_install,
        "confidence_of_flags": round(confidence, 2),
    }

    return eio


def flags_all(enriched: list[dict]) -> list[dict]:
    """Apply derive_flags to every enriched EIO in the batch."""
    return [derive_flags(eio) for eio in enriched]


if __name__ == "__main__":
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

    from perception.cluster import cluster_events
    from perception.normalize import load_normalized, RAW_CACHE_PATH

    try:
        from perception.enrich import enrich_all
    except ImportError:
        from enrich import enrich_all

    rows = list(load_normalized(RAW_CACHE_PATH))
    clusters = cluster_events(rows)
    enriched = enrich_all(clusters)
    flagged = flags_all(enriched)

    with_flags = [e for e in flagged if e["context"]["deviation_flags"]]
    print(f"{len(flagged)} total incidents, {len(with_flags)} carry at least one deviation flag")

    top = max(flagged, key=lambda e: e["risk_indicators"]["confidence_of_flags"])
    print("\nHighest-confidence incident:")
    print(f"  {top['incident_id']}: {top['actor']['id']} -> {top['target_entity']['host_or_ip']}")
    print(f"  flags: {top['context']['deviation_flags']}")
    print(f"  MITRE hint: {top['context']['attack_technique_hint']}")
    print(f"  risk_indicators: {top['risk_indicators']}")

    brute_force_count = sum(1 for e in flagged if e["risk_indicators"]["brute_force_pattern"])
    print(f"\nBrute-force-pattern incidents found in sample: {brute_force_count}")