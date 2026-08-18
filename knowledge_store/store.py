"""
knowledge_store/store.py

The Internal Knowledge Store's IAM + CMDB lookup interface. enrich.py calls
get_actor_info() and get_target_info() for every (user, host) it needs to
resolve — it never needs to know whether the answer came from the curated
core or the fallback generator.

Design: curated core (data/knowledge_store/curated_entities.json) checked
first; anything not found falls back to a deterministic, rule-based
generator. "Deterministic" matters — we use a hash of the entity ID as the
random seed so the SAME host/user always gets the SAME fallback values
across runs. Without this, re-running the pipeline would silently change
your risk scores for no real reason, which would be confusing and would
undermine reproducibility in a writeup.
"""

from __future__ import annotations

import hashlib
import json
import os

CURATED_PATH = os.path.join(
    os.path.dirname(__file__), "..", "data", "knowledge_store", "curated_entities.json"
)

_curated_cache: dict | None = None


def _load_curated() -> dict:
    global _curated_cache
    if _curated_cache is None:
        if os.path.exists(CURATED_PATH):
            with open(CURATED_PATH, "r", encoding="utf-8") as f:
                _curated_cache = json.load(f)
        else:
            _curated_cache = {"users": {}, "hosts": {}}
    return _curated_cache


def _seeded_int(entity_id: str, low: int, high: int) -> int:
    """Deterministic pseudo-random int in [low, high], stable across runs."""
    digest = hashlib.md5(entity_id.encode("utf-8")).hexdigest()
    return low + (int(digest, 16) % (high - low + 1))


def get_actor_info(user_id: str) -> dict:
    """
    Returns: { type, department, privilege_tier, auth_strength }
    Checks curated core first, else generates a deterministic fallback
    based on naming patterns (LANL convention: names ending in '$' are
    machine/service accounts, 'ANONYMOUS LOGON' is unauthenticated).
    """
    curated = _load_curated().get("users", {})
    if user_id in curated:
        c = curated[user_id]
        return {
            "type": c.get("type", "user"),
            "department": c.get("department", "Unknown"),
            "privilege_tier": c.get("privilege_tier", 3),
            "auth_strength": c.get("auth_strength", "unknown"),
        }

    if user_id == "ANONYMOUS LOGON":
        return {"type": "unknown", "department": "Unauthenticated", "privilege_tier": 5, "auth_strength": "none"}

    if user_id.endswith("$"):
        # machine / service account
        return {
            "type": "service_account",
            "department": "Unknown",
            "privilege_tier": _seeded_int(user_id, 2, 4),
            "auth_strength": "cert",
        }

    return {
        "type": "user",
        "department": "Unknown",
        "privilege_tier": _seeded_int(user_id, 2, 4),
        "auth_strength": "unknown",
    }


def get_target_info(host_id: str) -> dict:
    """
    Returns: { asset_type, criticality, network_zone, criticality_known }
    Checks curated core first, else generates a deterministic fallback.

    criticality_known distinguishes a REAL business-importance judgment
    (from the curated core) from a GUESSED filler value (hash-derived
    fallback, used only so downstream schema/display code always has a
    number to show). This matters because flags.py's "critical asset"
    signal must never fire off a guess -- widening or narrowing the
    fallback's numeric range just changes what fraction of unknown hosts
    get randomly mislabeled "critical" or "not critical"; it can't turn
    a guess into real evidence. Only criticality_known=True values are
    allowed to influence cross_tier / critical_destination_asset scoring.
    """
    curated = _load_curated().get("hosts", {})
    if host_id in curated:
        c = curated[host_id]
        return {
            "asset_type": c.get("asset_type", "workstation"),
            "criticality": c.get("criticality", 3),
            "network_zone": c.get("network_zone", "unknown"),
            "criticality_known": True,
        }

    return {
        "asset_type": "workstation",
        "criticality": _seeded_int(host_id, 1, 4),  # filler only, not evidence -- see criticality_known
        "network_zone": "unknown",
        "criticality_known": False,
    }


def has_prior_access(user_id: str, host_id: str, seen_pairs: set[tuple[str, str]]) -> bool:
    """
    Historical baseline check. seen_pairs is expected to be built by the
    caller from earlier clusters/incidents (e.g. everything before the
    current observation window) — this function itself holds no state,
    it just answers the question given what you tell it you've seen.
    """
    return (user_id, host_id) in seen_pairs


if __name__ == "__main__":
    # Smoke test: one curated user, one curated host, one of each fallback
    print("Curated user U317:", get_actor_info("U317"))
    print("Curated host C660:", get_target_info("C660"))
    print("Fallback user U9999 (uncurated):", get_actor_info("U9999"))
    print("Fallback host C9999 (uncurated):", get_target_info("C9999"))
    print("Machine account C101$:", get_actor_info("C101$"))
    print("Anonymous logon:", get_actor_info("ANONYMOUS LOGON"))

    # determinism check
    a1 = get_actor_info("U9999")
    a2 = get_actor_info("U9999")
    assert a1 == a2, "fallback should be deterministic across calls"
    print("\nDeterminism check passed.")