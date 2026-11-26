"""
knowledge_store/store.py

The Internal Knowledge Store's IAM + CMDB lookup interface. enrich.py calls
get_actor_info() and get_target_info() for every (user, host) it needs to
resolve -- it never needs to know whether the answer came from the curated
core or the fallback generator.

Design: curated core (data/knowledge_store/curated_entities.json) checked
first; anything not found falls back to a deterministic, rule-based
generator. "Deterministic" matters -- we use a hash of the entity ID as the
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


_observed_edges: set[tuple[str, str, str]] = set()


def record_observed_edge(source: str, target: str, protocol: str = "ANY") -> None:
    """Record an observed telemetry communication edge between two nodes."""
    s = (source or "").strip().upper()
    t = (target or "").strip().upper()
    p = (protocol or "ANY").strip().upper()
    if s and t:
        _observed_edges.add((s, t, p))
        _observed_edges.add((s, t, "ANY"))


def has_observed_edge(source: str, target: str, protocol: str | None = None) -> bool:
    """Check if an edge was observed in telemetry."""
    s = (source or "").strip().upper()
    t = (target or "").strip().upper()
    if not s or not t or s == t:
        return True
    p = (protocol or "ANY").strip().upper()
    if (s, t, p) in _observed_edges or (s, t, "ANY") in _observed_edges:
        return True
    return any(e[0] == s and e[1] == t for e in _observed_edges)


def get_actor_info(user_id: str) -> dict:
    """
    Resolves actor metadata.
    Returns: { type, department, privilege_tier, auth_strength, source, privilege_known }
    Checks curated core first, else generates a deterministic fallback
    based on naming patterns with source="hash_baseline".
    """
    curated = _load_curated().get("users", {})
    if user_id in curated:
        c = curated[user_id]
        return {
            "type": c.get("type", "user"),
            "department": c.get("department", "Unknown"),
            "privilege_tier": c.get("privilege_tier", 3),
            "auth_strength": c.get("auth_strength", "unknown"),
            "source": "curated",
            "privilege_known": True,
        }

    if user_id == "ANONYMOUS LOGON":
        return {
            "type": "unknown",
            "department": "Unauthenticated",
            "privilege_tier": 5,
            "auth_strength": "none",
            "source": "hash_baseline",
            "privilege_known": False,
        }

    if user_id.endswith("$"):
        # machine / service account
        return {
            "type": "service_account",
            "department": "Unknown",
            "privilege_tier": _seeded_int(user_id, 2, 4),
            "auth_strength": "cert",
            "source": "hash_baseline",
            "privilege_known": False,
        }

    return {
        "type": "user",
        "department": "Unknown",
        "privilege_tier": _seeded_int(user_id, 2, 4),
        "auth_strength": "unknown",
        "source": "hash_baseline",
        "privilege_known": False,
    }


def get_target_info(host_id: str) -> dict:
    """
    Returns: { asset_type, criticality, network_zone, criticality_known, source }
    Checks curated core first, else generates a deterministic fallback.
    """
    curated = _load_curated().get("hosts", {})
    if host_id in curated:
        c = curated[host_id]
        return {
            "asset_type": c.get("asset_type", "workstation"),
            "criticality": c.get("criticality", 3),
            "network_zone": c.get("network_zone", "unknown"),
            "criticality_known": True,
            "source": "curated",
        }

    return {
        "asset_type": "workstation",
        "criticality": _seeded_int(host_id, 1, 4),
        "network_zone": "unknown",
        "criticality_known": False,
        "source": "hash_baseline",
    }


def has_prior_access(user_id: str, host_id: str, seen_pairs: set[tuple[str, str]]) -> bool:
    """Historical baseline check for user-host pairs."""
    return (user_id, host_id) in seen_pairs


# ---------------------------------------------------------------
# DYNAMIC OPERATIONAL STATE (Closed-Loop Sense-Reason-Act)
# ---------------------------------------------------------------

_dynamic_hosts_state: dict[str, str] = {}
_dynamic_users_state: dict[str, str] = {}
_audit_records: list[dict] = []


def update_host_status(host_id: str, status: str) -> None:
    """Updates host operational status (e.g. 'ISOLATED', 'QUARANTINED', 'ACTIVE')."""
    _dynamic_hosts_state[host_id] = status


def update_user_status(user_id: str, status: str) -> None:
    """Updates user operational status (e.g. 'SESSION_REVOKED', 'MFA_ENFORCED', 'ACTIVE')."""
    _dynamic_users_state[user_id] = status


def get_host_status(host_id: str) -> str:
    """Returns the current dynamic host status, defaulting to 'ACTIVE'."""
    return _dynamic_hosts_state.get(host_id, "ACTIVE")


def get_user_status(user_id: str) -> str:
    """Returns the current dynamic user status, defaulting to 'ACTIVE'."""
    return _dynamic_users_state.get(user_id, "ACTIVE")


def record_action_audit(record: dict) -> None:
    """Logs an executed action/playbook audit entry into the knowledge store."""
    _audit_records.append(record)


def get_dynamic_state() -> dict:
    """Returns the dynamic behavioral and operational state of the knowledge store."""
    return {
        "hosts": dict(_dynamic_hosts_state),
        "users": dict(_dynamic_users_state),
        "audit_records_count": len(_audit_records),
        "recent_audits": _audit_records[-10:],
    }


def reset_dynamic_state() -> None:
    """Resets dynamic operational state during session re-initialization."""
    global _dynamic_hosts_state, _dynamic_users_state, _audit_records
    _dynamic_hosts_state = {}
    _dynamic_users_state = {}
    _audit_records = []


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