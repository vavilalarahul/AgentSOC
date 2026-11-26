"""
perception/schema.py

Enforced pydantic implementation of the Enriched Incident Object (EIO) v2
schema. This is the Perception Layer's output contract: every incident
that leaves cluster.py -> enrich.py -> flags.py must validate against
EnrichedIncidentObject before it's considered "done."

Source of truth for the schema shape: enriched_incident_schema_v2.md
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator, ConfigDict


# ---------------------------------------------------------------------------
# Enums — every field the schema doc calls "enum: a | b | c" becomes one of
# these, so a typo or unexpected source value fails loudly at ingestion
# instead of drifting silently into NCE/SSE/RSEM later.
# ---------------------------------------------------------------------------

class LogCategory(str, Enum):
    AUTH = "auth"
    FIREWALL = "firewall"
    EDR = "edr"
    DNS = "dns"
    CLOUD_API = "cloud_api"
    EMAIL = "email"
    PROXY = "proxy"
    PROCESS = "process"
    NETFLOW = "netflow"
    OTHER = "other"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    BLOCKED = "blocked"
    ALLOWED = "allowed"
    UNKNOWN = "unknown"


class ActorType(str, Enum):
    USER = "user"
    SERVICE_ACCOUNT = "service_account"
    PROCESS = "process"
    SYSTEM = "system"
    UNKNOWN = "unknown"


class AuthStrength(str, Enum):
    MFA = "mfa"
    PASSWORD_ONLY = "password_only"
    CERT = "cert"
    NONE = "none"
    UNKNOWN = "unknown"


class AssetType(str, Enum):
    WORKSTATION = "workstation"
    SERVER = "server"
    NETWORK_DEVICE = "network_device"
    CLOUD_RESOURCE = "cloud_resource"
    EXTERNAL = "external"
    UNKNOWN = "unknown"


class SourceEventResult(str, Enum):
    SUCCESS = "Success"
    FAILURE = "Failure"
    BLOCKED = "Blocked"
    ALLOWED = "Allowed"
    UNKNOWN = "Unknown"


# ---------------------------------------------------------------------------
# Nested blocks — one pydantic model per top-level key in the schema doc
# ---------------------------------------------------------------------------

class Ingestion(BaseModel):
    source_system: str
    log_category: LogCategory
    raw_event_ref: str


class EventCore(BaseModel):
    timestamp: datetime
    event_time_raw: Optional[str] = None  # kept as string; source-native format (e.g. LANL relative int)
    event_type: str
    action: str
    outcome: Outcome
    severity_raw: Optional[str] = None


class Actor(BaseModel):
    type: ActorType
    id: str
    privilege_tier: int = Field(ge=1, description="1 = highest privilege")
    department: Optional[str] = None
    auth_strength: Optional[AuthStrength] = None


class SourceEntity(BaseModel):
    host_or_ip: str
    asset_type: AssetType
    criticality: Optional[int] = Field(default=None, ge=0, le=10)
    network_zone: Optional[str] = None


class TargetEntity(BaseModel):
    host_or_ip: str
    asset_type: AssetType
    criticality: Optional[int] = Field(default=None, ge=0, le=10)
    network_zone: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = None


class Context(BaseModel):
    historical_baseline: str
    deviation_flags: list[str] = Field(default_factory=list)
    related_incident_ids: list[str] = Field(default_factory=list)
    attack_technique_hint: Optional[str] = None  # MITRE ATT&CK ID, e.g. "T1110"

    @field_validator("attack_technique_hint")
    @classmethod
    def _validate_mitre_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if not v.startswith("T") or not v[1:].replace(".", "").isdigit():
            raise ValueError(f"attack_technique_hint '{v}' doesn't look like a MITRE ATT&CK ID (expected e.g. 'T1110' or 'T1078.002')")
        return v


class EventStatistics(BaseModel):
    observation_window: str  # e.g. "5 minutes" — kept human-readable per schema doc
    failed_attempts: int = Field(ge=0)
    successful_attempts: int = Field(ge=0)
    total_raw_events_clustered: int = Field(ge=1)

    @field_validator("total_raw_events_clustered")
    @classmethod
    def _cluster_count_consistent(cls, v: int, info) -> int:
        failed = info.data.get("failed_attempts")
        succeeded = info.data.get("successful_attempts")
        if failed is not None and succeeded is not None and v < (failed + succeeded):
            raise ValueError(
                f"total_raw_events_clustered ({v}) is less than failed+successful attempts "
                f"({failed}+{succeeded}={failed + succeeded}) — clustering math doesn't add up"
            )
        return v


class RiskIndicators(BaseModel):
    cross_tier_access: bool
    off_hours: bool
    geo_anomaly: bool
    rare_event_for_actor: bool
    brute_force_pattern: bool
    repeated_authentication_failures: bool = False
    suspicious_process: bool = False
    suspicious_network: bool = False
    privileged_activity: bool = False
    service_installation: bool = False
    confidence_of_flags: float = Field(ge=0.0, le=1.0)


class SourceEvent(BaseModel):
    event_id: str
    event_time: str  # raw/native time value; not forced to ISO since source formats vary (e.g. LANL relative seconds)
    result: SourceEventResult
    event_id_native: int | None = None
    event_type: str | None = None


class EnrichmentMeta(BaseModel):
    enriched_at: datetime
    enrichment_sources_used: list[str] = Field(default_factory=list)
    enrichment_version: str = "2.0"


# ---------------------------------------------------------------------------
# Top-level EIO
# ---------------------------------------------------------------------------

class EnrichedIncidentObject(BaseModel):
    incident_id: str
    schema_version: str = "2.0"

    ingestion: Ingestion
    event_core: EventCore
    actor: Actor
    source_entity: SourceEntity
    target_entity: TargetEntity
    context: Context
    event_statistics: EventStatistics
    risk_indicators: RiskIndicators
    details: dict = Field(default_factory=dict)  # source-specific payload, shape varies by log_category
    source_events: list[SourceEvent] = Field(default_factory=list)
    enrichment_meta: EnrichmentMeta

    @field_validator("incident_id")
    @classmethod
    def _validate_incident_id(cls, v: str) -> str:
        if not v.startswith("INC-"):
            raise ValueError(f"incident_id '{v}' must start with 'INC-' (e.g. 'INC-0001')")
        return v

    @field_validator("source_events")
    @classmethod
    def _source_events_present(cls, v: list[SourceEvent]) -> list[SourceEvent]:
        if len(v) == 0:
            raise ValueError("source_events must contain at least one raw event — an EIO with no evidence is not a valid incident")
        return v

        # Reject unknown fields outright rather than silently dropping them —
        # if upstream code starts emitting a field not in the schema, that's
        # a signal to update this contract deliberately, not a thing to ignore.
        model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# Convenience: validate a raw dict (e.g. straight from json.load) and return
# either the parsed model or a clear list of validation errors.
# ---------------------------------------------------------------------------

def validate_eio(raw: dict) -> EnrichedIncidentObject:
    """
    Validate a raw dict against the EIO v2 contract.
    Raises pydantic.ValidationError with a readable field-by-field report
    if the object doesn't conform.
    """
    return EnrichedIncidentObject.model_validate(raw)


if __name__ == "__main__":
    # Smoke test using the worked example from enriched_incident_schema_v2.md
    example = {
        "incident_id": "INC-0001",
        "schema_version": "2.0",
        "ingestion": {"source_system": "LANL-auth-sim", "log_category": "auth", "raw_event_ref": "raw:lanl:183710-183742"},
        "event_core": {
            "timestamp": "2026-07-24T09:12:38Z",
            "event_time_raw": "12567",
            "event_type": "Authentication Attempt",
            "action": "login",
            "outcome": "success",
            "severity_raw": "medium",
        },
        "actor": {"type": "user", "id": "U123", "privilege_tier": 2, "department": "Finance", "auth_strength": "password_only"},
        "source_entity": {"host_or_ip": "C2104", "asset_type": "workstation"},
        "target_entity": {"host_or_ip": "C3201", "asset_type": "server", "criticality": 9},
        "context": {
            "historical_baseline": "user has never accessed C3201 before (0 prior accesses)",
            "deviation_flags": ["first_observed_user_destination_access", "critical_destination_asset", "brute-force-then-success"],
            "related_incident_ids": [],
            "attack_technique_hint": "T1110",
        },
        "event_statistics": {"observation_window": "5 minutes", "failed_attempts": 3, "successful_attempts": 1, "total_raw_events_clustered": 4},
        "risk_indicators": {
            "cross_tier_access": True, "off_hours": False, "geo_anomaly": False,
            "rare_event_for_actor": True, "brute_force_pattern": True, "confidence_of_flags": 0.87,
        },
        "details": {"auth_protocol": "Kerberos", "logon_type": "Network", "ticket_type": "TGT"},
        "source_events": [
            {"event_id": "LANL-183710", "event_time": "12520", "result": "Failure"},
            {"event_id": "LANL-183725", "event_time": "12540", "result": "Failure"},
            {"event_id": "LANL-183736", "event_time": "12555", "result": "Failure"},
            {"event_id": "LANL-183742", "event_time": "12567", "result": "Success"},
        ],
        "enrichment_meta": {
            "enriched_at": "2026-07-24T09:12:40Z",
            "enrichment_sources_used": ["IAM", "CMDB", "behavioral-baseline"],
            "enrichment_version": "2.0",
        },
    }
    eio = validate_eio(example)
    print("Valid EIO:", eio.incident_id)
    print(eio.model_dump_json(indent=2)[:300], "...")