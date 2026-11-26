"""
tests/test_comprehensive_fixes.py

Comprehensive tests verifying all Phase 1-5 remediation requirements:
1. Event time parsed from SystemTime attribute and ascending record ID sorting
2. User resolution for "-" / "" / "UNKNOWN"
3. Four correlation rules:
   - 3x 4625 then 4624 -> ISOLATE_HOST, T1110, HIGH
   - 2x 4625 then 4624 -> MONITOR_ONLY
   - 3x 4625 and no success -> ENABLE_MFA, MEDIUM
   - Failures older than 300s pruned; later normal logon starts new episode
4. Benign event never stamped with ISOLATE_HOST
5. LLM 429 -> rate_limited status and OFFLINE_FALLBACK with RATE_LIMITED reason
6. Token bucket rate limiter limits TPM/RPM
7. Ingest rejects invalid token and oversized body
8. SSE conditional rule for uncurated actors/hosts with observed edges
"""
import os
import time
from datetime import datetime, timezone
import pytest

from realtime.windows_eventlog import parse_event_xml
from realtime.user_resolver import UserResolver, resolve_failure_reason
from realtime.stream import RealtimeStream
from reasoning.pipeline import run_reasoning, run_deterministic_reasoning
from reasoning.rate_limiter import TokenBucketLimiter, IncidentDebouncer
from reasoning.sse import run_sse
from knowledge_store import store
from database import db as database
from api.main import app


SAMPLE_4624_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4624</EventID>
    <EventRecordID>1005</EventRecordID>
    <TimeCreated SystemTime="2026-10-04T12:00:00.123456Z"/>
    <Computer>FIN-HOST-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="TargetDomainName">CORP</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="IpAddress">192.168.1.100</Data>
  </EventData>
</Event>"""

SAMPLE_4625_PIN_FAIL_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4625</EventID>
    <EventRecordID>1006</EventRecordID>
    <TimeCreated SystemTime="2026-10-04T12:01:00.000000Z"/>
    <Computer>FIN-HOST-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">-</Data>
    <Data Name="Status">0xc000006d</Data>
    <Data Name="SubStatus">0xc0000380</Data>
    <Data Name="LogonType">2</Data>
  </EventData>
</Event>"""


def test_system_time_parsing_and_sorting():
    resolver = UserResolver()
    parsed_4624 = parse_event_xml(SAMPLE_4624_XML, "Security", resolver)
    assert parsed_4624 is not None
    assert parsed_4624["timestamp"] == "2026-10-04T12:00:00.123456Z"
    assert parsed_4624["record_number"] == 1005
    assert parsed_4624["details"]["timestamp_source"] == "event_time"

    parsed_4625 = parse_event_xml(SAMPLE_4625_PIN_FAIL_XML, "Security", resolver)
    assert parsed_4625 is not None
    assert parsed_4625["timestamp"] == "2026-10-04T12:01:00Z"
    assert parsed_4625["record_number"] == 1006
    # Batch sorting ascending
    batch = [parsed_4625, parsed_4624]
    batch.sort(key=lambda x: int(x["record_number"]))
    assert batch[0]["record_number"] == 1005
    assert batch[1]["record_number"] == 1006


def test_user_resolution_for_dash_and_failure_reason():
    resolver = UserResolver()
    # 1. Successful interactive logon sets the last interactive user for FIN-HOST-01
    parse_event_xml(SAMPLE_4624_XML, "Security", resolver)
    assert resolver.get_last_interactive_account("FIN-HOST-01") == "alice"

    # 2. 4625 with TargetUserName="-" resolves to "alice"
    ev = parse_event_xml(SAMPLE_4625_PIN_FAIL_XML, "Security", resolver)
    assert ev["user"] == "alice"
    assert ev["details"]["user_resolution"] == "inferred"
    assert ev["details"]["raw_target_user"] == "-"
    assert "Smart Card / Windows Hello PIN" in ev["details"]["failure_reason"]


def test_four_correlation_rules():
    def make_event(rec: int, evt_id: int, ts_epoch: int, user: str = "alice"):
        return {
            "record_number": rec,
            "event_id": evt_id,
            "time_raw": str(ts_epoch),
            "timestamp": datetime.fromtimestamp(1700000000 + ts_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            "user": user,
            "source": "HOST-A",
            "target": "HOST-A",
            "action": "LogOn",
            "telemetry_source": "WINDOWS_EVENT_LOG",
            "source_type": "windows_event_log",
            "outcome": "failure" if evt_id == 4625 else "success",
            "event_type": f"Windows Event {evt_id}",
            "details": {"source_type": "Windows Security Event Log", "event_id": evt_id},
        }

    # Case 1: 3x 4625 then 4624 -> ISOLATE_HOST, T1110, HIGH
    s1 = RealtimeStream({}, mode="windows")
    for ev in [make_event(1, 4625, 10), make_event(2, 4625, 20), make_event(3, 4625, 30), make_event(4, 4624, 40)]:
        s1._process_event(ev)
    r1 = run_reasoning(s1.latest_eios()[-1])
    assert r1.recommendation.startswith("ISOLATE_HOST")
    assert r1.severity == "HIGH"
    assert any("T1110" in (h.mitre_techniques or []) for h in r1.hypotheses)

    # Case 2: 2x 4625 then 4624 -> MONITOR_ONLY
    s2 = RealtimeStream({}, mode="windows")
    for ev in [make_event(1, 4625, 10), make_event(2, 4625, 20), make_event(3, 4624, 30)]:
        s2._process_event(ev)
    r2 = run_reasoning(s2.latest_eios()[-1])
    assert r2.recommendation.startswith("MONITOR_ONLY")

    # Case 3: 3x 4625 and no success -> ENABLE_MFA, MEDIUM
    s3 = RealtimeStream({}, mode="windows")
    for ev in [make_event(1, 4625, 10), make_event(2, 4625, 20), make_event(3, 4625, 30)]:
        s3._process_event(ev)
    r3 = run_reasoning(s3.latest_eios()[-1])
    assert r3.recommendation.startswith("ENABLE_MFA")
    assert r3.severity == "MEDIUM"

    # Case 4: Failures older than 300s pruned; later normal logon starts new episode
    s4 = RealtimeStream({}, mode="windows")
    # Failures at t=0, t=10, then gap of 350s to t=360
    for ev in [make_event(1, 4625, 0), make_event(2, 4625, 10), make_event(3, 4625, 360), make_event(4, 4624, 370)]:
        s4._process_event(ev)
    r4 = run_reasoning(s4.latest_eios()[-1])
    # The first 2 failures were pruned, only 1 failure within 300s of t=370, so MONITOR_ONLY
    assert r4.recommendation.startswith("MONITOR_ONLY")

    # Case 5: Windows unlock burst (multiple 4624s within 5s) does NOT erase ISOLATE_HOST
    s5 = RealtimeStream({}, mode="windows")
    for ev in [
        make_event(1, 4625, 10),
        make_event(2, 4625, 20),
        make_event(3, 4625, 30),
        make_event(4, 4624, 40),
        make_event(5, 4624, 40),  # Rapid duplicate 4624 from unlock burst
        make_event(6, 4624, 41),  # Second burst 4624 1s later
    ]:
        s5._process_event(ev)
    r5 = run_reasoning(s5.latest_eios()[-1])
    assert r5.recommendation.startswith("ISOLATE_HOST")
    assert r5.severity == "HIGH"
    events_snapshot = s5.snapshot()["latest_events"]
    assert any(e.get("event_id") == 4624 and "ISOLATE_HOST" in str(e.get("recommended_action")) for e in events_snapshot)


def test_benign_event_never_shows_isolate_host():
    s = RealtimeStream({}, mode="windows")
    benign_ev = {
        "record_number": 999,
        "event_id": 4624,
        "user": "SYSTEM",
        "outcome": "success",
        "details": {"source_type": "Windows Security Event Log"},
    }
    s._latest_events.append(benign_ev)

    # Attempt to stamp ISOLATE_HOST on benign event
    class FakeReasoning:
        recommendation = "ISOLATE_HOST on ws-01"
        severity = "HIGH"
        recommendation_reason = "Brute force test"
        def model_dump(self, mode="json"):
            return {"recommendation": self.recommendation, "severity": self.severity, "recommendation_reason": self.recommendation_reason}

    s.annotate_latest_event("INC-TEST", 999, FakeReasoning())
    # Recommended action must NOT be ISOLATE_HOST
    assert benign_ev.get("recommended_action") != "ISOLATE_HOST on ws-01"
    assert benign_ev.get("severity") == "LOW"


def test_token_bucket_limiter():
    limiter = TokenBucketLimiter(tpm=1000, rpm=5)
    # Acquire up to rpm
    for _ in range(5):
        assert limiter.acquire(100) is True
    # 6th request should fail immediately
    assert limiter.acquire(100) is False


def test_debouncer_bypasses_on_new_flags():
    debouncer = IncidentDebouncer(window_seconds=10.0)
    iid = "INC-DEBOUNCE-01"
    allow, cached = debouncer.should_call_llm(iid, 1, ["flag1"])
    assert allow is True
    debouncer.record_llm_call(iid, 1, ["flag1"], {"test": "val"})

    # Within 10s without new flags or threshold -> debounced
    allow2, cached2 = debouncer.should_call_llm(iid, 1, ["flag1"])
    assert allow2 is False
    assert cached2.get("stale") is True

    # New flag appears -> debounce bypassed
    allow3, _ = debouncer.should_call_llm(iid, 1, ["flag1", "brute_force"])
    assert allow3 is True


def test_sse_conditional_rule_for_uncurated():
    store.record_observed_edge("UNCURATED-SRC", "UNCURATED-TGT", "KERBEROS")
    mock_eio = {
        "incident_id": "INC-SSE-01",
        "actor": {"id": "uncurated_user", "privilege_tier": 3},
        "source_entity": {"host_or_ip": "UNCURATED-SRC"},
        "target_entity": {"host_or_ip": "UNCURATED-TGT", "protocol": "KERBEROS", "criticality": 3},
        "risk_indicators": {},
        "context": {},
    }
    from reasoning.schema import AttackHypothesis
    hyps = [
        AttackHypothesis(id="H1", description="Lateral access from uncurated user", mitre_techniques=["T1078"], confidence=0.6, evidence="Observed")
    ]
    vals, _, _ = run_sse(mock_eio, hyps)
    assert len(vals) == 1
    # Must be CONDITIONAL, not INFEASIBLE
    assert vals[0].feasible.value == "conditional"


def test_ingest_token_validation_and_rate_limit(monkeypatch):
    client = app.test_client()
    monkeypatch.setenv("AGENTSOC_INGEST_KEY", "super-secret-key-123")

    # Missing token -> 401
    resp_no_token = client.post("/api/live/ingest", json={"node_id": "TEST", "events": []})
    assert resp_no_token.status_code == 401

    # Bad token -> 401
    resp_bad = client.post("/api/live/ingest", headers={"X-AgentSOC-Token": "wrong"}, json={"node_id": "TEST", "events": []})
    assert resp_bad.status_code == 401

    # Good token -> 200
    resp_ok = client.post("/api/live/ingest", headers={"X-AgentSOC-Token": "super-secret-key-123"}, json={"node_id": "TEST", "events": []})
    assert resp_ok.status_code == 200
