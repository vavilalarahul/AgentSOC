from __future__ import annotations

from realtime.stream import RealtimeStream
from reasoning.pipeline import run_reasoning


def windows_event(record: int, event_id: int, ts: int, *, process: str | None = None, suspicious_network: bool = False):
    details = {
        "source_type": "Windows Security Event Log",
        "event_id": event_id,
        "suspicious_process": bool(process),
        "process_name": process or "",
        "suspicious_network": suspicious_network,
    }
    return {
        "time_raw": str(ts),
        "timestamp": "2026-09-26T23:30:00Z",
        "user": "alice",
        "source": "MY-PC",
        "target": "MY-PC",
        "event_type": f"Windows Event {event_id}",
        "action": {4624: "login", 4625: "login", 4672: "privileged_logon", 4688: "process_start", 7045: "service_install", 5156: "network_connection"}.get(event_id, "windows_event"),
        "outcome": "failure" if event_id == 4625 else "success",
        "auth_orientation": "LogOn" if event_id in (4624, 4625) else ("Process" if event_id == 4688 else ("NetworkFlow" if event_id == 5156 else "WindowsEventLog")),
        "telemetry_source": "WINDOWS_SECURITY_EVENTLOG",
        "source_type": "windows_event_log",
        "record_number": record,
        "event_id": event_id,
        "channel": "Security",
        "process_name": process,
        "details": details,
    }


def recommend(events):
    stream = RealtimeStream({}, mode="windows")
    for event in events:
        stream._process_event(event)
    return run_reasoning(stream.latest_eios()[-1]), stream.latest_eios()[-1]


def test_single_success_is_monitor_only():
    reasoning, eio = recommend([windows_event(1, 4624, 100)])
    assert reasoning.recommendation.startswith("MONITOR_ONLY")
    assert eio["event_statistics"]["successful_attempts"] == 1


def test_single_failure_is_monitor_only():
    reasoning, _ = recommend([windows_event(1, 4625, 100)])
    assert reasoning.recommendation.startswith("MONITOR_ONLY")


def test_repeated_failures_recommend_mfa():
    reasoning, eio = recommend([
        windows_event(1, 4625, 100),
        windows_event(2, 4625, 101),
        windows_event(3, 4625, 102),
    ])
    assert reasoning.recommendation.startswith("ENABLE_MFA")
    assert eio["risk_indicators"]["repeated_authentication_failures"] is True


def test_failures_followed_by_success_isolate_host():
    reasoning, eio = recommend([
        windows_event(1, 4625, 100),
        windows_event(2, 4625, 101),
        windows_event(3, 4625, 102),
        windows_event(4, 4624, 103),
    ])
    assert reasoning.recommendation.startswith("ISOLATE_HOST")
    assert reasoning.severity == "HIGH"
    assert eio["risk_indicators"]["brute_force_pattern"] is True


def test_success_and_special_privileges_remain_monitor_only():
    reasoning, eio = recommend([
        windows_event(1, 4624, 100),
        windows_event(2, 4672, 101),
    ])
    assert reasoning.recommendation.startswith("MONITOR_ONLY")
    assert eio["event_statistics"]["successful_attempts"] == 1


def test_privileged_plus_suspicious_process_revoke_session():
    reasoning, _ = recommend([
        windows_event(1, 4672, 100),
        windows_event(2, 4688, 101, process="powershell.exe"),
    ])
    assert reasoning.recommendation.startswith("REVOKE_SESSION")


def test_service_installation_quarantines_access():
    reasoning, _ = recommend([windows_event(1, 7045, 100)])
    assert reasoning.recommendation.startswith("QUARANTINE_ACCESS")


def test_suspicious_network_activity_quarantines_access():
    reasoning, _ = recommend([windows_event(1, 5156, 100, suspicious_network=True)])
    assert reasoning.recommendation.startswith("QUARANTINE_ACCESS")


def test_next_success_after_bruteforce_is_not_contaminated():
    stream = RealtimeStream({}, mode="windows")
    for event in [
        windows_event(1, 4625, 100),
        windows_event(2, 4625, 101),
        windows_event(3, 4625, 102),
        windows_event(4, 4624, 103),
        windows_event(5, 4624, 200),
    ]:
        stream._process_event(event)
    reasoning = run_reasoning(stream.latest_eios()[-1])
    assert reasoning.recommendation.startswith("MONITOR_ONLY")
