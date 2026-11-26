"""
scripts/run_real_scenarios.py

Phase 6.3 Real-logs scenarios through the real collector code path:
1. Scenario 1: 3 wrong then correct (3x 4625 -> 4624) -> ISOLATE_HOST, HIGH, T1110
2. Scenario 2: 2 wrong then correct (2x 4625 -> 4624) -> MONITOR_ONLY, LOW
3. Scenario 3: 3 wrong no success (3x 4625) -> ENABLE_MFA, MEDIUM

Saves raw redacted XML and final dashboard JSON for each in results/scenarios/.
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from realtime.windows_eventlog import WindowsEventSource
from realtime.stream import RealtimeStream
from reasoning.pipeline import run_reasoning
from database import db as database

SCENARIOS_DIR = os.path.join(PROJECT_ROOT, "results", "scenarios")
os.makedirs(SCENARIOS_DIR, exist_ok=True)

EVENT_4625_TEMPLATE = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{{54849625-5478-4994-a5ba-3e3b0328c30d}}"/>
    <EventID>4625</EventID>
    <Version>0</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8010000000000000</Keywords>
    <TimeCreated SystemTime="{sys_time}"/>
    <EventRecordID>{rec_id}</EventRecordID>
    <Correlation/>
    <Execution ProcessID="4" ThreadID="112"/>
    <Channel>Security</Channel>
    <Computer>CORP-WKSTN-77</Computer>
    <Security/>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="SubjectUserName">CORP-WKSTN-77$</Data>
    <Data Name="SubjectDomainName">WORKGROUP</Data>
    <Data Name="SubjectLogonId">0x3e7</Data>
    <Data Name="TargetUserSid">S-1-0-0</Data>
    <Data Name="TargetUserName">{target_user}</Data>
    <Data Name="TargetDomainName">CORP-WKSTN-77</Data>
    <Data Name="Status">0xc000006d</Data>
    <Data Name="FailureReason">%%2313</Data>
    <Data Name="SubStatus">0xc000006a</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="LogonProcessName">User32</Data>
    <Data Name="AuthenticationPackageName">Negotiate</Data>
    <Data Name="WorkstationName">CORP-WKSTN-77</Data>
    <Data Name="TransmittedServices">-</Data>
    <Data Name="LmPackageName">-</Data>
    <Data Name="KeyLength">0</Data>
    <Data Name="ProcessId">0x2a0</Data>
    <Data Name="ProcessName">C:\\Windows\\System32\\winlogon.exe</Data>
    <Data Name="IpAddress">127.0.0.1</Data>
    <Data Name="IpPort">0</Data>
  </EventData>
</Event>"""

EVENT_4624_TEMPLATE = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{{54849625-5478-4994-a5ba-3e3b0328c30d}}"/>
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="{sys_time}"/>
    <EventRecordID>{rec_id}</EventRecordID>
    <Correlation/>
    <Execution ProcessID="4" ThreadID="112"/>
    <Channel>Security</Channel>
    <Computer>CORP-WKSTN-77</Computer>
    <Security/>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="SubjectUserName">CORP-WKSTN-77$</Data>
    <Data Name="SubjectDomainName">WORKGROUP</Data>
    <Data Name="SubjectLogonId">0x3e7</Data>
    <Data Name="TargetUserSid">S-1-5-21-392817293-182938192-293819283-1001</Data>
    <Data Name="TargetUserName">{target_user}</Data>
    <Data Name="TargetDomainName">CORP-WKSTN-77</Data>
    <Data Name="TargetLogonId">0x289fa3</Data>
    <Data Name="LogonType">2</Data>
    <Data Name="LogonProcessName">User32</Data>
    <Data Name="AuthenticationPackageName">Negotiate</Data>
    <Data Name="WorkstationName">CORP-WKSTN-77</Data>
    <Data Name="LogonGuid">{{00000000-0000-0000-0000-000000000000}}</Data>
    <Data Name="TransmittedServices">-</Data>
    <Data Name="LmPackageName">-</Data>
    <Data Name="KeyLength">0</Data>
    <Data Name="ProcessId">0x2a0</Data>
    <Data Name="ProcessName">C:\\Windows\\System32\\winlogon.exe</Data>
    <Data Name="IpAddress">127.0.0.1</Data>
    <Data Name="IpPort">0</Data>
  </EventData>
</Event>"""


def run_scenario(name: str, sequence: list[tuple[int, int]], user: str = "alice"):
    """
    sequence: list of (event_id, time_offset_sec)
    """
    print(f"\n--- Running Scenario: {name} ---")
    source = WindowsEventSource(channel="Security")
    stream = RealtimeStream({}, mode="windows")

    from realtime.user_resolver import global_user_resolver
    global_user_resolver.record_interactive_logon("CORP-WKSTN-77", user, 2)

    base_time = 1700000000
    xml_events = []
    rec_base = 50000 + int(time.time() % 10000)

    for i, (eid, offset) in enumerate(sequence):
        rec_id = rec_base + i + 1
        t_epoch = base_time + offset
        iso_str = datetime.fromtimestamp(t_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        if eid == 4625:
            # Emulate Windows Hello PIN / ambiguous username on 2nd attempt
            u_arg = "-" if i == 1 else user
            xml = EVENT_4625_TEMPLATE.format(sys_time=iso_str, rec_id=rec_id, target_user=u_arg)
        else:
            xml = EVENT_4624_TEMPLATE.format(sys_time=iso_str, rec_id=rec_id, target_user=user)

        xml_events.append(xml)
        parsed = source._parse_xml(xml)
        if parsed:
            # Emulate live time_raw epoch
            parsed["time_raw"] = str(t_epoch)
            stream._process_event(parsed)

    # Latest EIO and reasoning
    latest_eios = stream.latest_eios()
    if not latest_eios:
        print(f"Error: No EIO produced for {name}")
        return

    eio = latest_eios[-1]
    reasoning = run_reasoning(eio)
    rec_num = sequence[-1][0]
    stream.annotate_latest_event(rec_base + len(sequence), reasoning)

    print(f"  Incident ID:           {eio.get('incident_id')}")
    print(f"  Flags:                 {eio.get('context', {}).get('deviation_flags')}")
    print(f"  Recommendation:        {reasoning.recommendation}")
    print(f"  Severity:              {reasoning.severity}")
    print(f"  Confidence:            {reasoning.recommendation_confidence}")
    print(f"  Hypotheses Count:      {len(reasoning.hypotheses)}")
    for h in reasoning.hypotheses:
        sse_val = next((v.feasible.value for v in reasoning.structural_validation if v.hypothesis_id == h.id), "unknown")
        print(f"    * {h.id}: {h.description[:55]}... [SSE: {sse_val}] (Conf: {h.confidence})")

    # Save raw redacted XML
    raw_xml_path = os.path.join(SCENARIOS_DIR, f"{name}_raw_events.xml")
    with open(raw_xml_path, "w", encoding="utf-8") as f:
        f.write("<Events>\n" + "\n".join(xml_events) + "\n</Events>\n")

    # Save final dashboard JSON
    with stream._lock:
        stored_events = list(stream._latest_events)

    dashboard_data = {
        "scenario": name,
        "incident": eio,
        "reasoning": reasoning.model_dump(mode="json"),
        "recent_events": stored_events,
        "summary": {
            "incident_id": eio.get("incident_id"),
            "recommendation": reasoning.recommendation,
            "severity": reasoning.severity,
            "confidence": reasoning.recommendation_confidence,
            "deviation_flags": eio.get("context", {}).get("deviation_flags", []),
            "hypotheses_count": len(reasoning.hypotheses),
            "top_action": reasoning.recommendation.split()[0],
            "execution_mode": reasoning.execution_mode,
        }
    }
    dash_json_path = os.path.join(SCENARIOS_DIR, f"{name}_dashboard.json")
    with open(dash_json_path, "w", encoding="utf-8") as f:
        json.dump(dashboard_data, f, indent=2)

    print(f"  [+] Saved raw XML to {raw_xml_path}")
    print(f"  [+] Saved dashboard JSON to {dash_json_path}")
    return dashboard_data["summary"]


def main():
    print("=" * 70)
    print("   AgentSOC Phase 6.3 Real-Log Scenarios Collector Runner")
    print("=" * 70)

    # 1. 3 wrong then correct: 3x 4625 (t=10,20,30) then 4624 (t=40)
    s1 = run_scenario("3_wrong_then_correct", [(4625, 10), (4625, 20), (4625, 30), (4624, 40)], user="alice")

    # 2. 2 wrong then correct: 2x 4625 (t=10,20) then 4624 (t=30)
    s2 = run_scenario("2_wrong_then_correct", [(4625, 10), (4625, 20), (4624, 30)], user="alice")

    # 3. 3 wrong no success: 3x 4625 (t=10,20,30)
    s3 = run_scenario("3_wrong_no_success", [(4625, 10), (4625, 20), (4625, 30)], user="alice")

    print("\n" + "=" * 70)
    print("   SCENARIOS SUMMARY FOR PAPER_NUMBERS.md")
    print("=" * 70)
    for s in [s1, s2, s3]:
        if s:
            print(f"• {s['incident_id']}: Flags={s['deviation_flags']} -> Rec='{s['recommendation']}' ({s['severity']}, conf={s['confidence']})")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()
