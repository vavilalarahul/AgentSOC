#!/usr/bin/env python3
"""
AgentSOC Lightweight Endpoint Shipper (Multi-Node Live Push)
-----------------------------------------------------------
Safely streams local Windows Event Logs over Wi-Fi to a central AgentSOC server.

Features:
- Zero System Footprint: Strictly read-only, installs no services, leaves no residue.
- Auto-fallback: Uses pywin32 if present, otherwise transparently falls back to PowerShell.
- Multi-Channel: Observes Security, System, Application, and PowerShell logs.
- Heartbeat & Telemetry: Sends heartbeats and event batches to http://<SERVER_IP>:5001/api/live/ingest.

Usage:
    python shipper.py http://192.168.1.50:5001
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

try:
    import win32evtlog
except ImportError:
    win32evtlog = None

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

CHANNELS = [
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
]

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
SUSPICIOUS_NETWORK_PORTS = {135, 139, 445, 3389, 5985, 5986, 4444}


def get_local_ip() -> str:
    """Best-effort discovery of local Wi-Fi / LAN IP address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _safe_close(handle):
    if handle is not None:
        try:
            handle.close()
        except Exception:
            pass


class Win32ChannelReader:
    """Reads events using pywin32 EvtQuery API."""

    def __init__(self, channel: str):
        self.channel = channel
        self.last_record = 0
        self.accessible = False

    def test_and_open(self) -> bool:
        if win32evtlog is None:
            return False
        flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        try:
            h = win32evtlog.EvtQuery(self.channel, flags, "*")
            try:
                events = win32evtlog.EvtNext(h, 10, 0)
                records = []
                for eh in events:
                    try:
                        xml_str = win32evtlog.EvtRender(eh, win32evtlog.EvtRenderEventXml)
                        rec = self._extract_record_id(xml_str)
                        if rec:
                            records.append(rec)
                    finally:
                        _safe_close(eh)
                self.last_record = max(records, default=0)
            finally:
                _safe_close(h)
            self.accessible = True
            return True
        except Exception:
            self.accessible = False
            return False

    def _extract_record_id(self, xml_text: str) -> int:
        try:
            root = ET.fromstring(xml_text)
            node = root.find("./e:System/e:EventRecordID", _NS)
            if node is not None and node.text:
                return int(node.text.strip())
        except Exception:
            pass
        return 0

    def read_new(self) -> list[str]:
        if not self.accessible or win32evtlog is None:
            return []
        query = f"*[System[EventRecordID>{self.last_record}]]" if self.last_record > 0 else "*"
        flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        xml_results = []
        try:
            h = win32evtlog.EvtQuery(self.channel, flags, query)
            try:
                events = win32evtlog.EvtNext(h, 64, 0)
                for eh in events:
                    try:
                        xml_str = win32evtlog.EvtRender(eh, win32evtlog.EvtRenderEventXml)
                        xml_results.append(xml_str)
                        rec = self._extract_record_id(xml_str)
                        if rec > self.last_record:
                            self.last_record = rec
                    finally:
                        _safe_close(eh)
            finally:
                _safe_close(h)
        except Exception:
            pass
        xml_results.sort(key=self._extract_record_id)
        return xml_results


class PowerShellChannelReader:
    """Fallback reader using PowerShell Get-WinEvent for machines without pywin32."""

    def __init__(self, channel: str):
        self.channel = channel
        self.last_time = datetime.now(timezone.utc).isoformat()
        self.accessible = False

    def test_and_open(self) -> bool:
        cmd = [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            f"Get-WinEvent -LogName '{self.channel}' -MaxEvents 1 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty RecordId"
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            self.accessible = (res.returncode == 0)
            return self.accessible
        except Exception:
            self.accessible = False
            return False

    def read_new(self) -> list[str]:
        if not self.accessible:
            return []
        # Query newest events formatted as XML
        filter_str = f"Get-WinEvent -FilterHashtable @{{LogName='{self.channel}'; StartTime=[DateTime]::UtcNow.AddSeconds(-3)}} -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ToXml() }}"
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", filter_str]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            if res.returncode == 0 and res.stdout.strip():
                # Split by closing tag
                parts = res.stdout.split("</Event>")
                xml_list = [p.strip() + "</Event>" for p in parts if "<Event" in p]
                return xml_list
        except Exception:
            pass
        return []


def parse_event_xml(xml_text: str, channel: str, node_id: str, node_ip: str) -> dict | None:
    """Convert raw Event XML into a normalized AgentSOC event payload."""
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return None

    def _t(path: str, default: str = "") -> str:
        node = root.find(path, _NS)
        return (node.text or "").strip() if node is not None and node.text else default

    event_id_str = _t("./e:System/e:EventID")
    record_id_str = _t("./e:System/e:EventRecordID")
    if not event_id_str:
        return None

    try:
        event_id = int(event_id_str)
        record_number = int(record_id_str) if record_id_str else int(time.time())
    except ValueError:
        return None

    tc_node = root.find("./e:System/e:TimeCreated", _NS)
    system_time = ""
    if tc_node is not None:
        system_time = tc_node.attrib.get("SystemTime", "").strip() or (tc_node.text or "").strip()

    timestamp_source = "event_time"
    if system_time:
        try:
            val = system_time.replace("Z", "+00:00")
            import re
            val = re.sub(r"(\.\d{6})\d+", r"\1", val)
            dt = datetime.fromisoformat(val)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            epoch = int(dt_utc.timestamp())
            iso_time = dt_utc.isoformat().replace("+00:00", "Z")
        except Exception:
            epoch = int(time.time())
            iso_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            timestamp_source = "collector_read_time"
    else:
        epoch = int(time.time())
        iso_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        timestamp_source = "collector_read_time"

    provider = ""
    prov_node = root.find("./e:System/e:Provider", _NS)
    if prov_node is not None:
        provider = prov_node.attrib.get("Name", "")

    computer = _t("./e:System/e:Computer", node_id) or node_id

    # Parse EventData
    data: dict[str, str] = {}
    ordered: list[str] = []
    for item in root.findall(".//e:EventData/e:Data", _NS):
        val = (item.text or "").strip()
        ordered.append(val)
        name = (item.attrib.get("Name") or "").strip()
        if name:
            data[name] = val

    def _first(*names: str, default: str = "") -> str:
        for n in names:
            v = data.get(n, "")
            if v:
                return v
        return default

    user = "UNKNOWN"
    source = computer
    target = computer
    outcome = "success"
    action = f"{channel.lower()}_event"
    event_type = f"Windows {channel} Event {event_id}"

    logon_type = _first("LogonType", default="")
    status = _first("Status", default="")
    sub_status = _first("SubStatus", default="")
    workstation_name = _first("WorkstationName", default="")
    target_logon_id = _first("TargetLogonId", default="")
    raw_target_user = _first("TargetUserName", default="")
    subject_user = _first("SubjectUserName", default="")
    user_resolution = "direct"
    failure_reason = ""

    try:
        from realtime.user_resolver import global_user_resolver
    except ImportError:
        global_user_resolver = None

    if event_id in (4624, 4625):
        if global_user_resolver is not None:
            user, user_resolution = global_user_resolver.resolve_user(
                event_id=event_id,
                raw_target_user=raw_target_user,
                subject_user=subject_user,
                host=computer,
                logon_type=logon_type,
            )
            if event_id == 4625:
                failure_reason = global_user_resolver.get_failure_reason(status, sub_status)
        else:
            user = raw_target_user or subject_user or "UNKNOWN"
        source = _first("IpAddress", "WorkstationName", default=computer) or computer
        if source in {"-", "::1", "127.0.0.1", ""}:
            source = computer
        target = computer
        outcome = "success" if event_id == 4624 else "failure"
        action = "login"
        event_type = "Windows Authentication Success" if event_id == 4624 else "Windows Authentication Failure"
    elif event_id in (4800, 4801):
        user = _first("TargetUserName", "SubjectUserName", "UserName", default="UNKNOWN")
        action = "workstation_lock" if event_id == 4800 else "workstation_unlock"
        event_type = "Windows Workstation Locked" if event_id == 4800 else "Windows Workstation Unlocked"
    elif event_id in (4634, 4647):
        user = _first("TargetUserName", "SubjectUserName", default="UNKNOWN")
        action = "logoff"
        event_type = "Windows Logoff"
    elif event_id == 4672:
        user = _first("SubjectUserName", "TargetUserName", default="UNKNOWN")
        action = "privileged_logon"
        event_type = "Windows Special Privileges Assigned"
    elif event_id == 4688:
        user = _first("SubjectUserName", "TargetUserName", default="UNKNOWN")
        action = "process_start"
        event_type = "Windows Process Creation"
    elif event_id in (4697, 7045):
        user = _first("SubjectUserName", "AccountName", "ServiceAccount", default="UNKNOWN")
        action = "service_install"
        event_type = "Windows Service Installation"
    elif event_id in (4104, 4103):
        user = _first("UserId", "SubjectUserName", default="UNKNOWN")
        action = "powershell_execution"
        event_type = "PowerShell Script Block Execution" if event_id == 4104 else "PowerShell Pipeline Execution"
    elif event_id in (1000, 1001):
        user = _first("FaultingApplicationPath", "Application", default="SYSTEM")
        action = "application_crash"
        event_type = "Application Error Crash"
        outcome = "failure"
    elif event_id in (5156, 5158):
        user = "SYSTEM"
        source = _first("SourceAddress", default=computer)
        target = _first("DestAddress", default=computer)
        action = "network_connection"
        event_type = "Windows Network Connection"
    else:
        user = _first("TargetUserName", "SubjectUserName", "AccountName", "UserName", default="SYSTEM")

    process_name = _first("NewProcessName", "ProcessName", "Application", "FaultingApplicationName", default="")
    service_name = _first("ServiceName", "ServiceFileName", default="")
    command_line = _first("CommandLine", "ScriptBlockText", default="")
    ip_addr = _first("IpAddress", default="")

    dest_port = _first("DestPort", "DestinationPort", default="")
    try:
        dest_port_int = int(dest_port) if dest_port else None
    except ValueError:
        dest_port_int = None

    suspicious_process = (
        (event_id == 4688 and process_name.lower().split("\\")[-1] in SUSPICIOUS_PROCESS_NAMES)
        or (event_id in (4104, 4103) and any(kw in command_line.lower() for kw in (
            "invoke-expression", "iex", "downloadstring", "encodedcommand", "bypass",
            "mimikatz", "net user", "whoami", "certutil", "bitsadmin"
        )))
    )
    suspicious_network = event_id in (5156, 5158) and dest_port_int in SUSPICIOUS_NETWORK_PORTS

    return {
        "time_raw": str(epoch),
        "timestamp": iso_time,
        "node_id": node_id,
        "node_ip": node_ip,
        "user": user,
        "source": node_id,
        "target": target if target != computer else node_id,
        "event_type": event_type,
        "action": action,
        "outcome": outcome,
        "auth_orientation": "LogOn" if event_id in (4624, 4625) else (
            "Process" if event_id in (4688, 4104, 4103) else (
                "NetworkFlow" if event_id in (5156, 5158) else "WindowsEventLog"
            )
        ),
        "telemetry_source": f"WINDOWS_{channel.upper().replace('/', '_').replace('-', '_')}_EVENTLOG",
        "source_type": "windows_event_log",
        "record_number": record_number,
        "event_id": event_id,
        "channel": channel,
        "process_name": process_name or None,
        "details": {
            "node_id": node_id,
            "node_ip": node_ip,
            "computer_name": computer,
            "provider": provider,
            "event_id": event_id,
            "logon_type": logon_type,
            "status": status,
            "sub_status": sub_status,
            "failure_reason": failure_reason,
            "raw_target_user": raw_target_user,
            "user_resolution": user_resolution,
            "timestamp_source": timestamp_source,
            "workstation_name": workstation_name,
            "target_logon_id": target_logon_id,
            "command_line": command_line,
            "process_name": process_name,
            "service_name": service_name,
            "ip_address": ip_addr,
            "suspicious_process": suspicious_process,
            "suspicious_network": suspicious_network,
            "event_data": data,
        }
    }


def send_batch(server_url: str, payload: dict) -> bool:
    """Send JSON payload to AgentSOC /api/live/ingest endpoint."""
    endpoint = f"{server_url.rstrip('/')}/api/live/ingest"
    data_bytes = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "AgentSOC-Shipper/2.0"}
    token = os.getenv("AGENTSOC_INGEST_KEY")
    if token:
        headers["X-AgentSOC-Token"] = token
    req = urllib.request.Request(
        endpoint,
        data=data_bytes,
        headers=headers,
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 200
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(description="AgentSOC Lightweight Wi-Fi Endpoint Shipper")
    parser.add_argument("server", nargs="?", default="http://127.0.0.1:5001", help="AgentSOC Server URL (e.g. http://192.168.1.50:5001)")
    args = parser.parse_args()

    server_url = args.server
    if not server_url.startswith(("http://", "https://")):
        server_url = f"http://{server_url}"

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    node_id = socket.gethostname().upper()
    node_ip = get_local_ip()
    admin_status = is_admin()

    print("\n" + "=" * 65)
    print("   [*] AgentSOC Multi-Node Endpoint Telemetry Shipper")
    print("=" * 65)
    print(f" [+] Endpoint Node:   {node_id}")
    print(f" [+] Local IP:        {node_ip}")
    print(f" [+] Privileges:      {'Administrator (Full Log Access)' if admin_status else 'Standard User (Safe Multi-Log Access)'}")
    print(f" [+] Central Server:  {server_url}")
    print(f" [+] Engine:          {'pywin32 (High Performance)' if win32evtlog else 'PowerShell Fallback'}")
    print("-" * 65)

    # Initialize readers with pywin32 + PowerShell dual fallback
    readers = []
    active_channel_names = []
    for ch in CHANNELS:
        opened = False
        if win32evtlog is not None:
            r = Win32ChannelReader(ch)
            if r.test_and_open():
                readers.append((ch, r))
                active_channel_names.append(ch)
                opened = True
                print(f" [OK] Channel Active (pywin32):    {ch}")

        if not opened:
            r = PowerShellChannelReader(ch)
            if r.test_and_open():
                readers.append((ch, r))
                active_channel_names.append(ch)
                opened = True
                print(f" [OK] Channel Active (PowerShell): {ch}")
            else:
                if ch == "Security" and not admin_status:
                    print(f" [i]  Channel Skipped:            Security (requires 'Run as Administrator')")
                else:
                    print(f" [!]  Channel Skipped:            {ch} (Channel not accessible)")

    if not readers:
        print("\n [!] Error: No Windows Event channels could be opened.")
        sys.exit(1)

    print("-" * 65)
    print(f" [*] Connected and streaming {len(readers)} channels. Press Ctrl+C to terminate.")
    print("=" * 65 + "\n")

    # Send initial registration / heartbeat
    send_batch(server_url, {
        "node_id": node_id,
        "node_ip": node_ip,
        "channel": "+".join(active_channel_names),
        "user": os.getenv("USERNAME", "User"),
        "events": [],
    })

    events_sent = 0
    heartbeat_counter = 0

    try:
        while True:
            batch = []
            for ch_name, reader in readers:
                xmls = reader.read_new()
                for xml_item in xmls:
                    parsed = parse_event_xml(xml_item, ch_name, node_id, node_ip)
                    if parsed:
                        batch.append(parsed)

            if batch:
                batch.sort(key=lambda item: int(item.get("record_number") or 0))
                ok = send_batch(server_url, {
                    "node_id": node_id,
                    "node_ip": node_ip,
                    "channel": batch[0].get("channel", "Security"),
                    "user": os.getenv("USERNAME", "User"),
                    "events": batch,
                })
                if ok:
                    events_sent += len(batch)
                    now_str = datetime.now().strftime("%H:%M:%S")
                    print(f" [{now_str}] Sent {len(batch)} event(s) -> Total shipped: {events_sent}")
                else:
                    print(f" [!] Failed to reach server at {server_url}. Retrying next cycle...")

            heartbeat_counter += 1
            if heartbeat_counter >= 15:
                # Send periodic heartbeat every ~15 seconds if idle
                send_batch(server_url, {
                    "node_id": node_id,
                    "node_ip": node_ip,
                    "channel": "Heartbeat",
                    "user": os.getenv("USERNAME", "User"),
                    "events": [],
                })
                heartbeat_counter = 0

            time.sleep(1.0)

    except KeyboardInterrupt:
        print("\n\n [*] Shipper stopped cleanly by user. Zero files or services modified.")
        sys.exit(0)


if __name__ == "__main__":
    main()
