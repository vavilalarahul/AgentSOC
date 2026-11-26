"""Genuine live Windows Event Log reader for AgentSOC.

The collector uses the modern Windows Event Log (wevtapi) interface exposed
by pywin32 instead of the legacy OpenEventLog API. This avoids the legacy
SE_SECURITY_NAME/ERROR_PRIVILEGE_NOT_HELD path that caused WinError 1314.

Windows Live is read-only telemetry collection. It never executes response
actions; downstream AgentSOC output is recommendation-only.
"""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterator

from config import WINDOWS_EVENT_IDS, SUSPICIOUS_NETWORK_PORTS, SUSPICIOUS_PROCESS_NAMES

try:  # Windows only
    import win32evtlog
except ImportError:  # pragma: no cover
    win32evtlog = None


_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


class WindowsEventSource:
    """Poll the local Windows Event Log using the modern EvtQuery API."""

    DEFAULT_CHANNEL = "Security"
    DEFAULT_EVENT_IDS = set(WINDOWS_EVENT_IDS)

    def __init__(
        self,
        channel: str = DEFAULT_CHANNEL,
        poll_seconds: float = 0.5,
        event_ids: set[int] | str | None = None,
        resolver: UserResolver | None = None,
    ) -> None:
        self.channel = channel
        self.poll_seconds = max(0.1, float(poll_seconds))
        self.resolver = resolver
        if event_ids == "all":
            self.event_ids = None
        elif event_ids is not None:
            self.event_ids = set(event_ids)
        elif channel.lower() == "security":
            self.event_ids = set(self.DEFAULT_EVENT_IDS)
        else:
            self.event_ids = None
        self._last_record = 0
        self._opened = False

    @staticmethod
    def _event_query(event_ids: set[int] | None, min_record: int = 0) -> str:
        if not event_ids:
            return f"*[System[EventRecordID>{int(min_record)}]]" if min_record > 0 else "*"
        ids = " or ".join(f"EventID={int(x)}" for x in sorted(event_ids))
        record_clause = f" and EventRecordID>{int(min_record)}" if min_record > 0 else ""
        return f"*[System[({ids}){record_clause}]]"

    @staticmethod
    def _close(handle) -> None:
        if handle is not None and win32evtlog is not None:
            try:
                win32evtlog.EvtClose(handle)
            except Exception:
                pass

    @staticmethod
    def _xml_text(root: ET.Element, path: str, default: str = "") -> str:
        node = root.find(path, _NS)
        return (node.text or "").strip() if node is not None and node.text else default

    @staticmethod
    def _data_map(root: ET.Element) -> tuple[dict[str, str], list[str]]:
        data = root.findall(".//e:EventData/e:Data", _NS)
        mapping: dict[str, str] = {}
        ordered: list[str] = []
        for item in data:
            value = (item.text or "").strip()
            ordered.append(value)
            name = (item.attrib.get("Name") or "").strip()
            if name:
                mapping[name] = value
        return mapping, ordered

    @staticmethod
    def _first(data: dict[str, str], ordered: list[str], *names: str, default: str = "") -> str:
        for name in names:
            value = data.get(name, "")
            if value:
                return value
        return default

    @staticmethod
    def _to_timestamp(time_created: str) -> tuple[int, str, str]:
        if not time_created:
            now = datetime.now(timezone.utc)
            return int(now.timestamp()), now.isoformat().replace("+00:00", "Z"), "collector_read_time"
        value = time_created.strip()
        try:
            val = value.replace("Z", "+00:00")
            import re
            val = re.sub(r"(\.\d{6})\d+", r"\1", val)
            dt = datetime.fromisoformat(val)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            return int(dt_utc.timestamp()), dt_utc.isoformat().replace("+00:00", "Z"), "event_time"
        except Exception:
            now = datetime.now(timezone.utc)
            return int(now.timestamp()), now.isoformat().replace("+00:00", "Z"), "collector_read_time"

    def _parse_xml(self, xml_text: str) -> dict | None:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return None

        event_id_text = self._xml_text(root, "./e:System/e:EventID")
        record_text = self._xml_text(root, "./e:System/e:EventRecordID")
        if not event_id_text or not record_text:
            return None

        try:
            event_id = int(event_id_text)
            record_number = int(record_text)
        except ValueError:
            return None

        if self.event_ids and event_id not in self.event_ids:
            return None

        provider = ""
        provider_node = root.find("./e:System/e:Provider", _NS)
        if provider_node is not None:
            provider = provider_node.attrib.get("Name", "")
        computer = self._xml_text(root, "./e:System/e:Computer", "LOCALHOST") or "LOCALHOST"
        
        tc_node = root.find("./e:System/e:TimeCreated", _NS)
        system_time = ""
        if tc_node is not None:
            system_time = tc_node.attrib.get("SystemTime", "").strip() or (tc_node.text or "").strip()
        timestamp_epoch, iso_timestamp, timestamp_source = self._to_timestamp(system_time)

        data, ordered = self._data_map(root)

        user = "UNKNOWN"
        source = computer
        target = computer
        outcome = "success"
        action = "windows_event"
        event_type = f"Windows Event {event_id}"

        logon_type = self._first(data, ordered, "LogonType", default="")
        status = self._first(data, ordered, "Status", default="")
        sub_status = self._first(data, ordered, "SubStatus", default="")
        target_logon_id = self._first(data, ordered, "TargetLogonId", default="")
        workstation_name = self._first(data, ordered, "WorkstationName", default="")
        ip_address = self._first(data, ordered, "IpAddress", default="")

        user_resolution = "direct"
        raw_target_user = self._first(data, ordered, "TargetUserName", default="")
        subject_user = self._first(data, ordered, "SubjectUserName", default="")
        failure_reason = ""

        from realtime.user_resolver import global_user_resolver
        active_resolver = self.resolver or global_user_resolver

        if event_id in (4624, 4625):
            user, user_resolution = active_resolver.resolve_user(
                event_id=event_id,
                raw_target_user=raw_target_user,
                subject_user=subject_user,
                host=computer,
                logon_type=logon_type,
            )
            if event_id == 4625:
                failure_reason = active_resolver.get_failure_reason(status, sub_status)
            source = self._first(
                data, ordered,
                "IpAddress", "WorkstationName", "CallerComputerName",
                default=computer,
            ) or computer
            if source in {"-", "::1", "127.0.0.1", ""}:
                source = computer
            target = computer
            outcome = "success" if event_id == 4624 else "failure"
            action = "login"
            event_type = "Windows Authentication Success" if event_id == 4624 else "Windows Authentication Failure"
        elif event_id in (4800, 4801):
            user = self._first(
                data, ordered,
                "TargetUserName", "SubjectUserName", "UserName",
                default="UNKNOWN",
            ) or "UNKNOWN"
            action = "workstation_lock" if event_id == 4800 else "workstation_unlock"
            event_type = "Windows Workstation Locked" if event_id == 4800 else "Windows Workstation Unlocked"
            outcome = "success"
        elif event_id in (4634, 4647):
            user = self._first(data, ordered, "TargetUserName", "SubjectUserName", default="UNKNOWN") or "UNKNOWN"
            action = "logoff"
            event_type = "Windows Logoff" if event_id == 4634 else "Windows User Initiated Logoff"
        elif event_id == 4672:
            user = self._first(data, ordered, "SubjectUserName", "TargetUserName", default="UNKNOWN") or "UNKNOWN"
            action = "privileged_logon"
            event_type = "Windows Special Privileges Assigned"
        elif event_id == 4688:
            user = self._first(data, ordered, "SubjectUserName", "TargetUserName", default="UNKNOWN") or "UNKNOWN"
            process_name = self._first(data, ordered, "NewProcessName", "ProcessName", default="unknown") or "unknown"
            action = "process_start"
            event_type = "Windows Process Creation"
        elif event_id in (4697, 7045):
            user = self._first(data, ordered, "SubjectUserName", "AccountName", "ServiceAccount", default="UNKNOWN") or "UNKNOWN"
            action = "service_install"
            event_type = "Windows Service Installation"
        elif event_id in (4104, 4103):
            user = self._first(data, ordered, "UserId", "SubjectUserName", default="UNKNOWN") or "UNKNOWN"
            script_text = self._first(data, ordered, "ScriptBlockText", "Message", "CommandLine", default="")
            action = "powershell_execution"
            event_type = "PowerShell Script Block Execution" if event_id == 4104 else "PowerShell Pipeline Execution"
            outcome = "success"
        elif event_id in (1000, 1001):
            user = self._first(data, ordered, "FaultingApplicationPath", "Application", default="SYSTEM") or "SYSTEM"
            process_name = self._first(data, ordered, "FaultingApplicationName", "AppName", default="unknown") or "unknown"
            action = "application_crash"
            event_type = "Application Error Crash"
            outcome = "failure"
        elif event_id == 1074:
            user = self._first(data, ordered, "param5", "SubjectUserName", default="SYSTEM") or "SYSTEM"
            action = "system_shutdown"
            event_type = "Windows System Shutdown/Restart Initiated"
            outcome = "success"
        elif event_id == 7036:
            user = "SYSTEM"
            service_name = self._first(data, ordered, "param1", "ServiceName", default="")
            action = "service_state_change"
            event_type = f"Windows Service State Change ({service_name})" if service_name else "Windows Service State Change"
            outcome = "success"
        else:
            # Generic fallback: allow ANY Windows event log entry
            user = self._first(data, ordered, "TargetUserName", "SubjectUserName", "AccountName", "UserName", default="SYSTEM") or "SYSTEM"
            action = f"{self.channel.lower().replace('/', '_').replace('-', '_')}_event"
            event_type = f"Windows {self.channel} Event {event_id}"
            outcome = "success"

        logon_type = self._first(data, ordered, "LogonType", default="")
        ip_address = self._first(data, ordered, "IpAddress", default="")
        process_name = locals().get("process_name", self._first(data, ordered, "Application", "ProcessName", "NewProcessName", default=""))
        service_name = locals().get("service_name", self._first(data, ordered, "ServiceName", "ServiceFileName", default=""))
        command_line = self._first(data, ordered, "CommandLine", "ScriptBlockText", default="")
        source_port = self._first(data, ordered, "SourcePort", default="")
        destination_port = self._first(data, ordered, "DestPort", "DestinationPort", default="")
        protocol = self._first(data, ordered, "Protocol", default="")
        try:
            destination_port_int = int(destination_port) if destination_port else None
        except ValueError:
            destination_port_int = None

        suspicious_process = (
            (event_id == 4688 and process_name.lower().split("\\")[-1] in SUSPICIOUS_PROCESS_NAMES)
            or (event_id in (4104, 4103) and any(kw in command_line.lower() for kw in (
                "invoke-expression", "iex", "downloadstring", "encodedcommand", "bypass",
                "mimikatz", "net user", "whoami", "certutil", "bitsadmin"
            )))
        )
        suspicious_network = event_id in (5156, 5158) and destination_port_int in SUSPICIOUS_NETWORK_PORTS

        telemetry_source = f"WINDOWS_{self.channel.upper().replace('/', '_').replace('-', '_')}_EVENTLOG"

        return {
            "time_raw": str(timestamp_epoch),
            "timestamp": iso_timestamp,
            "user": user,
            "source": source,
            "target": target,
            "event_type": event_type,
            "action": action,
            "outcome": outcome,
            "auth_orientation": "LogOn" if event_id in (4624, 4625) else (
                "Process" if event_id in (4688, 4104, 4103) else (
                    "NetworkFlow" if event_id in (5156, 5158) else "WindowsEventLog"
                )
            ),
            "telemetry_source": telemetry_source,
            "source_type": "windows_event_log",
            "record_number": record_number,
            "event_id": event_id,
            "channel": self.channel,
            "process_name": process_name or None,
            "protocol": protocol or None,
            "destination_port": destination_port_int,
            "details": {
                "source_name": provider,
                "computer_name": computer,
                "event_category": 0,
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
                "ip_address": ip_address,
                "command_line": command_line,
                "event_data": data,
                "process_name": process_name,
                "service_name": service_name,
                "source_port": source_port,
                "destination_port": destination_port,
                "protocol": protocol,
                "suspicious_process": suspicious_process,
                "suspicious_network": suspicious_network,
            },
        }

    def _query(self, min_record: int = 0):
        if win32evtlog is None:
            raise RuntimeError(
                "pywin32 is required for Windows Live. Run: pip install -r requirements.txt"
            )
        query = self._event_query(self.event_ids, min_record)
        flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        try:
            return win32evtlog.EvtQuery(self.channel, flags, query)
        except Exception as exc:
            raise RuntimeError(
                f"Cannot read Windows '{self.channel}' event channel using the modern Windows Event Log API: {exc}. "
                "Make sure the server is running elevated (Administrator) and that your account is allowed to read the Security log."
            ) from exc

    def open(self) -> None:
        if win32evtlog is None:
            raise RuntimeError(
                "pywin32 is required for Windows Live. Run: pip install -r requirements.txt"
            )

        # Modern EvtQuery avoids the legacy OpenEventLog/SeSecurityPrivilege
        # requirement that produced WinError 1314 in the previous build.
        handle = self._query(0)
        try:
            latest = win32evtlog.EvtNext(handle, 128, 0)
            records = []
            for event_handle in latest:
                try:
                    xml_text = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                    parsed = self._parse_xml(xml_text)
                    if parsed:
                        records.append(int(parsed["record_number"]))
                finally:
                    self._close(event_handle)
            self._last_record = max(records, default=0)
        finally:
            self._close(handle)
        self._opened = True

    def close(self) -> None:
        self._opened = False

    def _read_new(self) -> list[dict]:
        handle = self._query(self._last_record)
        output: list[dict] = []
        try:
            # Reverse query returns newest first. We reverse the parsed list so
            # the AgentSOC pipeline sees the events in chronological order.
            while True:
                handles = win32evtlog.EvtNext(handle, 128, 0)
                if not handles:
                    break
                for event_handle in handles:
                    try:
                        xml_text = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                        parsed = self._parse_xml(xml_text)
                        if parsed:
                            output.append(parsed)
                    finally:
                        self._close(event_handle)
                if len(output) >= 128:
                    break
        finally:
            self._close(handle)

        if output:
            output.sort(key=lambda item: int(item["record_number"]))
            self._last_record = max(self._last_record, max(int(x["record_number"]) for x in output))
        return output

    def stream(self, stop_event) -> Iterator[dict]:
        if not self._opened:
            self.open()
        while not stop_event.is_set():
            for event in self._read_new():
                if stop_event.is_set():
                    break
                yield event
            time.sleep(self.poll_seconds)


def parse_event_xml(xml_text: str, channel: str = "Security", resolver: UserResolver | None = None) -> dict | None:
    """Helper function to parse a raw XML event string using WindowsEventSource."""
    source = WindowsEventSource(channel=channel, resolver=resolver)
    return source._parse_xml(xml_text)

