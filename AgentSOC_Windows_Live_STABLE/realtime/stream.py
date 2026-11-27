"""Real-time telemetry replay/streaming engine for AgentSOC.

Two modes are supported:
1. REPLAY: replays LANL files as a live event stream using source timestamps.
2. FOLLOW: tails a local log file and processes newly appended lines.

LANL is historical data, so REPLAY is explicitly a real-time *replay* rather
than a claim that LANL itself is a live source.
"""
from __future__ import annotations

import csv
import gzip
import heapq
import io
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator

from perception.normalize import detect_and_parse_row
from perception.cluster import Cluster
from perception.enrich import enrich_cluster
from perception.flags import derive_flags
from perception.schema import validate_eio
from realtime.windows_eventlog import WindowsEventSource
from config import FAILED_LOGIN_THRESHOLD, FAILED_LOGIN_TIME_WINDOW
from database import db as database


@dataclass(order=True)
class _HeapItem:
    timestamp: int
    source_index: int
    row: dict = field(compare=False)


class RealtimeStream:
    """Background streaming session with incremental perception processing."""

    def __init__(
        self,
        sources: dict[str, str],
        speed: float = 20.0,
        mode: str = "replay",
        on_event: Callable[[dict], None] | None = None,
        on_incident: Callable[[dict], None] | None = None,
    ) -> None:
        self.sources = {k: v for k, v in sources.items() if v}
        self.speed = max(0.1, float(speed))
        self.mode = mode.lower()
        self.on_event = on_event
        self.on_incident = on_incident
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._status = "idle"
        self._error: str | None = None
        self._started_at = None
        self._last_timestamp: int | None = None
        self.events_processed = 0
        self.incidents_emitted = 0
        self._incident_seq = 0
        self._active: dict[tuple[str, str], Cluster] = {}
        self._prior_clusters: dict[tuple[str, str], int] = {}
        self._latest_eios: dict[str, dict] = {}
        self._latest_events: list[dict] = []
        self._windows_source: WindowsEventSource | None = None
        self._windows_auth_history: dict[tuple[str, str, str], list[tuple[int, int]]] = {}
        self._seen_event_keys: set[tuple[str, str, str]] = set()
        self._last_brute_force_ts: dict[tuple[str, str], int] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._status = "running"
        self._started_at = time.time()
        self._thread = threading.Thread(target=self._run, daemon=True, name="agentsoc-realtime")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._status = "stopping"
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        if self._status != "error":
            self._status = "stopped"

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "status": self._status,
                "mode": self.mode,
                "speed": self.speed,
                "events_processed": self.events_processed,
                "incidents_emitted": self.incidents_emitted,
                "last_timestamp": self._last_timestamp,
                "error": self._error,
                "uptime_seconds": round(time.time() - self._started_at, 2) if self._started_at else 0,
                "latest_eios": list(self._latest_eios.values())[-50:],
                "latest_events": list(self._latest_events)[-100:],
            }

    def latest_eios(self) -> list[dict]:
        with self._lock:
            return list(self._latest_eios.values())[-100:]

    def annotate_latest_event(self, arg1, arg2, arg3=None, incident_id: str | None = None) -> None:
        """Attach the recommendation current at ingestion time to one raw event without corrupting history."""
        if arg3 is not None:
            inc_id = arg1
            record_number = arg2
            reasoning = arg3
        else:
            inc_id = incident_id
            record_number = arg1
            reasoning = arg2

        data = reasoning.model_dump(mode="json") if hasattr(reasoning, "model_dump") else reasoning
        with self._lock:
            for event in reversed(self._latest_events):
                if str(event.get("record_number")) == str(record_number):
                    if inc_id and event.get("incident_id") and event.get("incident_id") != inc_id:
                        continue
                    rec = data.get("recommendation", "MONITOR_ONLY")
                    is_threat = bool(
                        event.get("live_auth_sequence", {}).get("threshold_met")
                        or event.get("details", {}).get("suspicious_process")
                        or event.get("details", {}).get("suspicious_network")
                        or (event.get("event_id") == 4625 and event.get("live_auth_sequence", {}).get("failed_logons_last_window", 0) >= 3)
                    )
                    # Never stamp ISOLATE_HOST onto a benign event that is not part of the escalating pattern
                    if "ISOLATE_HOST" in str(rec) and not is_threat:
                        event["recommended_action"] = event.get("recommended_action") or "MONITOR_ONLY"
                        event["severity"] = "LOW"
                    else:
                        event["recommended_action"] = rec
                        event["severity"] = data.get("severity", "LOW")
                    event["recommendation_reason"] = data.get("recommendation_reason", "")
                    event["execution_mode"] = "SIMULATION_ONLY"
                    break

    # ------------------------------------------------------------------
    # Input streams
    # ------------------------------------------------------------------
    def _open(self, path: str):
        if path.startswith(("http://", "https://")):
            raise RuntimeError("For real-time replay, use downloaded/local files. Signed LANL URLs are not kept open as live streams.")
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        if path.lower().endswith(".gz"):
            return gzip.open(path, "rt", encoding="utf-8", errors="replace")
        return open(path, "r", encoding="utf-8", errors="replace")

    def _iter_file(self, source_name: str, path: str) -> Iterator[dict]:
        with self._open(path) as stream:
            reader = csv.reader(stream)
            for fields in reader:
                if not fields:
                    continue
                parsed = detect_and_parse_row(fields)
                if not parsed:
                    continue
                try:
                    ts = int(parsed["time_raw"])
                except (ValueError, TypeError):
                    continue
                parsed["telemetry_source"] = source_name
                yield parsed

    def _merged_replay(self) -> Iterator[dict]:
        """Merge multiple telemetry files chronologically without loading them into memory."""
        streams = []
        heap: list[_HeapItem] = []
        try:
            for idx, (name, path) in enumerate(self.sources.items()):
                iterator = self._iter_file(name, path)
                streams.append(iterator)
                try:
                    row = next(iterator)
                    heapq.heappush(heap, _HeapItem(int(row["time_raw"]), idx, row))
                except StopIteration:
                    pass
            while heap and not self._stop.is_set():
                item = heapq.heappop(heap)
                yield item.row
                try:
                    nxt = next(streams[item.source_index])
                    heapq.heappush(heap, _HeapItem(int(nxt["time_raw"]), item.source_index, nxt))
                except StopIteration:
                    pass
        finally:
            # generators close their file handles when exhausted; this is an
            # extra safety net when stop() interrupts the replay.
            for iterator in streams:
                try:
                    iterator.close()
                except Exception:
                    pass

    def _windows_events(self, channel: str = "Security", poll_seconds: float = 0.5) -> Iterator[dict]:
        """Yield genuine live events from local Windows Event Log channels."""
        if channel.lower() in {"security", "all", "security+system", "fleet", "multi"}:
            channels = ["Security", "System", "Application"]
        else:
            channels = [channel]
        sources = []
        for name in channels:
            try:
                src = WindowsEventSource(channel=name, poll_seconds=poll_seconds)
                src.open()
                sources.append(src)
            except Exception:
                pass
        if not sources:
            return
        self._windows_source = sources[0]
        try:
            while not self._stop.is_set():
                emitted = False
                for src in sources:
                    for event in src._read_new():
                        emitted = True
                        if self._stop.is_set():
                            break
                        yield event
                if not emitted:
                    time.sleep(poll_seconds)
        finally:
            for src in sources:
                src.close()

    def _follow_file(self, source_name: str, path: str) -> Iterator[dict]:
        if path.lower().endswith(".gz"):
            raise RuntimeError("FOLLOW mode requires an uncompressed appendable log file.")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            while not self._stop.is_set():
                line = f.readline()
                if not line:
                    time.sleep(0.25)
                    continue
                fields = next(csv.reader([line]))
                parsed = detect_and_parse_row(fields)
                if not parsed:
                    continue
                parsed["telemetry_source"] = source_name
                yield parsed

    # ------------------------------------------------------------------
    # Incremental perception
    # ------------------------------------------------------------------
    def _update_windows_auth_sequence(self, event: dict) -> tuple[int, bool]:
        """Maintain a bounded authentication state machine for Windows telemetry."""
        is_windows = (
            self.mode in ("windows", "multi_node")
            or str(event.get("telemetry_source", "")).startswith("WINDOWS")
            or event.get("source_type") == "windows_event_log"
        )
        if not is_windows:
            return 0, False
        event_id = int(event.get("event_id") or 0)
        if event_id not in (4624, 4625):
            return 0, False
        user = str(event.get("user") or "UNKNOWN").strip().lower()
        source = str(event.get("node_id") or event.get("source") or event.get("target") or "UNKNOWN").strip().lower()
        target = str(event.get("target") or source).strip().lower()
        ignored = {"unknown", "-", "system", "local service", "network service", "dwm-1", "umfd-0"}
        if not user or user in ignored:
            return 0, False
        ts = int(event.get("time_raw") or 0)
        key = (user, source, target)
        state = self._windows_auth_history.setdefault(key, [])
        state[:] = [(t, eid) for t, eid in state if ts - t <= FAILED_LOGIN_TIME_WINDOW]

        if event_id == 4625:
            state.append((ts, event_id))
            failures = sum(1 for _, eid in state if eid == 4625)
            threshold_met = failures >= FAILED_LOGIN_THRESHOLD
            event["live_auth_sequence"] = {
                "failed_logons_last_window": failures,
                "success_after_failure": False,
                "threshold_met": threshold_met,
                "threshold": FAILED_LOGIN_THRESHOLD,
                "time_window_seconds": FAILED_LOGIN_TIME_WINDOW,
            }
            database.persist_live_auth_context({
                "context_key": "|".join(key), "user_id": user, "source_host": source, "target_host": target,
                "failed_attempts": failures, "first_failed_at": event.get("timestamp"), "last_event_at": event.get("timestamp"),
                "threshold": FAILED_LOGIN_THRESHOLD, "time_window_seconds": FAILED_LOGIN_TIME_WINDOW,
                "state": "THRESHOLD_REACHED" if threshold_met else "OBSERVING",
            })
            return failures, False

        # 4624: evaluate pending failures BEFORE closing/resetting the sequence.
        failures = sum(1 for _, eid in state if eid == 4625)
        bf_key = (user, source)
        last_bf = self._last_brute_force_ts.get(bf_key, 0)
        # Windows unlock emits a rapid burst of 2-4 4624 events within 5 seconds for different tokens.
        is_burst = bool(last_bf and 0 <= (ts - last_bf) <= 5)
        brute_force = (failures >= FAILED_LOGIN_THRESHOLD) or is_burst

        if brute_force and not is_burst:
            self._last_brute_force_ts[bf_key] = ts
            effective_failures = failures
        elif is_burst:
            effective_failures = max(failures, FAILED_LOGIN_THRESHOLD)
        else:
            effective_failures = failures

        event["live_auth_sequence"] = {
            "failed_logons_last_window": effective_failures,
            "success_after_failure": effective_failures > 0 or is_burst,
            "threshold_met": brute_force,
            "threshold": FAILED_LOGIN_THRESHOLD,
            "time_window_seconds": FAILED_LOGIN_TIME_WINDOW,
        }
        database.persist_live_auth_context({
            "context_key": "|".join(key), "user_id": user, "source_host": source, "target_host": target,
            "failed_attempts": 0 if not is_burst else effective_failures,
            "first_failed_at": None, "last_event_at": event.get("timestamp"),
            "threshold": FAILED_LOGIN_THRESHOLD, "time_window_seconds": FAILED_LOGIN_TIME_WINDOW,
            "state": "BRUTE_FORCE_CONFIRMED" if brute_force else "AUTHENTICATION_SUCCESS",
        })
        if not is_burst:
            state.clear()
        return effective_failures, brute_force

    def _process_event(self, event: dict) -> None:
        # Step 0: Dedupe events by (node/host, channel, EventRecordID)
        record_number = event.get("record_number")
        if record_number is not None:
            node_dedupe = str(event.get("node_id") or event.get("source") or event.get("target") or "LOCALHOST").strip().upper()
            channel_dedupe = str(event.get("channel") or "").strip().upper()
            dedupe_key = (node_dedupe, channel_dedupe, str(record_number))
            with self._lock:
                if dedupe_key in self._seen_event_keys:
                    return
                self._seen_event_keys.add(dedupe_key)
                if len(self._seen_event_keys) > 10000:
                    self._seen_event_keys.pop()

        # Step 1: Ensure user resolution for 4624/4625 if missing or ambiguous
        if int(event.get("event_id") or 0) in (4624, 4625):
            curr_u = str(event.get("user") or "").strip()
            if curr_u in {"-", "", "UNKNOWN"}:
                try:
                    from realtime.user_resolver import global_user_resolver
                    raw_target = event.get("details", {}).get("raw_target_user") or curr_u
                    subj = event.get("details", {}).get("event_data", {}).get("SubjectUserName", "")
                    host = event.get("node_id") or event.get("source") or "LOCALHOST"
                    logon_type = event.get("details", {}).get("logon_type", "")
                    res_user, res_type = global_user_resolver.resolve_user(
                        int(event.get("event_id")), raw_target, subj, host, logon_type
                    )
                    event["user"] = res_user
                    event.setdefault("details", {})["user_resolution"] = res_type
                    event["details"]["raw_target_user"] = raw_target
                except Exception:
                    pass

        # Record edge in Knowledge Store
        try:
            from knowledge_store.store import record_observed_edge
            src_node = str(event.get("source") or event.get("node_id") or "LOCALHOST")
            tgt_node = str(event.get("target") or event.get("node_id") or src_node)
            record_observed_edge(src_node, tgt_node, str(event.get("protocol") or "ANY"))
        except Exception:
            pass

        windows_failures, windows_bruteforce = self._update_windows_auth_sequence(event)
        user = str(event.get("user") or "UNKNOWN").strip()
        node = str(event.get("node_id") or event.get("source") or event.get("target") or "UNKNOWN").strip()
        target = str(event.get("target") or node).strip()
        key = (user, node)
        ts = int(event.get("time_raw") or time.time())
        validated = None

        with self._lock:
            active = self._active.get(key)
            if self.mode in ("windows", "multi_node") and int(event.get("event_id") or 0) in (4624, 4625) and active is not None:
                prior_auth = [e for e in active.events if e.get("auth_orientation") == "LogOn"]
                if any(e.get("event_id") == 4624 for e in prior_auth):
                    user_norm = user.strip().lower()
                    node_norm = node.strip().lower()
                    last_bf_time = self._last_brute_force_ts.get((user_norm, node_norm), 0)
                    is_bf_burst = bool(windows_bruteforce or (last_bf_time and 0 <= (ts - last_bf_time) <= 5))
                    if not is_bf_burst:
                        self._prior_clusters[key] = self._prior_clusters.get(key, 0) + 1
                        active = None
                        self._active.pop(key, None)

            if active is None or ts - active.end_time > FAILED_LOGIN_TIME_WINDOW:
                if active is not None:
                    self._prior_clusters[key] = self._prior_clusters.get(key, 0) + 1
                active = Cluster(user=key[0], target=key[1], events=[])
                self._active[key] = active
            active.events.append(event)

            prior_count = self._prior_clusters.get(key, 0)
            seen_before = prior_count > 0
            self._incident_seq += 1
            eio = enrich_cluster(active, self._incident_seq, seen_before)
            clean_node = "".join(c if c.isalnum() or c in "-_" else "_" for c in key[1])
            clean_user = "".join(c if c.isalnum() or c in "-_." else "_" for c in key[0])
            eio["incident_id"] = f"INC-RT-{clean_user}-{clean_node}" if prior_count == 0 else f"INC-RT-{clean_user}-{clean_node}-{prior_count}"
            eio["ingestion"]["source_system"] = "AgentSOC-Realtime-Stream"
            eio["ingestion"]["raw_event_ref"] = f"stream:{key[0]}:{clean_node}:{active.start_time}-{active.end_time}"
            eio = derive_flags(eio)
            eid_num = int(event.get("event_id") or 0)
            if eid_num in (4624, 4625):
                eio.setdefault("details", {})["live_auth_sequence"] = {
                    "failed_logons_last_window": windows_failures,
                    "success_after_failure": bool(eid_num == 4624 and windows_failures > 0),
                    "threshold_met": bool(windows_bruteforce or (eid_num == 4625 and windows_failures >= FAILED_LOGIN_THRESHOLD)),
                    "threshold": FAILED_LOGIN_THRESHOLD,
                    "time_window_seconds": FAILED_LOGIN_TIME_WINDOW,
                }
            if eid_num == 4625 and windows_failures >= FAILED_LOGIN_THRESHOLD:
                # 3x4625 and no success -> ENABLE_MFA, MEDIUM
                flags = eio.setdefault("context", {}).setdefault("deviation_flags", [])
                if "repeated_authentication_failures" not in flags:
                    flags.append("repeated_authentication_failures")
                eio.setdefault("context", {})["attack_technique_hint"] = "T1110"
                eio.setdefault("risk_indicators", {})["repeated_authentication_failures"] = True
                base_conf = float(eio.get("risk_indicators", {}).get("confidence_of_flags") or 0.25)
                eio["risk_indicators"]["confidence_of_flags"] = round(max(base_conf, 0.45), 2)
                event["recommended_action"] = f"ENABLE_MFA on {node}"
                event["severity"] = "MEDIUM"
                event["recommendation_reason"] = f"Repeated authentication failures ({windows_failures}x failed logons)"
            elif windows_bruteforce:
                # 3x4625 then 4624 -> brute_force pattern, T1110, ISOLATE_HOST, HIGH
                flags = eio.setdefault("context", {}).setdefault("deviation_flags", [])
                if "brute-force-then-success" not in flags:
                    flags.append("brute-force-then-success")
                eio.setdefault("context", {})["attack_technique_hint"] = "T1110"
                eio.setdefault("risk_indicators", {})["brute_force_pattern"] = True
                base_conf = float(eio.get("risk_indicators", {}).get("confidence_of_flags") or 0.25)
                eio["risk_indicators"]["confidence_of_flags"] = round(max(base_conf, 0.55), 2)
                event["recommended_action"] = f"ISOLATE_HOST on {node}"
                event["severity"] = "HIGH"
                event["recommendation_reason"] = f"Brute force authentication threshold met ({windows_failures}x 4625 followed by 4624)"
            elif eid_num == 4624 and windows_failures < FAILED_LOGIN_THRESHOLD:
                # 2x4625 then 4624 -> MONITOR_ONLY, LOW
                eio.setdefault("risk_indicators", {})["brute_force_pattern"] = False
                eio.setdefault("context", {}).get("deviation_flags", []).clear()
                event["recommended_action"] = f"MONITOR_ONLY on {node}"
                event["severity"] = "LOW"
                event["recommendation_reason"] = "Normal authentication within acceptable failure limits."
            else:
                event.setdefault("recommended_action", f"MONITOR_ONLY on {node}")
                event.setdefault("severity", "LOW")
                event.setdefault("recommendation_reason", "Telemetry observed; normal endpoint activity.")

            event["execution_mode"] = "SIMULATION_ONLY"

            for internal in ("_seen_before", "_prior_access_count", "_target_criticality_known", "_logon_only_events"):
                eio.pop(internal, None)
            validated = validate_eio(eio).model_dump(mode="json")

            self.events_processed += 1
            self._last_timestamp = ts
            self._latest_events.append(dict(event))
            self._latest_events = self._latest_events[-100:]
            self._latest_eios[validated["incident_id"]] = validated
            self.incidents_emitted = len(self._latest_eios)

        if self.on_event:
            self.on_event(event)
        if self.on_incident and validated is not None:
            self.on_incident(validated)

    def ingest_event(self, event: dict) -> None:
        """Thread-safe ingestion of an externally provided event (from Wi-Fi shipper)."""
        if not event.get("time_raw"):
            event["time_raw"] = str(int(time.time()))
        if not event.get("timestamp"):
            from datetime import datetime, timezone
            event["timestamp"] = datetime.now(timezone.utc).isoformat()
        self._process_event(event)

    def _run(self) -> None:
        try:
            if self.mode == "windows":
                channel = "Security"
                poll_seconds = 0.5
                if self.sources:
                    channel = self.sources.get("channel", channel) or channel
                iterator = self._windows_events(channel=channel, poll_seconds=poll_seconds)
            elif self.mode == "multi_node":
                while not self._stop.is_set():
                    time.sleep(0.5)
                return
            elif self.mode == "follow":
                if len(self.sources) != 1:
                    raise RuntimeError("FOLLOW mode accepts exactly one local appendable log file.")
                name, path = next(iter(self.sources.items()))
                iterator = self._follow_file(name, path)
            else:
                iterator = self._merged_replay()

            for event in iterator:
                if self._stop.is_set():
                    break
                if self.mode == "replay" and self._last_timestamp is not None:
                    delta = max(0, int(event["time_raw"]) - int(self._last_timestamp))
                    if delta:
                        time.sleep(min(delta / self.speed, 1.5))
                self._process_event(event)

            if not self._stop.is_set() and self.mode == "replay":
                self._status = "completed"
            elif self._status != "stopping":
                self._status = "stopped"
        except Exception as exc:
            self._error = str(exc)
            self._status = "error"
