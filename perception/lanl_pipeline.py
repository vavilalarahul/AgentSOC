"""
perception/lanl_pipeline.py

Dashboard integration for the current AgentSOC perception pipeline.

The "time slice" is an END TIME measured from the beginning of LANL auth.txt.

Examples:
    100  -> process 0..100
    500  -> process 0..500
    1000 -> process 0..1000

Every Start creates a fresh session and therefore starts from the
beginning of the source again.

This intentionally uses the CURRENT AgentSOC pipeline:
    normalize -> cluster -> enrich -> flags -> schema validation
"""

from __future__ import annotations

import csv
import gzip
import io
import os
import tempfile
import urllib.request

from perception.pipeline import process_log
from perception.normalize import load_normalized
from perception.cluster import cluster_events
from perception.enrich import enrich_all
from perception.flags import flags_all


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class LANLSession:

    def __init__(
        self,
        auth_source: str | None = None,
        redteam_source: str | None = None,
        proc_source: str | None = None,
        flows_source: str | None = None,
        dns_source: str | None = None,
        end_time_sec: int = 500,
    ):
        self.auth_source = auth_source or ""
        self.redteam_source = redteam_source
        self.proc_source = proc_source or ""
        self.flows_source = flows_source or ""
        self.dns_source = dns_source or ""
        self.end_time_sec = int(end_time_sec)

        if self.end_time_sec < 0:
            raise ValueError("Time slice must be >= 0")

        self.total_events = 0
        self.total_eios = 0

        self.true_positives = 0
        self.redteam_pairs = self._load_redteam(redteam_source)

        self.all_eios = []

        self._temp_path = None

    # ---------------------------------------------------------------
    # SOURCE HELPERS
    # ---------------------------------------------------------------

    def _resolve_path(self, path: str) -> str:
        if not path or path.startswith(("http://", "https://")):
            return path
        if os.path.exists(path):
            return path
        # Try resolving relative to PROJECT_ROOT
        candidate = os.path.join(PROJECT_ROOT, path)
        if os.path.exists(candidate):
            return candidate
        return path

    def _open_stream(self, source_path: str):
        if not source_path:
            return None

        if source_path.startswith(("http://", "https://")):
            try:
                req = urllib.request.Request(
                    source_path,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                    }
                )
                response = urllib.request.urlopen(req, timeout=60)

                if source_path.lower().endswith(".gz"):
                    gz = gzip.GzipFile(fileobj=response)
                    return io.TextIOWrapper(
                        gz,
                        encoding="utf-8",
                        errors="replace",
                    )

                return io.TextIOWrapper(
                    response,
                    encoding="utf-8",
                    errors="replace",
                )
            except Exception as exc:
                raise RuntimeError(
                    f"Cannot fetch remote URL '{source_path}': {exc}. "
                    "LANL website uses temporary signed data-fence links. "
                    "Please use a local sample path (e.g., 'data/raw/auth_sample.txt', 'data/raw/proc_sample.txt') or provide an active download URL."
                )

        resolved_path = self._resolve_path(source_path)

        if resolved_path.lower().endswith(".gz"):
            if not os.path.exists(resolved_path):
                raise RuntimeError(f"Local file '{source_path}' not found. Please check file path.")
            return gzip.open(
                resolved_path,
                "rt",
                encoding="utf-8",
                errors="replace",
            )

        if os.path.exists(resolved_path):
            return open(
                resolved_path,
                "r",
                encoding="utf-8",
                errors="replace",
            )

        raise RuntimeError(f"File or resource not found: '{source_path}' (resolved: '{resolved_path}')")

    # ---------------------------------------------------------------
    # REDTEAM
    # ---------------------------------------------------------------

    def _load_redteam(self, source):
        if not source:
            return set()

        pairs = set()
        stream = None

        try:
            stream = self._open_stream(source)
            if not stream:
                return set()

            reader = csv.reader(stream)
            for row in reader:
                if len(row) < 4:
                    continue

                user = row[1].split("@")[0]
                destination = row[3]

                pairs.add((user, destination))

        except Exception:
            return set()

        finally:
            if stream:
                try:
                    stream.close()
                except Exception:
                    pass

        return pairs

    # ---------------------------------------------------------------
    # BUILD TEMPORARY DATASET ACROSS SOURCES
    # ---------------------------------------------------------------

    def _build_slice_file(self):
        fd, path = tempfile.mkstemp(
            prefix="agentsoc_slice_",
            suffix=".txt",
        )
        os.close(fd)

        rows_written = 0
        sources_to_read = []

        if self.auth_source:
            sources_to_read.append(self.auth_source)
        if self.proc_source:
            sources_to_read.append(self.proc_source)
        if self.flows_source:
            sources_to_read.append(self.flows_source)
        if self.dns_source:
            sources_to_read.append(self.dns_source)

        # If redteam is passed as the primary source
        if not sources_to_read and self.redteam_source:
            sources_to_read.append(self.redteam_source)

        with open(path, "w", encoding="utf-8", newline="") as writer_file:
            for src_item in sources_to_read:
                stream = self._open_stream(src_item)
                if not stream:
                    continue
                try:
                    for line in stream:
                        line = line.strip()
                        if not line:
                            continue

                        fields = line.split(",")
                        if not fields:
                            continue

                        try:
                            timestamp = int(fields[0].strip())
                        except ValueError:
                            continue

                        if timestamp > self.end_time_sec:
                            # Note: in multi-file, time may be ordered per file
                            if len(sources_to_read) == 1:
                                break
                            else:
                                continue

                        writer_file.write(line + "\n")
                        rows_written += 1
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass

        self._temp_path = path
        return path, rows_written

    # ---------------------------------------------------------------
    # PROCESS CURRENT AGENTSOC PIPELINE
    # ---------------------------------------------------------------

    def load_slice(self):

        path, rows_count = self._build_slice_file()

        if rows_count == 0:

            return {
                "raw_events": [],
                "generated_eios": [],
                "counts": {
                    "events_this_slice": 0,
                    "eios_this_slice": 0,
                    "total_events": 0,
                    "total_eios": 0,
                    "true_positives": 0,
                    "missed": (
                        len(self.redteam_pairs)
                        if self.redteam_pairs
                        else None
                    ),
                },
                "time_range": {
                    "start": 0,
                    "end": self.end_time_sec,
                },
                "end_of_stream": True,
            }

        try:

            # --------------------------------------------------------
            # CURRENT AGENTSOC PIPELINE
            # --------------------------------------------------------

            normalized = list(
                load_normalized(path)
            )

            clusters = cluster_events(
                normalized
            )

            enriched = enrich_all(
                clusters
            )

            flagged = flags_all(
                enriched
            )

            # Remove internal fields exactly like pipeline.py does
            cleaned = []

            for incident in flagged:

                incident.pop(
                    "_seen_before",
                    None,
                )

                incident.pop(
                    "_prior_access_count",
                    None,
                )

                incident.pop(
                    "_target_criticality_known",
                    None,
                )

                incident.pop(
                    "_logon_only_events",
                    None,
                )

                cleaned.append(
                    incident
                )

            # --------------------------------------------------------
            # Raw event information for UI
            # --------------------------------------------------------

            raw_events = []

            for event in normalized:

                raw_events.append(
                    {
                        "time": event["time_raw"],
                        "user": event["user"],
                        "source": event["source"],
                        "target": event["target"],
                        "event_type": event["event_type"],
                        "outcome": event["outcome"],
                        "auth_orientation": event.get(
                            "auth_orientation"
                        ),
                    }
                )

            # --------------------------------------------------------
            # EIOs
            # --------------------------------------------------------

            generated_eios = []

            for eio in cleaned:

                generated_eios.append(
                    {
                        "incident_id": eio["incident_id"],
                        "summary": self._make_summary(eio),
                        "priority_level": self._priority_level(eio),
                        "priority_score": self._priority_score(eio),
                        "confidence": eio[
                            "risk_indicators"
                        ][
                            "confidence_of_flags"
                        ],
                        "flags": eio[
                            "context"
                        ][
                            "deviation_flags"
                        ],
                        "mitre": eio[
                            "context"
                        ][
                            "attack_technique_hint"
                        ],
                    }
                )

            # Accumulate EIOs across dataset loads (de-duplicate by incident_id)
            existing_ids = {e.get("incident_id") for e in self.all_eios}
            for eio in cleaned:
                if eio.get("incident_id") not in existing_ids:
                    self.all_eios.append(eio)
                    existing_ids.add(eio.get("incident_id"))

            self.total_events = self.total_events + len(
                normalized
            )

            self.total_eios = len(
                cleaned
            )

            # --------------------------------------------------------
            # Ground truth
            # --------------------------------------------------------

            self.true_positives = 0

            if self.redteam_pairs:

                for eio in cleaned:

                    user = eio[
                        "actor"
                    ][
                        "id"
                    ]

                    target = eio[
                        "target_entity"
                    ][
                        "host_or_ip"
                    ]

                    if (
                        user,
                        target,
                    ) in self.redteam_pairs:

                        self.true_positives += 1

            missed = None

            if self.redteam_pairs:

                missed = max(
                    0,
                    len(self.redteam_pairs)
                    - self.true_positives,
                )

            return {

                "raw_events": raw_events,

                "generated_eios": generated_eios,

                "counts": {

                    "events_this_slice":
                        len(normalized),

                    "eios_this_slice":
                        len(cleaned),

                    "total_events":
                        self.total_events,

                    "total_eios":
                        self.total_eios,

                    "true_positives":
                        self.true_positives,

                    "missed":
                        missed,
                },

                "time_range": {

                    "start": 0,

                    "end":
                        self.end_time_sec,
                },

                "end_of_stream":
                    False,
            }

        finally:

            self._delete_temp_file()

    # ---------------------------------------------------------------
    # HELPERS
    # ---------------------------------------------------------------

    def _make_summary(self, eio):

        user = eio[
            "actor"
        ][
            "id"
        ]

        target = eio[
            "target_entity"
        ][
            "host_or_ip"
        ]

        flags = eio[
            "context"
        ][
            "deviation_flags"
        ]

        if flags:

            return (
                f"{user} accessed {target} — "
                + ", ".join(flags)
            )

        return (
            f"{user} accessed {target}"
        )

    def _priority_score(self, eio):

        confidence = eio[
            "risk_indicators"
        ][
            "confidence_of_flags"
        ]

        return round(
            confidence * 100
        )

    def _priority_level(self, eio):

        score = self._priority_score(
            eio
        )

        if score >= 70:
            return "HIGH"

        if score >= 40:
            return "MEDIUM"

        return "LOW"

    # ---------------------------------------------------------------
    # EIO DETAIL
    # ---------------------------------------------------------------

    def get_eio(self, incident_id):

        for eio in self.all_eios:

            if eio[
                "incident_id"
            ] == incident_id:

                return {
                    "eio": eio,
                    "iks_trace": self._get_iks_trace(
                        eio
                    ),
                }

        return None

    def _get_iks_trace(self, eio):

        from knowledge_store.store import (
            get_actor_info,
            get_target_info,
        )

        actor = eio[
            "actor"
        ][
            "id"
        ]

        source = eio[
            "source_entity"
        ][
            "host_or_ip"
        ]

        target = eio[
            "target_entity"
        ][
            "host_or_ip"
        ]

        return {

            "actor": {
                actor:
                    get_actor_info(actor)
            },

            "source": {
                source:
                    get_target_info(source)
            },

            "target": {
                target:
                    get_target_info(target)
            },
        }

    def get_iks(self):
        from knowledge_store.store import _load_curated, get_actor_info, get_target_info

        data = _load_curated()
        curated_users = dict(data.get("users", {}))
        curated_hosts = dict(data.get("hosts", {}))
        curated_edges = list(data.get("network_edges", []))
        group_memberships = dict(data.get("group_memberships", {}))

        discovered_users = {}
        discovered_hosts = {}
        discovered_edges = set()
        discovered_processes = []

        for eio in self.all_eios:
            actor = eio.get("actor", {})
            src = eio.get("source_entity", {})
            tgt = eio.get("target_entity", {})
            details = eio.get("details", {})
            stats = eio.get("event_statistics", {})

            u_id = actor.get("id")
            if u_id and u_id != "UNKNOWN":
                if u_id not in discovered_users:
                    discovered_users[u_id] = {
                        "type": actor.get("type", "user"),
                        "department": actor.get("department", "Unknown"),
                        "privilege_tier": actor.get("privilege_tier", 3),
                        "role": "Curated Baseline" if u_id in curated_users else "Discovered in Telemetry",
                        "auth_strength": actor.get("auth_strength", "standard"),
                        "source": "Curated" if u_id in curated_users else "Active Dataset",
                        "events_count": 0,
                    }
                discovered_users[u_id]["events_count"] += stats.get("total_raw_events_clustered", 1)

            s_host = src.get("host_or_ip")
            if s_host and s_host != "UNKNOWN":
                if s_host not in discovered_hosts:
                    discovered_hosts[s_host] = {
                        "asset_type": src.get("asset_type", "workstation"),
                        "criticality": src.get("criticality", 3),
                        "network_zone": src.get("network_zone", "corp-lan"),
                        "hostname": s_host,
                        "source": "Curated" if s_host in curated_hosts else "Active Dataset",
                        "connections": 0,
                    }
                discovered_hosts[s_host]["connections"] += 1

            t_host = tgt.get("host_or_ip")
            if t_host and t_host != "UNKNOWN":
                if t_host not in discovered_hosts:
                    discovered_hosts[t_host] = {
                        "asset_type": tgt.get("asset_type", "server"),
                        "criticality": tgt.get("criticality", 5),
                        "network_zone": tgt.get("network_zone", "prod-core"),
                        "hostname": t_host,
                        "source": "Curated" if t_host in curated_hosts else "Active Dataset",
                        "connections": 0,
                    }
                discovered_hosts[t_host]["connections"] = discovered_hosts[t_host].get("connections", 0) + 1

            if s_host and t_host and s_host != t_host:
                proto = tgt.get("protocol") or details.get("auth_protocol") or "TCP"
                discovered_edges.add((s_host, t_host, proto))

            proc_name = details.get("process_name")
            if proc_name:
                discovered_processes.append({
                    "user": u_id,
                    "host": s_host,
                    "process_name": proc_name,
                    "action": details.get("action", "execute"),
                    "time": eio.get("event_core", {}).get("event_time_raw", "unknown"),
                })

        # Merge curated users and hosts
        combined_users = {}
        for u, val in curated_users.items():
            combined_users[u] = dict(val)
            combined_users[u]["source"] = "Curated Baseline"
            combined_users[u]["events_count"] = discovered_users.get(u, {}).get("events_count", 0)

        for u, val in discovered_users.items():
            if u not in combined_users:
                combined_users[u] = dict(val)

        combined_hosts = {}
        for h, val in curated_hosts.items():
            combined_hosts[h] = dict(val)
            combined_hosts[h]["source"] = "Curated Baseline"

        for h, val in discovered_hosts.items():
            if h not in combined_hosts:
                combined_hosts[h] = dict(val)

        return {
            "users": combined_users,
            "hosts": combined_hosts,
            "network_edges": curated_edges,
            "discovered_edges": [{"source": e[0], "target": e[1], "protocol": e[2]} for e in list(discovered_edges)[:50]],
            "group_memberships": group_memberships,
            "discovered_processes": discovered_processes[:50],
            "active_dataset": {
                "auth_source": self.auth_source or None,
                "proc_source": self.proc_source or None,
                "flows_source": self.flows_source or None,
                "dns_source": self.dns_source or None,
            },
            "counts": {
                "total_users": len(combined_users),
                "discovered_users": len(discovered_users),
                "total_hosts": len(combined_hosts),
                "discovered_hosts": len(discovered_hosts),
                "discovered_connections": len(discovered_edges),
                "discovered_processes": len(discovered_processes),
            }
        }


    # ---------------------------------------------------------------
    # CLEANUP
    # ---------------------------------------------------------------

    def _delete_temp_file(self):

        if self._temp_path:

            try:
                os.remove(
                    self._temp_path
                )
            except OSError:
                pass

            self._temp_path = None

    def close(self):

        self._delete_temp_file()