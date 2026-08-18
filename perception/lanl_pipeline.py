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


class LANLSession:

    def __init__(
        self,
        auth_source: str,
        redteam_source: str | None = None,
        end_time_sec: int = 500,
    ):
        self.auth_source = auth_source
        self.redteam_source = redteam_source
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
    # SOURCE
    # ---------------------------------------------------------------

    def _open_source(self):

        if self.auth_source.startswith(("http://", "https://")):

            req = urllib.request.Request(
                self.auth_source,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                }
            )
            response = urllib.request.urlopen(req)

            if self.auth_source.lower().endswith(".gz"):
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

        if self.auth_source.lower().endswith(".gz"):

            return gzip.open(
                self.auth_source,
                "rt",
                encoding="utf-8",
                errors="replace",
            )

        return open(
            self.auth_source,
            "r",
            encoding="utf-8",
            errors="replace",
        )

    # ---------------------------------------------------------------
    # REDTEAM
    # ---------------------------------------------------------------

    def _load_redteam(self, source):

        if not source:
            return set()

        pairs = set()

        stream = None

        try:

            if source.startswith(("http://", "https://")):

                response = urllib.request.urlopen(source)

                if source.lower().endswith(".gz"):
                    gz = gzip.GzipFile(fileobj=response)

                    stream = io.TextIOWrapper(
                        gz,
                        encoding="utf-8",
                        errors="replace",
                    )
                else:
                    stream = io.TextIOWrapper(
                        response,
                        encoding="utf-8",
                        errors="replace",
                    )

            elif source.lower().endswith(".gz"):

                stream = gzip.open(
                    source,
                    "rt",
                    encoding="utf-8",
                    errors="replace",
                )

            else:

                stream = open(
                    source,
                    "r",
                    encoding="utf-8",
                    errors="replace",
                )

            reader = csv.reader(stream)

            for row in reader:

                if len(row) < 4:
                    continue

                user = row[1].split("@")[0]
                destination = row[3]

                pairs.add(
                    (user, destination)
                )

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
    # BUILD TEMPORARY DATASET
    # ---------------------------------------------------------------

    def _build_slice_file(self):

        fd, path = tempfile.mkstemp(
            prefix="agentsoc_slice_",
            suffix=".txt",
        )

        os.close(fd)

        rows_written = 0

        stream = self._open_source()

        try:

            writer_file = open(
                path,
                "w",
                encoding="utf-8",
                newline="",
            )

            try:

                for line in stream:

                    line = line.strip()

                    if not line:
                        continue

                    fields = line.split(",")

                    if len(fields) != 9:
                        continue

                    try:
                        timestamp = int(fields[0])
                    except ValueError:
                        continue

                    # ------------------------------------------------
                    # IMPORTANT:
                    #
                    # The requested slice is ALWAYS measured from
                    # the beginning of the dataset.
                    #
                    # Example:
                    #     end_time = 500
                    #     -> keep 0 <= timestamp <= 500
                    # ------------------------------------------------

                    if timestamp > self.end_time_sec:
                        break

                    writer_file.write(line + "\n")
                    rows_written += 1

            finally:
                writer_file.close()

        finally:
            stream.close()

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

            self.all_eios = cleaned

            self.total_events = len(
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

        from knowledge_store.store import (
            _load_curated,
        )

        data = _load_curated()

        return {
            "users":
                data.get("users", {}),

            "hosts":
                data.get("hosts", {}),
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