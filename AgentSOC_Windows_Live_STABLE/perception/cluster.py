"""
perception/cluster.py

Sliding-window clustering for the Perception Layer's "Noise Reduction"
sub-component. Groups raw normalized rows by (user, target) so that a
burst of related events (e.g. 3 failed logins + 1 success within 5 min)
becomes ONE incident cluster instead of 4 separate alerts.

Input:
    Flat normalized dictionaries from normalize.load_normalized()

Output:
    List[Cluster]

The Cluster object contains helper properties that downstream modules
(enrich.py, pipeline.py, NCE) can directly use without recomputing values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

# Default observation window (5 minutes = 300 seconds)
DEFAULT_OBSERVATION_WINDOW = 300


@dataclass
class Cluster:
    user: str
    target: str
    events: list[dict] = field(default_factory=list)

    def _authentication_events(self) -> list[dict]:
        """Return actual logon attempts, excluding privilege/process/service events.

        Windows emits many successful Security events around a normal login (for
        example 4672). Those are not additional password successes. Restricting
        authentication statistics to LogOn events prevents privilege/process
        telemetry from contaminating the authentication state machine.
        """
        logon = [e for e in self.events if e.get("auth_orientation") == "LogOn"]
        # Preserve legacy LANL/auth behavior for hand-built fixtures that do not
        # carry an auth_orientation field.
        return logon if logon else [e for e in self.events if e.get("action") == "login"]

    @property
    def failed_attempts(self) -> int:
        return sum(1 for e in self._authentication_events() if e["outcome"] == "failure")

    @property
    def successful_attempts(self) -> int:
        return sum(1 for e in self._authentication_events() if e["outcome"] == "success")

    @property
    def total_events(self) -> int:
        return len(self.events)

    @property
    def start_time(self) -> int:
        return min(int(e["time_raw"]) for e in self.events)

    @property
    def end_time(self) -> int:
        return max(int(e["time_raw"]) for e in self.events)

    @property
    def duration(self) -> int:
        """Duration of the cluster in seconds."""
        return self.end_time - self.start_time

    @property
    def latest_event(self) -> dict:
        """Most recent event in the cluster."""
        return max(self.events, key=lambda e: int(e["time_raw"]))

    @property
    def first_event(self) -> dict:
        """Earliest event in the cluster."""
        return min(self.events, key=lambda e: int(e["time_raw"]))

    @property
    def outcome(self) -> str:
        """
        Overall cluster outcome.

        success -> all events successful
        failure -> all events failed
        mixed   -> both success and failure present
        unknown -> empty cluster (should never happen)
        """
        if not self.events:
            return "unknown"

        has_success = self.successful_attempts > 0
        has_failure = self.failed_attempts > 0

        if has_success and has_failure:
            return "mixed"

        if has_success:
            return "success"

        return "failure"

    def to_source_events(self) -> list[dict]:
        """
        Converts raw clustered events into the format expected
        by the Enriched Incident Object schema. Includes ALL event
        orientations (LogOn/LogOff/TGS/TGT/AuthMap) -- this is the
        schema-visible record of everything observed in the cluster.
        """
        output = []

        for i, event in enumerate(sorted(self.events, key=lambda x: int(x["time_raw"]))):
            output.append(
                {
                    "event_id": str(event.get("record_number") or f"{self.user}-{self.target}-{event['time_raw']}-{i}"),
                    "event_time": event["timestamp"] if event.get("timestamp") else event["time_raw"],
                    "result": "Success"
                    if event["outcome"] == "success"
                    else "Failure",
                    "event_id_native": event.get("record_number"),
                    "event_type": event.get("event_type"),
                }
            )

        return output

    def logon_only_events(self) -> list[dict]:
        """
        Same shape as to_source_events(), but restricted to auth_orientation
        == 'LogOn'. Internal-use only (not schema output) -- brute-force
        sequence detection and high-frequency-burst detection need to
        reason about actual login attempts specifically, not LogOff events
        or TGS/TGT/AuthMap ticket-service chatter, which would otherwise
        dilute or falsely trigger those signals (e.g. a LogOff "Success"
        following a failed LogOn is not a successful brute-force).
        """
        logon_events = [e for e in self.events if e.get("auth_orientation") == "LogOn"]
        output = []
        for i, event in enumerate(sorted(logon_events, key=lambda x: int(x["time_raw"]))):
            output.append(
                {
                    "event_time": event["time_raw"],
                    "result": "Success" if event["outcome"] == "success" else "Failure",
                }
            )
        return output

    def to_event_statistics(self) -> dict:
        """
        Converts cluster statistics into the schema.py format.
        """
        return {
            "observation_window": f"{DEFAULT_OBSERVATION_WINDOW // 60} minutes",
            "failed_attempts": self.failed_attempts,
            "successful_attempts": self.successful_attempts,
            "total_raw_events_clustered": self.total_events,
        }


def cluster_events(
    rows: Iterable[dict],
    window_seconds: int = DEFAULT_OBSERVATION_WINDOW,
) -> list[Cluster]:
    """
    Groups normalized events by (user, target), then splits each group
    into multiple incident clusters whenever the gap between consecutive
    events exceeds the observation window.

    Example:

        09:00
        09:01
        09:04
            ↓
        Cluster 1

        16:15
            ↓
        Cluster 2
    """

    by_key: dict[tuple[str, str], list[dict]] = {}

    for row in rows:
        key = (row["user"], row["target"])
        by_key.setdefault(key, []).append(row)

    clusters: list[Cluster] = []

    for (user, target), events in by_key.items():

        events_sorted = sorted(events, key=lambda e: int(e["time_raw"]))

        current = Cluster(
            user=user,
            target=target,
            events=[events_sorted[0]],
        )

        for event in events_sorted[1:]:

            gap = int(event["time_raw"]) - current.end_time

            if gap <= window_seconds:
                current.events.append(event)
            else:
                clusters.append(current)
                current = Cluster(
                    user=user,
                    target=target,
                    events=[event],
                )

        clusters.append(current)

    return clusters


if __name__ == "__main__":

    from normalize import RAW_CACHE_PATH, load_normalized

    rows = list(load_normalized(RAW_CACHE_PATH))

    print(f"Loaded {len(rows)} normalized rows")

    clusters = cluster_events(rows)

    print(f"Formed {len(clusters)} clusters")

    multi_event = [c for c in clusters if c.total_events > 1]

    print(
        f"Clusters with >1 event (potential bursts/brute-force): {len(multi_event)}"
    )

    print("\nFirst three clusters:\n")

    for cluster in clusters[:3]:
        print(
            f"User={cluster.user} | "
            f"Target={cluster.target} | "
            f"Events={cluster.total_events} | "
            f"Outcome={cluster.outcome} | "
            f"Failed={cluster.failed_attempts} | "
            f"Success={cluster.successful_attempts} | "
            f"Duration={cluster.duration}s"
        )

    if multi_event:

        example = max(multi_event, key=lambda c: c.total_events)

        print("\nLargest Cluster\n")
        print(example.to_event_statistics())
        print(example.to_source_events())