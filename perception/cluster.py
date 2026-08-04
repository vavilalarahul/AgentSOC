"""
perception/cluster.py

Sliding-window clustering for the Perception Layer's "Noise Reduction"
sub-component. Groups raw normalized rows by (user, target) so that a
burst of related events (e.g. 3 failed logins + 1 success within 5 min)
becomes ONE incident cluster instead of 4 separate alerts.

Input:  the flat dicts yielded by normalize.load_normalized()
        { time_raw, user, source, target, event_type, action, outcome }

Output: a list of clusters, each ready to be handed to enrich.py, which
        will fill in actor/entity/context lookups and finally produce
        an EIO matching schema.py.

Design note on time: LANL's time_raw is a relative integer counter, not
a real ISO timestamp. We treat 1 unit == 1 second (documented LANL
convention), so a 5-minute observation window == 300 units. This is an
assumption, not a guarantee from the dataset docs — revisit if LANL's
own documentation ever states a different unit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

WINDOW_SECONDS = 300  # 5 minutes, per schema.py's event_statistics.observation_window


@dataclass
class Cluster:
    user: str
    target: str
    events: list[dict] = field(default_factory=list)

    @property
    def failed_attempts(self) -> int:
        return sum(1 for e in self.events if e["outcome"] == "failure")

    @property
    def successful_attempts(self) -> int:
        return sum(1 for e in self.events if e["outcome"] == "success")

    @property
    def total_events(self) -> int:
        return len(self.events)

    @property
    def start_time(self) -> int:
        return min(int(e["time_raw"]) for e in self.events)

    @property
    def end_time(self) -> int:
        return max(int(e["time_raw"]) for e in self.events)

    def to_source_events(self) -> list[dict]:
        """Shape matching schema.py's SourceEvent model."""
        out = []
        for i, e in enumerate(sorted(self.events, key=lambda x: int(x["time_raw"]))):
            out.append({
                "event_id": f"{self.user}-{self.target}-{e['time_raw']}-{i}",
                "event_time": e["time_raw"],
                "result": "Success" if e["outcome"] == "success" else "Failure",
            })
        return out

    def to_event_statistics(self) -> dict:
        """Shape matching schema.py's EventStatistics model."""
        return {
            "observation_window": f"{WINDOW_SECONDS // 60} minutes",
            "failed_attempts": self.failed_attempts,
            "successful_attempts": self.successful_attempts,
            "total_raw_events_clustered": self.total_events,
        }


def cluster_events(rows: Iterable[dict], window_seconds: int = WINDOW_SECONDS) -> list[Cluster]:
    """
    Group rows by (user, target), then within each group split into
    separate clusters whenever the gap between consecutive events (sorted
    by time) exceeds window_seconds. This is a real sliding-window split,
    not just "one cluster per user/target pair forever" — a user hitting
    the same target twice, hours apart, should be two incidents, not one.
    """
    by_key: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        key = (row["user"], row["target"])
        by_key.setdefault(key, []).append(row)

    clusters: list[Cluster] = []
    for (user, target), events in by_key.items():
        events_sorted = sorted(events, key=lambda e: int(e["time_raw"]))
        current = Cluster(user=user, target=target, events=[events_sorted[0]])

        for ev in events_sorted[1:]:
            gap = int(ev["time_raw"]) - current.end_time
            if gap <= window_seconds:
                current.events.append(ev)
            else:
                clusters.append(current)
                current = Cluster(user=user, target=target, events=[ev])

        clusters.append(current)

    return clusters


if __name__ == "__main__":
    from normalize import load_normalized, RAW_CACHE_PATH

    rows = list(load_normalized(RAW_CACHE_PATH))
    print(f"Loaded {len(rows)} normalized rows")

    clusters = cluster_events(rows)
    print(f"Formed {len(clusters)} clusters")

    multi_event = [c for c in clusters if c.total_events > 1]
    print(f"Clusters with >1 event (potential bursts/brute-force): {len(multi_event)}")

    print("\nSample of first 3 clusters:")
    for c in clusters[:3]:
        print(f"  user={c.user!r} target={c.target!r} events={c.total_events} "
              f"failed={c.failed_attempts} success={c.successful_attempts} "
              f"span={c.start_time}-{c.end_time}")

    if multi_event:
        print("\nExample multi-event cluster (source_events + stats):")
        example = max(multi_event, key=lambda c: c.total_events)
        print("source_events:", example.to_source_events())
        print("event_statistics:", example.to_event_statistics())