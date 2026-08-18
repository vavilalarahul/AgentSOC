"""
perception/normalize.py

Ingestion + normalization for LANL auth.txt.gz.

Two responsibilities, kept separate on purpose:
  1. fetch_sample()  -> streams the raw gzip from a (signed, time-limited)
                         URL, caps at N rows, writes a local cache file.
                         Run this ONCE per sample; don't re-hit the signed
                         URL on every pipeline run.
  2. load_normalized() -> reads the cached local file and yields normalized
                         dicts, the flat shape cluster.py consumes.

LANL auth.txt.gz columns (no header row):
  time, source_user@domain, destination_user@domain, source_computer,
  destination_computer, authentication_type, logon_type,
  authentication_orientation, success/failure
"""

from __future__ import annotations

import csv
import gzip
import io
import os
from dataclasses import dataclass
from typing import Iterator

import requests

RAW_CACHE_PATH = "data/raw/auth_sample.txt"

# LANL time is relative integer seconds from an arbitrary start, not a real
# calendar timestamp. We keep it as-is (event_time_raw) and DON'T fake an
# ISO conversion — that would be lossy and misleading. See schema doc's
# rationale for keeping both fields separate.


def fetch_sample(url: str, n_rows: int = 5000, out_path: str = RAW_CACHE_PATH) -> str:
    """
    Stream `url` (expected: gzip-compressed CSV, LANL auth.txt.gz format),
    decompress on the fly, and cache the first n_rows lines to out_path.
    Never holds the full multi-GB file in memory or on disk.

    NOTE: LANL data-fence URLs are signed and expire — re-run this only
    when you need a fresh/bigger sample, not on every pipeline execution.
    """
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    rows_written = 0

    with requests.get(url, stream=True, timeout=60) as r:
        r.raise_for_status()
        with gzip.GzipFile(fileobj=r.raw) as gz:
            text_stream = io.TextIOWrapper(gz, encoding="utf-8", errors="replace")
            with open(out_path, "w", encoding="utf-8", newline="") as out_f:
                for line in text_stream:
                    out_f.write(line)
                    rows_written += 1
                    if rows_written >= n_rows:
                        break

    print(f"Cached {rows_written} rows -> {out_path}")
    return out_path


@dataclass
class RawAuthRow:
    time_raw: str
    source_user: str
    dest_user: str
    source_computer: str
    dest_computer: str
    auth_type: str
    logon_type: str
    auth_orientation: str
    result: str  # "Success" | "Fail" (LANL's literal values)


def _parse_row(fields: list[str]) -> RawAuthRow | None:
    if len(fields) != 9:
        return None  # skip malformed lines rather than crash the whole run
    return RawAuthRow(
        time_raw=fields[0],
        source_user=fields[1],
        dest_user=fields[2],
        source_computer=fields[3],
        dest_computer=fields[4],
        auth_type=fields[5],
        logon_type=fields[6],
        auth_orientation=fields[7],
        result=fields[8],
    )


def _strip_domain(user_at_domain: str) -> str:
    """'U123@DOM1' -> 'U123'. Falls back to the raw string if no '@' present."""
    return user_at_domain.split("@")[0] if "@" in user_at_domain else user_at_domain


def load_normalized(path: str = RAW_CACHE_PATH) -> Iterator[dict]:
    """
    Read the cached LANL sample and yield normalized event dicts:
      { time, user, source, target, event_type, outcome }
    This is the flat shape cluster.py's clustering key (user, target) and
    schema.py's EventCore/Actor/SourceEntity/TargetEntity are built from.
    """
    with open(path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for line_no, fields in enumerate(reader, start=1):
            parsed = _parse_row(fields)
            if parsed is None:
                print(f"Skipping malformed row {line_no}: {fields}")
                continue

            outcome = "success" if parsed.result.strip().lower().startswith("success") else "failure"

            yield {
                "time_raw": parsed.time_raw,
                "user": _strip_domain(parsed.source_user),
                "source": parsed.source_computer,
                "target": parsed.dest_computer,
                "event_type": f"{parsed.auth_type} {parsed.logon_type}".strip(),
                "action": "login",
                "outcome": outcome,
                # LogOn / LogOff / TGS / TGT / AuthMap -- previously parsed
                # then silently dropped. Needed downstream so brute-force
                # and high-frequency detection can tell an actual login
                # attempt apart from logoff/ticket-service housekeeping
                # noise (see cluster.py / flags.py for where this matters).
                "auth_orientation": parsed.auth_orientation,
            }


if __name__ == "__main__":
    # Usage:
    #   python perception/normalize.py <signed-url> [n_rows]
    import sys

    if len(sys.argv) < 2:
        print("Usage: python perception/normalize.py <url> [n_rows]")
        sys.exit(1)

    url = sys.argv[1]
    n_rows = int(sys.argv[2]) if len(sys.argv) > 2 else 5000

    fetch_sample(url, n_rows=n_rows)

    print("\nFirst 5 normalized rows:")
    for i, row in enumerate(load_normalized()):
        if i >= 5:
            break
        print(row)