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


def _strip_domain(user_at_domain: str) -> str:
    """'U123@DOM1' -> 'U123'. Falls back to the raw string if no '@' present."""
    if not user_at_domain:
        return "UNKNOWN"
    return user_at_domain.split("@")[0] if "@" in user_at_domain else user_at_domain


def detect_and_parse_row(fields: list[str]) -> dict | None:
    """
    Auto-detect and normalize rows from LANL datasets:
    - Auth (9 fields): time, src_user, dest_user, src_comp, dest_comp, auth_type, logon_type, auth_orient, outcome
    - Process (5 fields): time, user, comp, process_name, start_end
    - Flows (9 fields - network flow): time, duration, src_comp, src_port, dest_comp, dest_port, protocol, packet_count, byte_count
    - Redteam (4 fields): time, user, src_comp, dest_comp
    - DNS (3 fields): time, src_comp, resolved_comp
    """
    n = len(fields)
    if n == 0:
        return None

    # Redteam format: 4 columns (time, user, src_comp, dest_comp)
    if n == 4:
        time_raw = fields[0].strip()
        user = _strip_domain(fields[1].strip())
        src = fields[2].strip()
        dst = fields[3].strip()
        return {
            "time_raw": time_raw,
            "user": user,
            "source": src,
            "target": dst,
            "event_type": "RedTeam Activity",
            "action": "redteam_activity",
            "outcome": "success",
            "auth_orientation": "RedTeam",
            "is_redteam": True,
        }

    # Process format: 5 columns (time, user@domain, comp, process_name, start_end)
    if n == 5:
        time_raw = fields[0].strip()
        user = _strip_domain(fields[1].strip())
        comp = fields[2].strip()
        proc = fields[3].strip()
        action_flag = fields[4].strip()
        return {
            "time_raw": time_raw,
            "user": user,
            "source": comp,
            "target": comp,
            "event_type": f"Process {proc} {action_flag}",
            "action": f"process_{action_flag.lower()}",
            "outcome": "success",
            "auth_orientation": "Process",
            "process_name": proc,
        }

    # DNS format: 3 columns (time, src_comp, resolved_comp)
    if n == 3:
        time_raw = fields[0].strip()
        src = fields[1].strip()
        dst = fields[2].strip()
        return {
            "time_raw": time_raw,
            "user": "SYSTEM",
            "source": src,
            "target": dst,
            "event_type": "DNS Query",
            "action": "dns_lookup",
            "outcome": "success",
            "auth_orientation": "DNS",
        }

    # 9 columns can be Auth OR Network Flow
    if n == 9:
        # Check if column 8 looks like success/fail or byte count
        col8 = fields[8].strip().lower()
        if col8.startswith("succ") or col8.startswith("fail"):
            # Authentication format
            outcome = "success" if col8.startswith("succ") else "failure"
            user = _strip_domain(fields[1].strip())
            return {
                "time_raw": fields[0].strip(),
                "user": user,
                "source": fields[3].strip(),
                "target": fields[4].strip(),
                "event_type": f"{fields[5].strip()} {fields[6].strip()}".strip(),
                "action": "login",
                "outcome": outcome,
                "auth_orientation": fields[7].strip(),
            }
        else:
            # Network Flow format: time, duration, src_comp, src_port, dest_comp, dest_port, protocol, packet_count, byte_count
            proto = fields[6].strip()
            return {
                "time_raw": fields[0].strip(),
                "user": "SYSTEM",
                "source": fields[2].strip(),
                "target": fields[4].strip(),
                "event_type": f"Flow {proto} {fields[3].strip()}->{fields[5].strip()}",
                "action": "network_flow",
                "outcome": "success",
                "auth_orientation": "Network",
                "protocol": proto,
            }

    # Fallback for generic formats
    if n >= 2:
        return {
            "time_raw": fields[0].strip(),
            "user": _strip_domain(fields[1].strip()) if n > 1 else "UNKNOWN",
            "source": fields[2].strip() if n > 2 else "UNKNOWN",
            "target": fields[3].strip() if n > 3 else (fields[2].strip() if n > 2 else "UNKNOWN"),
            "event_type": "Generic Event",
            "action": "telemetry",
            "outcome": "success",
            "auth_orientation": "Log",
        }

    return None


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


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def load_normalized(path: str = RAW_CACHE_PATH) -> Iterator[dict]:
    """
    Read the cached LANL sample and yield normalized event dicts:
      { time_raw, user, source, target, event_type, action, outcome, auth_orientation }
    Auto-detects format (Auth, Process, Flows, DNS, Redteam) per row or dataset.
    """
    resolved_path = path
    if not os.path.exists(resolved_path):
        candidate = os.path.join(PROJECT_ROOT, path)
        if os.path.exists(candidate):
            resolved_path = candidate

    with open(resolved_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for line_no, fields in enumerate(reader, start=1):
            if not fields:
                continue
            parsed_dict = detect_and_parse_row(fields)
            if parsed_dict is None:
                continue
            yield parsed_dict


if __name__ == "__main__":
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