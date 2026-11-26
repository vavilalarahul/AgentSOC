from __future__ import annotations
import argparse
from database.db import query_table

parser = argparse.ArgumentParser(description="View AgentSOC SQLite tables")
parser.add_argument("--table", default="events")
parser.add_argument("--limit", type=int, default=20)
args = parser.parse_args()

rows = query_table(args.table, args.limit)
if not rows:
    print(f"{args.table}: no rows")
    raise SystemExit(0)

cols = list(rows[0].keys())
widths = {c: max(len(c), max(len(str(r.get(c, ""))) for r in rows)) for c in cols}
print(" | ".join(c.ljust(widths[c]) for c in cols))
print("-+-".join("-" * widths[c] for c in cols))
for r in rows:
    print(" | ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))
