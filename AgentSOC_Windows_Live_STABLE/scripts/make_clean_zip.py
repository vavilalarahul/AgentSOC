#!/usr/bin/env python3
"""
scripts/make_clean_zip.py

Creates a clean distribution zip archive of the AgentSOC project:
- Strictly excludes .env (secrets safety)
- Excludes *.db, __pycache__, output/ caches, .pytest_cache
- Preserves .env.example and clean project structure
"""
from __future__ import annotations

import os
import sys
import zipfile
from pathlib import Path


def is_excluded(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    norm = rel_path.replace("\\", "/").lower()

    # Never pack .env or backup folders
    if norm == ".env" or norm.endswith("/.env"):
        return True
    if "agentsoc_backup" in norm:
        return True

    # Exclude caches, db files, and compiled bytecode
    if any(p in {"__pycache__", ".pytest_cache", ".git"} for p in parts):
        return True
    if parts and parts[0] == "output":
        return True
    if norm.endswith(".db") or norm.endswith(".pyc") or norm.endswith(".pyo"):
        return True

    return False


def make_clean_zip(output_zip: str | None = None) -> str:
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    if not output_zip:
        parent_dir = os.path.dirname(root_dir)
        output_zip = os.path.join(parent_dir, "AgentSOC_clean.zip")

    output_zip = os.path.abspath(output_zip)
    print(f"Creating clean zip from: {root_dir}")
    print(f"Target archive:          {output_zip}")

    count = 0
    with zipfile.ZipFile(output_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # Prune excluded directories in-place so os.walk doesn't descend into them
            dirnames[:] = [
                d for d in dirnames
                if not is_excluded(os.path.relpath(os.path.join(dirpath, d), root_dir))
            ]

            for fname in filenames:
                full_path = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(full_path, root_dir)
                if is_excluded(rel_path):
                    continue
                zf.write(full_path, arcname=rel_path)
                count += 1

    size_mb = os.path.getsize(output_zip) / (1024 * 1024)
    print(f"Successfully packaged {count} files ({size_mb:.2f} MB) into {output_zip}")
    return output_zip


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else None
    make_clean_zip(out)
