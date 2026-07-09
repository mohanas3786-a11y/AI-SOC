#!/usr/bin/env python3
"""
reset_sandbox.py — Full-stack sandbox reset for the AI-SOC Analyst pipeline.

Cleans generated artifacts from ``output_artifacts/`` and flushes the
in-memory ``_MitigationRegistry`` by restarting the Docker container.

Usage:
    python reset_sandbox.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

CONTAINER_NAME = "active-soc-engine"
_SCRIPT_DIR = Path(__file__).resolve().parent
_ARTIFACTS_DIR = _SCRIPT_DIR / "app" / "output_artifacts"


def _step(msg: str) -> None:
    print(f"  >>  {msg}")


def clean_artifacts() -> int:
    """Delete all generated files in ``output_artifacts/``, preserving the
    directory itself.  Returns the count of removed files."""
    removed = 0
    if not _ARTIFACTS_DIR.is_dir():
        _ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        _step(f"Created empty output_artifacts directory.")
        return 0

    for entry in sorted(_ARTIFACTS_DIR.iterdir()):
        if entry.is_file():
            suffix = entry.suffix.lower()
            if suffix in (".sh", ".rules", ".txt", ".md"):
                entry.unlink()
                removed += 1
                _step(f"Removed  {entry.name}")

    return removed


def restart_container() -> bool:
    """Restart the Docker container to flush the in-memory threat registry.
    Returns ``True`` on success."""
    try:
        result = subprocess.run(
            ["docker", "restart", CONTAINER_NAME],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            return True
        _step(f"docker restart failed: {result.stderr.strip()}")
        return False
    except FileNotFoundError:
        _step("Docker not found on PATH.")
        return False
    except subprocess.TimeoutExpired:
        _step("docker restart timed out after 30 s.")
        return False
    except Exception as e:
        _step(f"Unexpected error: {e}")
        return False


def main() -> int:
    print("=" * 56)
    print("  AI-SOC Analyst — Sandbox Reset Utility")
    print("=" * 56)
    print()

    # ── Step 1: Disk cleanup ─────────────────────────────────────────
    print("[1/2] Cleaning output_artifacts ...")
    removed = clean_artifacts()
    if removed:
        _step(f"Deleted {removed} artifact file(s).")
    else:
        _step("No artifact files found to remove.")
    _step("Workspace is clean.")
    print()

    # ── Step 2: Container restart ────────────────────────────────────
    print("[2/2] Flushing in-memory threat registry ...")
    if restart_container():
        _step("Container 'active-soc-engine' restarted successfully.")
        _step("In-memory _MitigationRegistry re-initialized to 0 active records.")
    else:
        _step("Container restart failed — registry may retain stale entries.")
        print()
        print("  WARNING: Manual intervention may be required.")
        return 1

    print()
    print("=" * 56)
    print("  Sandbox reset complete.  Ready for new capture run.")
    print("=" * 56)
    return 0


if __name__ == "__main__":
    sys.exit(main())
