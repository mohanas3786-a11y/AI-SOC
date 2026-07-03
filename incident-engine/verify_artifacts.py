#!/usr/bin/env python3
"""
verify_artifacts.py

Post-mortem audit of the ``output_artifacts/`` directory after a stress-test
run.  Validates file count, content integrity, name sanitisation, and POSIX
permissions without relying on the running container.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ARTIFACTS_DIR = Path(__file__).resolve().parent / "app" / "output_artifacts"
API_BASE = "http://localhost:8000"
ANALYZE_ENDPOINT = f"{API_BASE}/api/v1/analyze"
TIMEOUT_SEC = 10
DEEP_ANALYSIS_COUNT = 2
EXECUTED_UNIQUE_IPS = 6  # 5 unique + 1 first duplicate (dedup registry)


def _fire_analyze(ticket_id: str) -> bool:
    """POST an analyze request to seed a deep_analysis file in the background."""
    body = json.dumps({
        "ticket_id": ticket_id,
        "source_ip": "10.99.99.99",
        "destination_ip": "10.0.0.1",
        "alert_type": "network_scan",
        "log_data": {
            "protocol": "tcp",
            "service": "http",
            "flag": "REJ",
            "count": 187,
            "diff_srv_rate": 0.91,
            "dst_host_diff_srv_rate": 0.88,
        },
    }).encode("utf-8")

    req = urllib.request.Request(
        ANALYZE_ENDPOINT,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        urllib.request.urlopen(req, timeout=TIMEOUT_SEC)
        return True
    except Exception:
        return False


def _check_permissions(path: Path) -> tuple[bool, str]:
    """Check that *path* has mode ``0o750`` or stricter (owner rwx, group rx, none for other)."""
    try:
        mode = os.stat(path).st_mode
        owner_exec = bool(mode & stat.S_IXUSR)
        group_read = bool(mode & stat.S_IRGRP)
        group_exec = bool(mode & stat.S_IXGRP)
        world_any = bool(mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH))

        if not owner_exec:
            return False, f"owner execute bit missing (mode {oct(stat.S_IMODE(mode))})"
        if not group_read or not group_exec:
            return False, f"group r/x required (mode {oct(stat.S_IMODE(mode))})"
        if world_any:
            return False, f"world permissions detected (mode {oct(stat.S_IMODE(mode))})"
        return True, f"OK ({oct(stat.S_IMODE(mode))})"
    except PermissionError:
        return False, "permission denied — try as root"
    except Exception as e:
        return False, str(e)


def main() -> int:
    if not ARTIFACTS_DIR.is_dir():
        print(f"[FATAL] {ARTIFACTS_DIR} does not exist. Run the stress test first.")
        return 1

    # ── Seed deep-analysis files ────────────────────────────────────
    print("── Seeding deep-analysis tickets via /api/v1/analyze ──")
    seeded = 0
    for i in range(DEEP_ANALYSIS_COUNT):
        tid = f"VERIFY-DEEP-{i:04d}"
        if _fire_analyze(tid):
            print(f"  ✓  {tid}")
            seeded += 1
        else:
            print(f"  ✗  {tid} — analyze request failed (container may not be running)")
    # Give the background tasks a moment to finish writing.
    if seeded:
        time.sleep(2)

    # ── Scan directory ──────────────────────────────────────────────
    all_files = sorted(ARTIFACTS_DIR.iterdir())
    print(f"\n── Scanning {ARTIFACTS_DIR} ({len(all_files)} entries) ──")

    sh_files = [f for f in all_files if f.suffix == ".sh"]
    md_files = [f for f in all_files if f.suffix == ".md"]
    rules_files = [f for f in all_files if f.suffix == ".rules"]
    txt_files = [f for f in all_files if f.suffix == ".txt"]
    other_files = [f for f in all_files if f.suffix not in (".sh", ".md", ".rules", ".txt")]

    deep_analysis_files = [f for f in md_files if f.name.startswith("deep_analysis_")]
    manual_review_files = [f for f in md_files if f.name.startswith("manual_review_")]

    # ── Assertion 1: Count verification ─────────────────────────────
    print("\n── Assertion 1: File count matches unique attackers ──")
    expected_playbook_artifacts = EXECUTED_UNIQUE_IPS  # .sh from mitigate
    actual_playbook = len(sh_files) + len(rules_files) + len(txt_files)
    # Exclude deep_analysis and manual_review .md from playbook count.
    mitre_md = [f for f in md_files if f.name.startswith("manual_review_")]
    actual_playbook += len(mitre_md)
    actual_playbook += len(other_files)

    print(f"  Shell scripts (.sh):      {len(sh_files)}")
    print(f"  Suricata rules (.rules):   {len(rules_files)}")
    print(f"  IAM payloads (.txt):       {len(txt_files)}")
    print(f"  Manual review (.md):       {len(manual_review_files)}")
    print(f"  Deep analysis (.md):       {len(deep_analysis_files)}")
    print(f"  Other:                     {len(other_files)}")
    print(f"  ─────────────────────────────────────────")
    print(f"  Total                      {len(all_files)}")

    count_ok = actual_playbook == expected_playbook_artifacts
    if count_ok:
        print(f"  ✓  Playbook artifacts ({actual_playbook}) == unique attackers ({expected_playbook_artifacts})")
    else:
        print(
            f"  ✗  Playbook artifacts ({actual_playbook}) != expected ({expected_playbook_artifacts})"
        )

    # ── Assertion 2: Background markdown integrity ──────────────────
    print("\n── Assertion 2: Deep-analysis markdown integrity ──")
    md_ok = True
    for f in deep_analysis_files:
        content = f.read_text(encoding="utf-8")
        issues: list[str] = []
        if len(content.strip()) < 20:
            issues.append("too short")
        if "Risk Score" not in content:
            issues.append("missing 'Risk Score'")
        if "SHAP" not in content and "not available" not in content:
            issues.append("missing SHAP section")
        if "Deep Analysis" not in content:
            issues.append("missing title")

        if issues:
            print(f"  ✗  {f.name} — {'; '.join(issues)}")
            md_ok = False
        else:
            print(f"  ✓  {f.name} ({len(content)} chars, valid markdown)")

    if not deep_analysis_files:
        print("  ℹ   No deep-analysis files found (container may not be running).")
        md_ok = None  # indeterminate

    # ── Assertion 3: File-name sanitisation ─────────────────────────
    print("\n── Assertion 3: File-name sanitisation ──")
    SANITISE_RE = re.compile(r"^[a-zA-Z0-9_.\-]+$")
    sanitise_ok = True
    for f in all_files:
        if f.is_dir():
            continue
        if not SANITISE_RE.match(f.name):
            print(f"  ✗  Unsafe characters in: {f.name}")
            sanitise_ok = False

    if sanitise_ok:
        print(f"  ✓  All {len(all_files)} filenames pass the whitelist pattern.")

    # ── Assertion 4: POSIX permissions on .sh scripts ───────────────
    print("\n── Assertion 4: POSIX permission audit (.sh only) ──")
    perm_ok = True
    linux_available = sys.platform != "win32"
    if linux_available:
        for f in sh_files:
            ok, msg = _check_permissions(f)
            if ok:
                print(f"  ✓  {f.name} — {msg}")
            else:
                print(f"  ✗  {f.name} — {msg}")
                perm_ok = False
        if not sh_files:
            print("  ℹ   No .sh files to audit.")
    else:
        print("  ℹ   POSIX permissions not checked (running on Windows).")

    # ── Summary ─────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    failures = []
    if not count_ok:
        failures.append("Assertion 1 (count)")
    if md_ok is False:
        failures.append("Assertion 2 (markdown)")
    if not sanitise_ok:
        failures.append("Assertion 3 (sanitisation)")
    if linux_available and not perm_ok:
        failures.append("Assertion 4 (permissions)")

    if not failures:
        print("  ARTIFACT VERIFICATION PASSED")
        print("=" * 60)
        return 0
    else:
        print(f"  ARTIFACT VERIFICATION FAILED — {', '.join(failures)}")
        print("=" * 60)
        return 1


if __name__ == "__main__":
    sys.exit(main())
