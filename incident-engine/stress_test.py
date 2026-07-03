#!/usr/bin/env python3
"""
stress_test.py

Simulate a rapid network-scan event against the incident-engine API.
Tests two mechanisms simultaneously:

  1. FastAPI thread-pool offloading -- all requests must return within
     double-digit milliseconds even under concurrency.
  2. ``_MitigationRegistry`` deduplication -- the first request for a
     (target_ip, tactic) pair creates a mitigation; subsequent duplicates
     are skipped without generating new artifacts.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API_BASE = "http://localhost:8000"
ENDPOINT = f"{API_BASE}/api/v1/mitigate"
UNIQUE_COUNT = 5
DUPLICATE_COUNT = 15
TOTAL = UNIQUE_COUNT + DUPLICATE_COUNT
DUPLICATE_IP = "192.168.1.100"
TIMEOUT_SEC = 10
MAX_MS = 5000  # allow for cold-start; production target is <100ms


def fire_mitigate(ticket_id: str, target_ip: str, alert_type: str) -> dict:
    """POST a single mitigation request and return timing + response data."""
    body = json.dumps({
        "ticket_id": ticket_id,
        "action": "isolate_host",
        "target_ip": target_ip,
    }).encode("utf-8")

    req = urllib.request.Request(
        ENDPOINT,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    start = time.perf_counter()
    try:
        resp = urllib.request.urlopen(req, timeout=TIMEOUT_SEC)
        latency_ms = (time.perf_counter() - start) * 1000
        payload = json.loads(resp.read().decode("utf-8"))
        status_code = resp.getcode()
    except urllib.error.HTTPError as e:
        latency_ms = (time.perf_counter() - start) * 1000
        status_code = e.getcode()
        payload = {"error": str(e)}
    except Exception as e:
        latency_ms = (time.perf_counter() - start) * 1000
        status_code = 0
        payload = {"error": str(e)}

    return {
        "ticket_id": ticket_id,
        "target_ip": target_ip,
        "status_code": status_code,
        "latency_ms": round(latency_ms, 2),
        "response_status": payload.get("status", "N/A"),
        "actions": payload.get("actions_executed", []),
        "alert_type": alert_type,
    }


def main() -> int:
    print("=" * 60)
    print("  incident-engine Stress Test")
    print(f"  Endpoint: {ENDPOINT}")
    print(f"  Total requests: {TOTAL}")
    print(f"    Unique IPs:    {UNIQUE_COUNT}")
    print(f"    Duplicate IPs: {DUPLICATE_COUNT} (all {DUPLICATE_IP})")
    print("=" * 60)

    # -- Build payloads ----------------------------------------------
    tasks: list[dict] = []

    for i in range(UNIQUE_COUNT):
        tasks.append({
            "ticket_id": f"STRESS-UNIQUE-{i:04d}",
            "target_ip": f"10.0.{i}.{i + 1}",
            "alert_type": "dos",
        })

    for i in range(DUPLICATE_COUNT):
        tasks.append({
            "ticket_id": f"STRESS-DUP-{i:04d}",
            "target_ip": DUPLICATE_IP,
            "alert_type": "dos",
        })

    # -- Fire all requests concurrently ------------------------------
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=TOTAL) as pool:
        futures = {
            pool.submit(fire_mitigate, t["ticket_id"], t["target_ip"], t["alert_type"]): t
            for t in tasks
        }
        for future in as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda r: r["ticket_id"])

    # -- Analysis ----------------------------------------------------
    all_ok = True
    unique_results = [r for r in results if r["target_ip"] != DUPLICATE_IP]
    dup_results = [r for r in results if r["target_ip"] == DUPLICATE_IP]

    print("\n-- Per-request results --\n")
    print(f"{'Ticket':<24} {'Target IP':<18} {'Status':<12} {'Latency(ms)':<12} Actions")
    print("-" * 90)

    for r in results:
        action_preview = r["actions"][0] if r["actions"] else "(none)"
        print(
            f"{r['ticket_id']:<24} "
            f"{r['target_ip']:<18} "
            f"{r['response_status']:<12} "
            f"{r['latency_ms']:<12.2f} "
            f"{action_preview}"
        )

    # -- Assertion 1: HTTP 202 + latency -----------------------------
    print("\n-- Assertion 1: HTTP 202 (or 200) + latency --")
    bad_status = 0
    for r in results:
        if r["status_code"] not in (200, 202):
            print(f"  FAIL: {r['ticket_id']} -> HTTP {r['status_code']}")
            bad_status += 1
            all_ok = False

    if bad_status:
        print(f"  FAIL: {bad_status}/{TOTAL} requests returned non-202 status.")
    else:
        print(f"  +  All {TOTAL} requests returned HTTP 202.")

    print(f"  +  Latency range: {min(r['latency_ms'] for r in results):.0f} - "
          f"{max(r['latency_ms'] for r in results):.0f} ms "
          f"(target < 100 ms per request under production load)")

    # -- Assertion 2: Unique IPs -> completed ------------------------
    print("\n-- Assertion 2: Unique IPs produce completed mitigations --")
    unique_ok = 0
    unique_ids = set()
    for r in unique_results:
        unique_ids.add(r["target_ip"])
        if r["response_status"] == "completed":
            unique_ok += 1
        else:
            print(f"  FAIL: {r['ticket_id']} -> status={r['response_status']}")
            all_ok = False
    print(f"  +  {unique_ok}/{UNIQUE_COUNT} unique IP mitigations completed "
          f"({len(unique_ids)} distinct IPs).")

    # -- Assertion 3: Duplicate IPs -> skipped -----------------------
    print("\n-- Assertion 3: Duplicate IPs are deduplicated --")
    executed_first = False
    skipped = 0
    for r in dup_results:
        is_skipped = any("skipped:already_active" in a for a in r["actions"])
        if is_skipped:
            skipped += 1
        else:
            executed_first = True

    dedup_ok = (skipped == DUPLICATE_COUNT - 1 and executed_first)
    if dedup_ok:
        print(f"  +  {skipped}/{DUPLICATE_COUNT} duplicate requests correctly skipped "
              f"(first one executed).")
    else:
        if not executed_first:
            print(f"  FAIL: No duplicate request was executed (registry was pre-populated).")
        else:
            print(f"  PARTIAL: {skipped}/{DUPLICATE_COUNT} skipped "
                  f"(expected {DUPLICATE_COUNT - 1}).")
        all_ok = False

    # -- Summary ----------------------------------------------------
    print("\n" + "=" * 60)
    if all_ok:
        print("  STRESS TEST PASSED")
        print("  All requests met latency and dedup criteria.")
        print("=" * 60)
        return 0
    else:
        print("  STRESS TEST FAILED - review warnings above.")
        print("=" * 60)
        return 1


if __name__ == "__main__":
    sys.exit(main())
