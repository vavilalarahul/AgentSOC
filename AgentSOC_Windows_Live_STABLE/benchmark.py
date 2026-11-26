"""
benchmark.py

Comprehensive Performance & Latency Benchmark for AgentSOC:
1. Multi-run reasoning benchmark (NCE -> SSE -> RSEM) with rate-limit respect.
2. Separate statistical reporting (mean, std, median, p95, min, max) for:
   - LLM-answered runs only (flagged if < 300 ms)
   - Fallback runs only
3. Perception stage latency benchmark (20 runs).
4. End-to-end Windows-live loop benchmark (raw XML event -> recommendation) (20 runs).
5. Exports detailed records to benchmark_results.csv and results/benchmark_results.csv.
"""
from __future__ import annotations

import csv
import json
import math
import os
import sys
import time
from typing import List, Dict, Any

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from reasoning.pipeline import run_reasoning, run_deterministic_reasoning
from reasoning.llm_client import get_llm_status, reset_circuit_breaker
from realtime.windows_eventlog import WindowsEventSource
from realtime.stream import RealtimeStream
from perception.cluster import Cluster
from perception.enrich import enrich_cluster
from perception.flags import derive_flags


def compute_p95(vals: list[float]) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    k = (len(s) - 1) * 0.95
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return s[int(k)]
    d0 = s[int(f)] * (c - k)
    d1 = s[int(c)] * (k - f)
    return round(d0 + d1, 3)


def compute_stats(vals: list[float]) -> dict[str, float]:
    import statistics as st
    if not vals:
        return {"mean": 0.0, "std": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "count": 0}
    mean_val = float(st.mean(vals))
    std_val = float(st.stdev(vals)) if len(vals) > 1 else 0.0
    median_val = float(st.median(vals))
    p95_val = compute_p95(vals)
    return {
        "mean": round(mean_val, 3),
        "std": round(std_val, 3),
        "median": round(median_val, 3),
        "p95": round(p95_val, 3),
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
        "count": len(vals),
    }


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 20
    is_offline_only = "offline" in sys.argv

    print("=" * 70)
    print(f"   AgentSOC Performance & Latency Benchmark ({runs} runs)")
    print("=" * 70)

    eio_path = os.path.join(ROOT, "output", "eio_output.json")
    if os.path.exists(eio_path):
        with open(eio_path, "r", encoding="utf-8") as f:
            eios = json.load(f)
        eio = eios[0]
    else:
        # Fallback synthetic EIO
        from scripts.injection_eval import BASE_EIO
        eio = BASE_EIO

    reasoning_records = []
    print(f"\n[1/3] Benchmarking Reasoning Pipeline ({runs} iterations)...")
    for i in range(runs):
        if is_offline_only:
            t0 = time.perf_counter()
            out = run_deterministic_reasoning(eio, reason="DETERMINISTIC_LOW_RISK")
            wall_ms = (time.perf_counter() - t0) * 1000.0
        else:
            t0 = time.perf_counter()
            out = run_reasoning(eio)
            wall_ms = (time.perf_counter() - t0) * 1000.0

        t = out.timing_ms if hasattr(out, "timing_ms") else out["timing_ms"]
        g = lambda k: t[k] if isinstance(t, dict) else getattr(t, k)
        nce = float(g("nce_ms"))
        sse = float(g("sse_ms"))
        rsem = float(g("rsem_ms"))
        total = float(g("total_ms"))

        mode = out.reasoning_mode
        model = out.model_name
        status = get_llm_status()
        err_text = status.get("detail", "") if mode == "OFFLINE_FALLBACK" else ""

        # Flag if LLM-answered run is suspiciously low (< 300 ms)
        flag = ""
        if mode == "AI_AGENT" and wall_ms < 300.0:
            flag = "FLAG_SUSPICIOUSLY_FAST_LLM"

        reasoning_records.append({
            "run": i + 1,
            "stage": "reasoning",
            "reasoning_mode": mode,
            "model_name": model,
            "error_text": err_text,
            "nce_ms": round(nce, 3),
            "sse_ms": round(sse, 3),
            "rsem_ms": round(rsem, 3),
            "total_ms": round(total, 3),
            "wall_ms": round(wall_ms, 3),
            "flag": flag,
        })
        print(f"  Run {i+1:2d}/{runs:2d}: [{mode}] Total={total:.2f}ms Wall={wall_ms:.2f}ms Model={model[:24]} {flag}")
        # Sleep slightly between runs to respect global token bucket rate limiter
        time.sleep(0.15)

    # 2. Perception Latency Benchmark (20 runs)
    print(f"\n[2/3] Benchmarking Perception Latency (20 iterations)...")
    perception_times = []
    sample_cluster = Cluster(
        user="test_admin",
        target="SRV-DC01",
        events=[{
            "record_number": 1001,
            "event_id": 4625,
            "time_raw": "100",
            "timestamp": "2026-10-04T12:00:00Z",
            "user": "test_admin",
            "source": "HOST-01",
            "target": "SRV-DC01",
            "action": "LogOn",
            "telemetry_source": "WINDOWS_EVENT_LOG",
            "source_type": "windows_event_log",
            "outcome": "failure",
            "event_type": "Windows Event 4625",
            "details": {"source_type": "Windows Security Event Log"},
        }]
    )
    for p_i in range(20):
        t_p0 = time.perf_counter()
        e_obj = enrich_cluster(sample_cluster, p_i + 1, seen_before=(p_i > 0))
        e_obj = derive_flags(e_obj)
        p_ms = (time.perf_counter() - t_p0) * 1000.0
        perception_times.append(p_ms)

    # 3. End-to-end Windows-Live Loop (20 runs)
    print(f"\n[3/3] Benchmarking End-to-End Windows-Live Loop (20 iterations)...")
    e2e_times = []
    xml_sample = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4624</EventID>
        <EventRecordID>{rec}</EventRecordID>
        <TimeCreated SystemTime="2026-10-04T12:00:00.000000Z"/>
        <Computer>CORP-WORKSTATION</Computer>
      </System>
      <EventData>
        <Data Name="TargetUserName">analyst_carol</Data>
        <Data Name="TargetDomainName">CORP</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">10.0.0.50</Data>
      </EventData>
    </Event>"""

    source = WindowsEventSource(channel="Security")
    stream = RealtimeStream({}, mode="windows")

    for e_i in range(20):
        t_e0 = time.perf_counter()
        raw_xml = xml_sample.format(rec=2000 + e_i)
        parsed = source._parse_xml(raw_xml)
        stream._process_event(parsed)
        latest_eios = stream.latest_eios()
        if latest_eios:
            out_e2e = run_deterministic_reasoning(latest_eios[-1], reason="DETERMINISTIC_BENCHMARK")
            stream.annotate_latest_event(2000 + e_i, out_e2e)
        e2e_ms = (time.perf_counter() - t_e0) * 1000.0
        e2e_times.append(e2e_ms)

    # Compute Statistics
    llm_runs = [r for r in reasoning_records if r["reasoning_mode"] == "AI_AGENT"]
    fallback_runs = [r for r in reasoning_records if r["reasoning_mode"] != "AI_AGENT"]

    llm_nce = compute_stats([r["nce_ms"] for r in llm_runs])
    llm_sse = compute_stats([r["sse_ms"] for r in llm_runs])
    llm_rsem = compute_stats([r["rsem_ms"] for r in llm_runs])
    llm_total = compute_stats([r["total_ms"] for r in llm_runs])

    fb_nce = compute_stats([r["nce_ms"] for r in fallback_runs])
    fb_sse = compute_stats([r["sse_ms"] for r in fallback_runs])
    fb_rsem = compute_stats([r["rsem_ms"] for r in fallback_runs])
    fb_total = compute_stats([r["total_ms"] for r in fallback_runs])

    p_stats = compute_stats(perception_times)
    e2e_stats = compute_stats(e2e_times)

    # Print Summary Table
    print("\n" + "=" * 80)
    print("   BENCHMARK LATENCY REPORT (ms)")
    print("=" * 80)
    print(f" LLM Runs Answered: {len(llm_runs)}/{runs} | Fallback Runs: {len(fallback_runs)}/{runs}")
    print("-" * 80)
    print(f"{'Category / Stage':<22}{'Mean':>9}{'Std':>9}{'Median':>9}{'P95':>9}{'Min':>9}{'Max':>9}")
    print("-" * 80)
    print("--- Fallback Runs ---")
    for name, s in [("NCE (Offline)", fb_nce), ("SSE (Offline)", fb_sse), ("RSEM (Offline)", fb_rsem), ("Total Reasoning", fb_total)]:
        print(f"{name:<22}{s['mean']:>9.2f}{s['std']:>9.2f}{s['median']:>9.2f}{s['p95']:>9.2f}{s['min']:>9.2f}{s['max']:>9.2f}")

    if llm_runs:
        print("--- LLM-Answered Runs ---")
        for name, s in [("NCE (LLM)", llm_nce), ("SSE (LLM)", llm_sse), ("RSEM (LLM)", llm_rsem), ("Total Reasoning", llm_total)]:
            print(f"{name:<22}{s['mean']:>9.2f}{s['std']:>9.2f}{s['median']:>9.2f}{s['p95']:>9.2f}{s['min']:>9.2f}{s['max']:>9.2f}")
    else:
        print("--- LLM-Answered Runs: 0 (API rate limited / offline fallback active) ---")

    print("--- Perception & End-to-End ---")
    print(f"{'Perception Stage':<22}{p_stats['mean']:>9.2f}{p_stats['std']:>9.2f}{p_stats['median']:>9.2f}{p_stats['p95']:>9.2f}{p_stats['min']:>9.2f}{p_stats['max']:>9.2f}")
    print(f"{'End-to-End Live Loop':<22}{e2e_stats['mean']:>9.2f}{e2e_stats['std']:>9.2f}{e2e_stats['median']:>9.2f}{e2e_stats['p95']:>9.2f}{e2e_stats['min']:>9.2f}{e2e_stats['max']:>9.2f}")
    print("=" * 80)

    # Save to CSV
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    out_paths = [os.path.join(ROOT, "benchmark_results.csv"), os.path.join(ROOT, "results", "benchmark_results.csv")]

    for out_p in out_paths:
        with open(out_p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["run", "stage", "reasoning_mode", "model_name", "error_text", "nce_ms", "sse_ms", "rsem_ms", "total_ms", "wall_ms", "flag"])
            for r in reasoning_records:
                w.writerow([r["run"], r["stage"], r["reasoning_mode"], r["model_name"], r["error_text"], r["nce_ms"], r["sse_ms"], r["rsem_ms"], r["total_ms"], r["wall_ms"], r["flag"]])
            # Append perception and e2e runs
            for idx, pt in enumerate(perception_times):
                w.writerow([idx + 1, "perception", "DETERMINISTIC", "PerceptionPipeline", "", "", "", "", round(pt, 3), round(pt, 3), ""])
            for idx, et in enumerate(e2e_times):
                w.writerow([idx + 1, "end_to_end_windows_live", "LIVE_PIPELINE", "WindowsCollector+Stream+Reasoning", "", "", "", "", round(et, 3), round(et, 3), ""])

    print(f"[+] Saved benchmark results to benchmark_results.csv and results/benchmark_results.csv\n")


if __name__ == "__main__":
    main()
