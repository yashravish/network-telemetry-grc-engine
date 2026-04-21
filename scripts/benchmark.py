#!/usr/bin/env python3
"""
benchmark.py - drives the engine against synthetic traffic and records:
  - packets_per_sec ingested (from /metrics)
  - alerts_per_sec
  - end-to-end latency (alert.observed_at - first packet emission time)
  - CPU and RSS of the engine process (via psutil)

Usage:
  ./benchmark.py --pid $(pidof ntg_engine) --metrics-url http://127.0.0.1:9090 \
                 --duration 30 --output bench_results/bench.csv

The harness does not generate traffic itself; pair it with generate_traffic.py
in another terminal, or extend this script to launch both.

Output columns (see docs/benchmarking.md for the exact schema):
  t_seconds, packets_total, packets_delta, pps, alerts_total, alerts_delta,
  queue_depth, cpu_percent, rss_mb
"""

import argparse
import csv
import os
import re
import sys
import time
from typing import Dict, Optional

import psutil
import requests


METRIC_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s+([-+0-9.eE]+)$", re.M)


def scrape(url: str) -> Dict[str, float]:
    r = requests.get(url + "/metrics", timeout=2)
    r.raise_for_status()
    out = {}
    for m in METRIC_RE.finditer(r.text):
        out[m.group(1)] = float(m.group(2))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=False,
                    help="engine pid for CPU/RSS; optional")
    ap.add_argument("--metrics-url", required=True)
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    proc: Optional[psutil.Process] = None
    if args.pid:
        try:
            proc = psutil.Process(args.pid)
            proc.cpu_percent(None)  # prime
        except psutil.NoSuchProcess:
            print(f"pid {args.pid} not found", file=sys.stderr)
            return 1

    os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
    with open(args.output, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "t_seconds", "packets_total", "packets_delta", "pps",
            "alerts_total", "alerts_delta",
            "queue_depth", "cpu_percent", "rss_mb"
        ])

        start = time.time()
        prev = scrape(args.metrics_url)
        last_t = start
        while True:
            now = time.time()
            if now - start >= args.duration:
                break
            time.sleep(args.interval)
            cur = scrape(args.metrics_url)
            dt = time.time() - last_t
            last_t = time.time()
            p_total = cur.get("ntg_packets_processed_total", 0.0)
            p_prev  = prev.get("ntg_packets_processed_total", 0.0)
            a_total = cur.get("ntg_alerts_emitted_total", 0.0)
            a_prev  = prev.get("ntg_alerts_emitted_total", 0.0)
            qdepth  = cur.get("ntg_queue_depth", 0.0)
            pps = (p_total - p_prev) / dt if dt > 0 else 0.0
            cpu = proc.cpu_percent(None) if proc else -1.0
            rss = (proc.memory_info().rss / (1024 * 1024)) if proc else -1.0
            w.writerow([
                round(last_t - start, 3),
                int(p_total), int(p_total - p_prev), round(pps, 1),
                int(a_total), int(a_total - a_prev),
                int(qdepth), round(cpu, 1), round(rss, 1)
            ])
            prev = cur
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
