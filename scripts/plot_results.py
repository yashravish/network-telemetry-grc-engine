#!/usr/bin/env python3
"""
plot_results.py - renders a 2-panel PNG from benchmark.py output.

Top panel: pps and alerts/sec versus time.
Bottom panel: queue depth and RSS versus time.

Usage:
  ./plot_results.py --input bench_results/bench.csv --output bench_results/bench.png
"""
import argparse
import csv

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    t, pps, alerts, qd, rss = [], [], [], [], []
    with open(args.input) as f:
        r = csv.DictReader(f)
        for row in r:
            t.append(float(row["t_seconds"]))
            pps.append(float(row["pps"]))
            alerts.append(float(row["alerts_delta"]))
            qd.append(float(row["queue_depth"]))
            rss.append(float(row["rss_mb"]))

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 7), sharex=True)
    ax1.plot(t, pps, label="packets/sec")
    ax1.plot(t, alerts, label="alerts/sec (delta)", linestyle="--")
    ax1.set_ylabel("rate")
    ax1.legend()
    ax1.grid(True, linestyle=":", alpha=0.5)

    ax2.plot(t, qd, label="queue depth", color="tab:orange")
    ax2.plot(t, rss, label="RSS MB", color="tab:green", linestyle="--")
    ax2.set_xlabel("seconds")
    ax2.set_ylabel("count / MB")
    ax2.legend()
    ax2.grid(True, linestyle=":", alpha=0.5)

    fig.suptitle("ntg_engine benchmark")
    fig.tight_layout()
    fig.savefig(args.output, dpi=120)
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
