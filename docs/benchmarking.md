# Benchmarking

This project ships a harness and a method. It does **not** ship numbers. The
results table below is intentionally empty; fill it in by running the harness
on your hardware. Reporting someone else's numbers as your own is the
fastest way to be caught in an interview.

## What gets measured

| Metric | Source | Meaning |
|---|---|---|
| `pps` | `/metrics` delta / interval | Packets ingested (captured + parsed) per second |
| `alerts_delta` | `/metrics` delta | Alerts emitted in the last interval |
| `queue_depth` | `/metrics` gauge | Current bounded-queue depth |
| `cpu_percent` | psutil | Per-process CPU, averaged across the interval |
| `rss_mb` | psutil | Resident set size of the engine process |
| End-to-end latency | alert `observed_at` vs packet timestamp | Inspected offline by correlating alerts.jsonl with pcap |

## Exact commands

Prerequisites: build the engine, and install Python deps.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r scripts/requirements.txt
```

### Scenario A: baseline + spike with a replay pcap

```bash
# Terminal 1 - start the engine against a pcap
./build/ntg_engine configs/engine.json

# Terminal 2 - launch benchmark scraper
./scripts/benchmark.py \
    --pid "$(pgrep -f ntg_engine)" \
    --metrics-url http://127.0.0.1:9090 \
    --duration 30 \
    --interval 1 \
    --output bench_results/a_baseline.csv

./scripts/plot_results.py \
    --input  bench_results/a_baseline.csv \
    --output bench_results/a_baseline.png
```

### Scenario B: live + burst + port scan

```bash
# Terminal 1 - capture live
sudo ./build/ntg_engine configs/engine.json    # capture.interface = lo

# Terminal 2 - bench scraper
./scripts/benchmark.py --pid "$(pgrep -f ntg_engine)" \
    --metrics-url http://127.0.0.1:9090 --duration 60 \
    --output bench_results/b_live.csv

# Terminal 3 - emit a burst then a scan
sudo ./scripts/generate_traffic.py --profile burst --iface lo \
    --pps 1000 --duration 20
sudo ./scripts/generate_traffic.py --profile portscan --iface lo \
    --ports 300 --delay-ms 1 \
    --src 10.0.0.9 --dst 10.1.0.5

./scripts/plot_results.py --input bench_results/b_live.csv \
    --output bench_results/b_live.png
```

### Scenario C: SYN flood

```bash
# Terminal 1 - engine as above
# Terminal 2 - bench
./scripts/benchmark.py --pid "$(pgrep -f ntg_engine)" \
    --metrics-url http://127.0.0.1:9090 --duration 30 \
    --output bench_results/c_synflood.csv
# Terminal 3
sudo ./scripts/generate_traffic.py --profile synflood --iface lo \
    --src 10.0.0.9 --dst 10.1.0.5 --count 50000
```

## Reference environment (record yours here)

```
Host:          [fill in]
Kernel:        [fill in, e.g. 6.5.0-45-generic]
CPU:           [fill in, e.g. AMD Ryzen 7 7700X, 8c/16t]
RAM:           [fill in]
NIC:           [fill in, e.g. loopback for synthetic, Intel I225-V for live]
Engine build:  Release, -O2 default, worker_threads=4
```

## Results

The table is left blank. Fill it in after running the harness; append your
hardware line above every run.

| Scenario | PPS sustained | Alerts/sec (peak) | CPU % | RSS MB | Queue HWM | Notes |
|---|---:|---:|---:|---:|---:|---|
| A. baseline (pcap) | | | | | | |
| B. live + burst + scan | | | | | | |
| C. SYN flood | | | | | | |

## Interpreting the numbers

- **Sustained PPS** above what the queue can drain means the capture thread
  is blocking - visible as a rising `queue_high_watermark` without a rising
  `queue_depth` in steady state.
- **Alerts/sec** should track expectation for the scenario: baseline should
  produce near-zero alerts; burst should produce a small number of
  `traffic_spike` findings; port scan should produce one or two
  `port_scan` findings (due to cooldown); SYN flood should produce one or two
  `syn_dominance` findings.
- **CPU** dominated by parsing at high PPS; by rule mutexes at high rule
  concurrency. Profile with `perf record` to confirm.
- **RSS** bounded by `FlowTableConfig::max_flows`. If RSS grows unboundedly,
  either the cap is too high for your RAM budget or you have a bug - file an
  issue.
