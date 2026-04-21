# High-Performance Network Telemetry & GRC Risk Engine

A C++20 service that captures traffic with libpcap, detects suspicious flow
behaviour with configurable rules, maps findings to NIST CSF and ISO 27001
controls, and produces consulting-style risk deliverables (JSON, CSV, Markdown).

This is a portfolio project. It is a real, buildable system with tests, a
benchmark harness, and deployment manifests. It is **not** a production IDS.
See the limitations section before drawing broader conclusions.

## Quick start (Linux)

```bash
# 1. prerequisites: cmake >= 3.20, g++ >= 11 or clang >= 14, libpcap-dev
sudo apt-get install -y build-essential cmake libpcap-dev

# 2. build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

# 3. run the unit tests
ctest --test-dir build --output-on-failure

# 4. run against the sample pcap
mkdir -p out
./build/ntg_engine configs/engine.json

# 5. watch metrics
curl -s http://127.0.0.1:9090/metrics
```

You need a `examples/sample.pcap` for the offline run, or switch `capture.interface`
in `configs/engine.json` to a live interface (requires `CAP_NET_RAW`).

## What's in the box

- **Capture**: libpcap live or offline, Ethernet/IPv4/TCP/UDP parsing with
  malformed-packet counting.
- **Pipeline**: bounded mutex+condvar queue, fixed-size worker pool,
  block-on-full backpressure, graceful shutdown.
- **Flow tracking**: 5-tuple table with idle-expiry sweeps and a hard memory
  bound (LRU eviction when the cap is hit).
- **Rules**: `PortScanRule`, `TrafficSpikeRule`, `SynDominanceRule`, each a
  class implementing `Rule`. Thresholds live in `configs/engine.json`.
- **Compliance**: `ComplianceMapper` reads `configs/compliance-mapping.json`
  and attaches NIST CSF + ISO 27001 references to every finding.
- **Risk register**: `RiskRegisterEngine` deduplicates findings into entries
  with severities, controls, evidence, and exports JSON / CSV / Markdown.
- **Vendor risk**: `VendorRiskEngine` scores a weighted questionnaire and
  produces due-diligence notes.
- **Client deliverable**: `ReportGenerator` emits a single Markdown report
  (executive summary, findings, register, vendor, recommendations, limitations).
- **Awareness (optional)**: `PhishingModule` ingests a CSV of simulated campaign
  results and emits an awareness risk score into the same register.
- **Metrics**: Prometheus text endpoint at `:9090/metrics`.
- **Deploy**: multi-stage Dockerfile (non-root, Debian slim), Kubernetes
  manifests (hostNetwork + NET_RAW), a parameterised Helm chart.
- **Benchmark**: Python harness (`scripts/benchmark.py`) + Scapy traffic
  generators (`scripts/generate_traffic.py`) + plotter.

## Repository layout

```
network-telemetry-grc-engine/
├── CMakeLists.txt              - top-level build
├── README.md
├── configs/                    - engine.json, compliance-mapping.json, vendor questionnaire, phishing CSV
├── include/telemetry/          - public headers (one per type)
├── src/                        - implementation (one per header)
├── tests/                      - GoogleTest unit tests, pulled via FetchContent
├── scripts/                    - traffic generator, benchmark harness, plotter
├── deploy/docker/              - multi-stage Dockerfile + .dockerignore
├── deploy/k8s/                 - ConfigMap, Deployment, Service
├── deploy/helm/                - Chart.yaml, values.yaml, templates
├── docs/                       - architecture, deployment, benchmarking
└── examples/                   - sample risk report, sample client deliverable
```

## Design decisions (condensed)

Full reasoning lives in `docs/architecture.md`. Short version:

1. **libpcap** over AF_PACKET/XDP: portable, well-documented, offline replay
   for tests comes free. XDP would be correct at 10Gbps+ but needs driver
   support we cannot assume.
2. **Mutex + condvar queue** over lock-free: contention is not the bottleneck
   at realistic rates, and shutdown semantics are trivial here.
3. **Fixed worker pool**: work is uniform per packet; work-stealing adds
   complexity without throughput.
4. **Block-on-full** backpressure: silently dropping means missing attacks;
   blocking makes pressure visible via the `ntg_queue_high_watermark` metric.
5. **Time-based sweep + hard cap** flow expiration: O(1) update path, bounded
   memory, LRU eviction at the cap protects against hostile sources.
6. **Thresholds** from JSON, not code. Each rule documents its FP/FN bias in
   the header file.
7. **Malformed packets** return `std::nullopt` from the parser; no throws in
   the hot path. Metric: `ntg_parse_failures_total`.
8. **Kubernetes** gives us scheduling, config, probes, and rolling updates.
   It does not give us packet visibility - we need `hostNetwork` plus
   `NET_RAW`/`NET_ADMIN`. State is per-pod; not HA out of the box.
9. **Scaling** beyond one pod needs external state (Redis for flows, Postgres
   for risk); single-process here by intent.
10. **Production gaps**: durable storage, TLS metadata via external feeds,
    a rule-authoring UI, SIEM forward, signed audit logs. None are implemented.

## Build, test, benchmark, deploy

Exact commands live in [docs/deployment.md](docs/deployment.md) and
[docs/benchmarking.md](docs/benchmarking.md).

### Build
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

### Test
```bash
ctest --test-dir build --output-on-failure
```

### Docker
```bash
docker build -f deploy/docker/Dockerfile -t ntg-engine:0.1.0 .
docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN --network=host \
  -v "$PWD/configs:/etc/ntg/configs:ro" -p 9090:9090 ntg-engine:0.1.0
```

### Kubernetes (raw manifests)
```bash
kubectl apply -f deploy/k8s/configmap.yaml
kubectl apply -f deploy/k8s/deployment.yaml
kubectl apply -f deploy/k8s/service.yaml
```

### Helm
```bash
helm install ntg ./deploy/helm \
  --set image.repository=ghcr.io/example/ntg-engine \
  --set image.tag=0.1.0
```

### Benchmark (run on Linux)
```bash
# terminal 1
./build/ntg_engine configs/engine.json

# terminal 2
sudo ./scripts/generate_traffic.py --profile burst --iface lo --pps 500 --duration 30

# terminal 3
./scripts/benchmark.py --pid "$(pgrep -f ntg_engine)" \
  --metrics-url http://127.0.0.1:9090 --duration 30 \
  --output bench_results/bench.csv
./scripts/plot_results.py --input bench_results/bench.csv \
  --output bench_results/bench.png
```

## Validation checklist

| Implemented | Honest limitation |
|---|---|
| libpcap capture (live + offline) | IPv6 not parsed; the L3 demux rejects non-IPv4. |
| Ethernet / IPv4 / TCP / UDP parse with malformed-packet counter | GRE/MPLS/any encapsulation other than 802.1Q VLAN stacking is not handled. |
| Bounded mutex+condvar queue with close-wakeup | No NUMA pinning; no batching (one packet per queue entry). |
| Fixed worker pool + graceful shutdown | Single `std::mutex` per rule limits horizontal scaling within the same process at very high rates. |
| 5-tuple flow table with idle sweep + LRU eviction | O(N) oldest-flow eviction; fine when the cap is rare, not a steady state. |
| PortScan, TrafficSpike, SYN dominance rules with config-driven thresholds | Slow-scan (one port per minute) is by design out of scope; requires a second long-window rule. |
| Compliance mapping from JSON | Controls are rule-keyed only; no per-subject or per-environment overrides. |
| Risk register JSON / CSV / Markdown | Dedup key is `(rule_id, subject)`; two unrelated campaigns against the same IP collapse. |
| Vendor risk engine with weighted scoring + notes | Scoring is linear; ignores compensating controls. |
| Phishing awareness CSV ingestion | Heuristic composite score; not a validated psychometric instrument. |
| Prometheus text metrics endpoint | Single-threaded HTTP server; fine for scrape cadence, not for high-frequency polling. |
| Multi-stage Dockerfile, non-root | Needs NET_RAW/NET_ADMIN at runtime; documented, not removed. |
| K8s Deployment + ConfigMap + Service, Helm chart | hostNetwork required for capture; emptyDir loses register on pod restart. |
| Python benchmark harness with CSV + plot | **Does not invent numbers**. The results table in `docs/benchmarking.md` is intentionally empty; run the harness to fill it. |
| Unit tests for every non-trivial module (GoogleTest, 40+ cases) | No full integration test that drives a live pcap through `main()`; that belongs in CI with a replay test pcap. |

## Contributing

This is a portfolio demonstration. PRs welcome but out of scope for the author.

## License

Not specified. Treat as all-rights-reserved until a LICENSE file is added.
