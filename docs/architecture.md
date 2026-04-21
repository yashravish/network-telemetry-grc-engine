# Architecture

## Pipeline

```
                 ┌────────────────────┐
                 │    libpcap handle  │
                 │ (live iface / pcap │
                 │     replay)        │
                 └──────────┬─────────┘
                            │ raw Ethernet frames
                            ▼
                 ┌────────────────────┐
                 │   PacketParser     │  parse failures ──► metric
                 │ (Eth / 802.1Q /    │
                 │  IPv4 / TCP / UDP) │
                 └──────────┬─────────┘
                            │ Packet
                            ▼
                 ┌────────────────────┐
                 │  BoundedQueue<T>   │◄── high_watermark ──► metric
                 │  (mutex + condvar) │
                 └──────────┬─────────┘
                            │
                 ┌──────────┼──────────┐
                 ▼          ▼          ▼
            ┌────────┐ ┌────────┐ ┌────────┐
            │ worker │ │ worker │ │ worker │   (fixed pool)
            └──┬──┬──┘ └──┬──┬──┘ └──┬──┬──┘
               │  │       │  │       │  │
               │  └─ update FlowTable (idle sweep thread evicts)
               │
               ▼
     ┌───────────────────────┐
     │  Rule::on_packet()    │  PortScan, TrafficSpike, SYN dominance
     └─────────┬─────────────┘
               │ Finding (evidence, severity, subject)
               ▼
     ┌───────────────────────┐
     │  ComplianceMapper     │ attach NIST CSF + ISO 27001 refs
     └─────────┬─────────────┘
               ▼
     ┌───────────────────────┐     ┌──────────────────────┐
     │ RiskRegisterEngine    │────►│ JSON / CSV / Markdown│
     │  (dedup by rule+subj) │     └──────────────────────┘
     └─────────┬─────────────┘
               ▼
     ┌───────────────────────┐     ┌──────────────────────┐
     │ ReportGenerator       │────►│ client_report.md     │
     │ (+ VendorRiskEngine,  │     └──────────────────────┘
     │   PhishingModule)     │
     └───────────────────────┘

     Parallel path: MetricsServer (HTTP on :9090) reads live counters.
```

## Threading model

- 1 capture thread (libpcap's `pcap_loop`), bound to the producer role.
- N worker threads (configurable; default 4) drain the queue, update the flow
  table, run every rule, enrich via `ComplianceMapper`, emit to the alert sink,
  and ingest into the risk register.
- 1 sweeper thread evicts idle flows on a timer.
- 1 metrics HTTP thread serves `/metrics` via `poll(2)` + blocking send.

All shared state is guarded by `std::mutex`. Concurrency is correctness-first;
the benchmark harness is where we find out whether we need to move to sharded
state or a lock-free ring.

## Ten design decisions in detail

### 1. libpcap vs AF_PACKET vs XDP

**Pick: libpcap.** Offline pcap replay through the same code path is the single
most valuable property for this project - tests and benchmarks become trivial,
and a field engineer can hand us a capture and we can reproduce detections. The
tradeoff is throughput ceiling: AF_PACKET with `PACKET_FANOUT` and `TPACKET_V3`
roughly doubles what libpcap gives you, and XDP gets you to line rate with
proper driver support. Neither is a fit for a portable portfolio service where
operator skill and kernel/driver assumptions vary; both are the correct next
step when a real deployment hits the libpcap ceiling.

### 2. Bounded mutex queue vs lock-free MPMC

**Pick: `std::mutex` + `std::condition_variable`.** A bounded MPMC ring in C++
is achievable (Vyukov, moodycamel, rigtorp) but the correctness argument is
subtle - memory ordering, ABA, shutdown wake-ups all need careful thought. At
the rates we realistically handle (tens of thousands of packets per second per
worker) the queue is not the hot spot; the parser and rule mutexes are. The
interface is narrow enough that the swap is a one-afternoon job if a benchmark
ever says the queue is the bottleneck.

### 3. Thread-count model

**Pick: fixed-size pool sized by config.** Work per packet is fairly uniform -
parse cost is constant, rule evaluation is at most a few `unordered_map` ops.
A work-stealing pool adds scheduling cost without a win on uniform work; a
one-per-core model wastes cores during idle periods and doesn't help burst
absorption. Fixed size, configurable, documented; operators tune it.

### 4. Backpressure policy

**Pick: block the producer on a full queue.** We captured the packet; refusing
to look at it is worse than slowing the capture thread. libpcap's own ring
buffer gives us a second tier of absorption. When the queue high-watermark
approaches capacity, the operator sees it in `ntg_queue_high_watermark` and
scales workers or splits capture. Dropping is a policy we refuse to bury: it
is the mode that quietly misses attacks.

### 5. Flow-table expiration and memory bound

**Policy.** `FlowTableConfig::idle_expiry_seconds` sets the idle timeout;
`sweep_interval_seconds` sets how often a background thread walks the table.
`max_flows` is the hard cap; when reached we evict the oldest-seen flow on
each new insert. Memory is bounded at `max_flows * sizeof(FlowState)` plus
hash-map overhead. The O(N) eviction is tolerable because it only fires at the
cap, which is a configuration problem in steady state, not a hot-path problem.

### 6. Threshold tuning and failure modes

Each rule's header documents its FP/FN bias. In short:

- **PortScan** (header + threshold): FP on busy multi-service probes, FN on
  slow scans. Mitigations: tune `unique_dst_ports_threshold` and
  `window_seconds`; add a second rule with a long window and a low threshold
  for slow-scan detection.
- **TrafficSpike** (EWMA + k-sigma): FP during warm-up and legitimate traffic
  ramps; `min_baseline_pps` suppresses warm-up noise. Tune `k` upward to reduce
  sensitivity; downward to catch softer spikes.
- **SYN dominance**: requires `min_syns` before evaluating, so a single
  unacknowledged probe never triggers. FP on legitimate connect-heavy workloads
  with asymmetric routing where SYN-ACKs go another path; document and tune.

### 7. Malformed packet handling

The parser returns `std::optional<Packet>` and never throws. Callers increment
`ntg_parse_failures_total` and drop the packet. The capture thread logs no
per-packet failure; operators see the counter and react. Hot-path throws would
cost us orders of magnitude on adversarial traffic; this is a hard rule.

### 8. What Kubernetes gives you (and doesn't)

**Gives:** scheduling, health probes, ConfigMap-driven tuning, rolling image
updates, a Service for Prometheus scrape.

**Does not give without explicit work:**
- **Visibility into pod traffic** - a default pod sees only its own netns.
  We use `hostNetwork: true` plus `NET_RAW`/`NET_ADMIN` so libpcap sees the
  node. Alternative: DaemonSet sidecar sharing the target pod's netns;
  alternative: external SPAN/mirror.
- **Durable state** - `emptyDir` means the risk register disappears on pod
  restart. Mount a PVC or externalise.
- **HA** - a second replica capturing the same traffic would double-count.
  Capture is inherently a single-owner role per interface.

### 9. Local state vs externalised at scale

Flow table, rule windows, risk register, and metrics are all in-process. To
horizontally scale:

- **Flow table → Redis** (or Memcached). Hash on 5-tuple to distribute.
- **Risk register → Postgres** (structured rows) or object store + index.
- **Rule state** stays local if each capture node owns a disjoint traffic
  slice; becomes cluster state if you need global correlation.
- **Alerts** should already be tailed off-node (e.g. Fluent Bit → SIEM).

At that point you have a distributed system with all the attendant operational
surface. Which is why this project ships as one process.

### 10. What a real production version would add

- **Durable risk register**: Postgres with schema migrations and retention.
- **TLS-metadata visibility**: integration with JA3/JA4 via Zeek or endpoint
  agents; we do not inspect encrypted payload content.
- **Rule-authoring UI**: declarative rule DSL + versioning + staging.
- **SIEM forward**: syslog/CEF/OCSF alert shippers with back-pressure.
- **Audit logging**: signed, append-only record of config changes, detection
  deltas, and operator actions.
- **Authn/Z** on the metrics endpoint, mTLS between components, hardware
  time sync for cross-node correlation.
