# Risk Register

Total entries: 3

| Risk ID | Finding | Severity | NIST CSF | ISO 27001 | Occurrences | First Seen | Last Seen |
|---|---|---|---|---|---:|---|---|
| RISK-port_scan.v1-10.0.0.9 | Port Scan from 10.0.0.9 | high | DE.CM-1, DE.AE-2, PR.AC-5 | A.8.16, A.8.20, A.5.7 | 2 | 2026-04-20T15:12:04Z | 2026-04-20T15:12:18Z |
| RISK-syn_dominance.v1-10.0.0.9 | SYN Dominance from 10.0.0.9 | high | DE.CM-1, PR.IP-12, RS.MI-1 | A.8.16, A.8.23, A.5.29 | 1 | 2026-04-20T15:12:22Z | 2026-04-20T15:12:22Z |
| RISK-traffic_spike.v1-10.1.0.5 | Traffic Spike from 10.1.0.5 | medium | DE.AE-1, DE.CM-1, RS.AN-1 | A.8.16, A.8.6, A.5.25 | 4 | 2026-04-20T15:11:41Z | 2026-04-20T15:12:09Z |

## Control Gaps and Remediation

### RISK-port_scan.v1-10.0.0.9 - Port Scan from 10.0.0.9

- **Severity**: high
- **Control gap**: Detected activity consistent with 'Port Scan' from subject 10.0.0.9; indicates a potential gap in detection/preventive controls covering anomalous network behaviour.
- **Recommended remediation**: Investigate source. If external, confirm perimeter firewall denies non-allowlisted destination ports and enable alerting on scan fingerprints at the edge. If internal, verify segmentation and host-based egress policy.
- **NIST CSF**: DE.CM-1, DE.AE-2, PR.AC-5
- **ISO 27001**: A.8.16, A.8.20, A.5.7
- **Evidence**: `{"unique_ports":300,"window_seconds":10,"threshold":50,"last_port":65000,"last_destination":"10.1.0.5"}`

### RISK-syn_dominance.v1-10.0.0.9 - SYN Dominance from 10.0.0.9

- **Severity**: high
- **Control gap**: Detected activity consistent with 'SYN Dominance' from subject 10.0.0.9; indicates a potential gap in detection/preventive controls covering anomalous network behaviour.
- **Recommended remediation**: Apply SYN-flood mitigation (SYN cookies, rate limit per source) at the nearest L4 device. Confirm upstream DDoS protection is in policy. Preserve evidence for IR.
- **NIST CSF**: DE.CM-1, PR.IP-12, RS.MI-1
- **ISO 27001**: A.8.16, A.8.23, A.5.29
- **Evidence**: `{"syn_count":4800,"syn_ack_count":12,"unack_ratio":0.9975,"ratio_threshold":0.8,"window_seconds":30,"min_syns":50}`

### RISK-traffic_spike.v1-10.1.0.5 - Traffic Spike from 10.1.0.5

- **Severity**: medium
- **Control gap**: Detected activity consistent with 'Traffic Spike' from subject 10.1.0.5; indicates a potential gap in detection/preventive controls covering anomalous network behaviour.
- **Recommended remediation**: Correlate spike with scheduled rollouts or legitimate traffic events. If unexplained, capture samples and compare against recent CVEs or exfiltration patterns; escalate per IR runbook.
- **NIST CSF**: DE.AE-1, DE.CM-1, RS.AN-1
- **ISO 27001**: A.8.16, A.8.6, A.5.25
- **Evidence**: `{"observed_pps":860.4,"baseline_pps":117.3,"k":5.0,"window_seconds":5,"min_baseline_pps":50.0}`
