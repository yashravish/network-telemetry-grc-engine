# Network Telemetry & GRC Assessment - Example Engagement

- **Environment**: captured on lab-1, Ubuntu 22.04, NIC eth0 (loopback synthetic), worker_threads=4
- **Run window**: 2026-04-20T15:11:30Z to 2026-04-20T15:13:00Z

## Executive Summary

This engagement exercised the telemetry pipeline against the listed environment
and produced 3 distinct risk register entries (2 high/critical, 1 medium, 0
low/info). A vendor risk assessment for **Acme SaaS Inc.** was also performed
and scored 0.675 (moderate). Phishing awareness input produced a composite
awareness risk score of 0.32 across 10 recipients (4 clickers). Findings map
to NIST CSF v2.0 and ISO/IEC 27001:2022 Annex A controls; recommended
remediations are listed per entry.

## Findings Summary

| Severity | Count |
|---|---:|
| High / Critical | 2 |
| Medium          | 1 |
| Low / Info      | 0 |

## Risk Register

(See [examples/risk-report.md](risk-report.md) for the full register; the
headline table from that register is reproduced inline in a real report.)

| Risk ID | Finding | Severity | NIST CSF | ISO 27001 |
|---|---|---|---|---|
| RISK-port_scan.v1-10.0.0.9 | Port Scan from 10.0.0.9 | high | DE.CM-1, DE.AE-2, PR.AC-5 | A.8.16, A.8.20, A.5.7 |
| RISK-syn_dominance.v1-10.0.0.9 | SYN Dominance from 10.0.0.9 | high | DE.CM-1, PR.IP-12, RS.MI-1 | A.8.16, A.8.23, A.5.29 |
| RISK-traffic_spike.v1-10.1.0.5 | Traffic Spike from 10.1.0.5 | medium | DE.AE-1, DE.CM-1, RS.AN-1 | A.8.16, A.8.6, A.5.25 |

## Vendor Risk Assessment: Acme SaaS Inc.

- **Overall score**: 0.675 (0.0 worst - 1.0 best)
- **Risk tier**: moderate

| Control | Answer | Weight | Contribution | Note |
|---|---|---:|---:|---|
| mfa | yes | 0.20 | 0.20 | MFA enforced for all employees; customer-admin MFA optional. |
| encryption_at_rest | partial | 0.15 | 0.075 | Production DB encrypted; object storage at-rest encryption not confirmed. |
| ir_plan | yes | 0.15 | 0.15 | |
| logging | yes | 0.15 | 0.15 | |
| backup_recovery | partial | 0.15 | 0.075 | Restoration exercise performed annually; RTO/RPO not documented. |
| access_review_cadence | no | 0.10 | 0.00 | No documented quarterly access review. |
| vulnerability_management | partial | 0.10 | 0.05 | Monthly external scan; patch SLA not enforced. |

### Due-Diligence Follow-Ups

- Follow up on 'encryption_at_rest': answer was 'partial' (weight 0.15). Vendor note: Production DB encrypted; backups encrypted in transit but object storage at-rest encryption not confirmed.
- Follow up on 'backup_recovery': answer was 'partial' (weight 0.15). Vendor note: Backups exist; restoration exercise performed annually, RTO/RPO not documented.
- Follow up on 'access_review_cadence': answer was 'no' (weight 0.10). Vendor note: No documented quarterly access review; access is reviewed ad hoc.
- Follow up on 'vulnerability_management': answer was 'partial' (weight 0.10). Vendor note: Monthly external scan; patch SLA not enforced.

## Phishing Awareness

- Recipients: 10
- Clicks: 4 (40%)
- Repeat clickers: 2 (20%)
- Reported: 3 (30%)
- Composite awareness risk score: 0.32 (medium)

## Prioritised Remediation Recommendations

1. **Port Scan from 10.0.0.9** (RISK-port_scan.v1-10.0.0.9): Investigate source. If external, confirm perimeter firewall denies non-allowlisted destination ports and enable alerting on scan fingerprints at the edge. If internal, verify segmentation and host-based egress policy.
2. **SYN Dominance from 10.0.0.9** (RISK-syn_dominance.v1-10.0.0.9): Apply SYN-flood mitigation (SYN cookies, rate limit per source) at the nearest L4 device. Confirm upstream DDoS protection is in policy. Preserve evidence for IR.
3. Address vendor due-diligence follow-ups above within 30 days of engagement report delivery.
4. Target phishing repeat clickers with just-in-time training and revisit the campaign in 60 days.

## Limitations

- Detections reflect the traffic observed during the run window only. Longer
  observation windows are required for baselining and slow-scan detection.
- Findings are based on libpcap-captured, unencrypted layer-3/4 metadata.
  Encrypted payload content is not inspected.
- Control mappings are as configured in `configs/compliance-mapping.json`.
  A compliance team should validate them against the target framework revision.
- Vendor scoring is linear across weighted controls; it does not model
  compensating controls or supply-chain dependencies.
- Awareness score is a heuristic composite, not a validated psychometric
  instrument.
