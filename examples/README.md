# Examples

This directory holds illustrative outputs, not live artefacts. They are
checked in so a reviewer can see the shape of what the engine produces without
having to build and run it.

- `risk-report.md` - representative output from `RiskRegisterEngine::export_markdown`.
- `client-deliverable.md` - representative output from `ReportGenerator::write_markdown`.

To regenerate these from a real run:

```bash
./build/ntg_engine configs/engine.json
# outputs land in out/ per configs/engine.json
```

The engine also expects a `sample.pcap` here if you set
`capture.pcap_file = "examples/sample.pcap"` in the config. Capture one with
`tcpdump -i any -w examples/sample.pcap -c 10000` or generate synthetic traffic
and write it with scapy's `wrpcap`. We do not check in a pcap to avoid shipping
a binary blob whose provenance we cannot describe.
