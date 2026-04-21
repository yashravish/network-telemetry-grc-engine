// Config.h - top-level configuration loaded from JSON. Thresholds live here, not
// in source; this is required so rule tuning does not require a rebuild.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ntg {

struct PortScanConfig {
    std::size_t unique_dst_ports_threshold = 100;
    std::uint32_t window_seconds = 10;
};

struct TrafficSpikeConfig {
    // EWMA-based: if observed_pps > k * ewma_pps AND ewma_pps > min_baseline, alert.
    double k = 5.0;
    double ewma_alpha = 0.2;       // smoothing factor
    double min_baseline_pps = 50.0; // do not alert on empty baselines
    std::uint32_t window_seconds = 5;
};

struct SynDominanceConfig {
    // SYN-without-ACK ratio threshold, evaluated once the source has produced at
    // least min_syns SYN packets in window_seconds.
    double ratio_threshold = 0.8;
    std::size_t min_syns = 50;
    std::uint32_t window_seconds = 30;
};

struct FlowTableConfig {
    std::size_t max_flows = 200000;
    std::uint32_t idle_expiry_seconds = 120;
    std::uint32_t sweep_interval_seconds = 5;
};

struct PipelineConfig {
    std::size_t queue_capacity = 8192;
    std::size_t worker_threads = 4; // runtime override via CLI
};

struct CaptureConfig {
    std::string interface;                 // e.g. "eth0"; empty if using pcap_file
    std::string pcap_file;                 // optional offline replay
    std::string bpf_filter;                // optional, e.g. "ip"
    int snaplen = 262144;
    int timeout_ms = 100;
    bool promiscuous = true;
};

struct OutputConfig {
    std::string alerts_path;         // JSON-lines, "-" for stdout
    std::string risk_register_json;  // final snapshot on shutdown
    std::string risk_register_csv;
    std::string risk_register_md;
    std::string client_report_md;
};

struct MetricsConfig {
    std::string bind_address = "0.0.0.0";
    std::uint16_t port = 9090;
    bool enabled = true;
};

struct VendorConfig {
    std::string questionnaire_path;  // optional
    std::string output_path;         // optional
};

struct PhishingConfig {
    std::string campaign_csv;        // optional
};

struct AppConfig {
    CaptureConfig capture;
    PipelineConfig pipeline;
    FlowTableConfig flow_table;
    PortScanConfig port_scan;
    TrafficSpikeConfig traffic_spike;
    SynDominanceConfig syn_dominance;
    OutputConfig output;
    MetricsConfig metrics;
    VendorConfig vendor;
    PhishingConfig phishing;
    std::string compliance_mapping_path;
    std::string log_level = "info";
};

// Parses the JSON at `path`; throws std::runtime_error on structural problems so
// the operator sees the failure immediately instead of running with defaults.
AppConfig load_config(const std::string& path);

} // namespace ntg
