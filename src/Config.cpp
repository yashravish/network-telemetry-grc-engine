#include "telemetry/Config.h"

#include <fstream>
#include <nlohmann/json.hpp>
#include <stdexcept>

namespace ntg {

namespace {
template <typename T>
T get_or(const nlohmann::json& j, const char* key, T def) {
    if (!j.contains(key)) return def;
    return j.at(key).get<T>();
}
} // namespace

AppConfig load_config(const std::string& path) {
    std::ifstream in(path);
    if (!in.good()) {
        throw std::runtime_error("cannot open config: " + path);
    }
    nlohmann::json j;
    try {
        in >> j;
    } catch (const std::exception& e) {
        throw std::runtime_error(std::string("config parse error: ") + e.what());
    }

    AppConfig c;

    if (j.contains("capture")) {
        const auto& cj = j["capture"];
        c.capture.interface   = get_or<std::string>(cj, "interface", "");
        c.capture.pcap_file   = get_or<std::string>(cj, "pcap_file", "");
        c.capture.bpf_filter  = get_or<std::string>(cj, "bpf_filter", "");
        c.capture.snaplen     = get_or<int>(cj, "snaplen", 262144);
        c.capture.timeout_ms  = get_or<int>(cj, "timeout_ms", 100);
        c.capture.promiscuous = get_or<bool>(cj, "promiscuous", true);
    }

    if (j.contains("pipeline")) {
        const auto& pj = j["pipeline"];
        c.pipeline.queue_capacity = get_or<std::size_t>(pj, "queue_capacity", 8192);
        c.pipeline.worker_threads = get_or<std::size_t>(pj, "worker_threads", 4);
    }

    if (j.contains("flow_table")) {
        const auto& fj = j["flow_table"];
        c.flow_table.max_flows              = get_or<std::size_t>(fj, "max_flows", 200000);
        c.flow_table.idle_expiry_seconds    = get_or<std::uint32_t>(fj, "idle_expiry_seconds", 120);
        c.flow_table.sweep_interval_seconds = get_or<std::uint32_t>(fj, "sweep_interval_seconds", 5);
    }

    if (j.contains("rules")) {
        const auto& rj = j["rules"];
        if (rj.contains("port_scan")) {
            const auto& ps = rj["port_scan"];
            c.port_scan.unique_dst_ports_threshold =
                get_or<std::size_t>(ps, "unique_dst_ports_threshold", 100);
            c.port_scan.window_seconds = get_or<std::uint32_t>(ps, "window_seconds", 10);
        }
        if (rj.contains("traffic_spike")) {
            const auto& ts = rj["traffic_spike"];
            c.traffic_spike.k               = get_or<double>(ts, "k", 5.0);
            c.traffic_spike.ewma_alpha      = get_or<double>(ts, "ewma_alpha", 0.2);
            c.traffic_spike.min_baseline_pps = get_or<double>(ts, "min_baseline_pps", 50.0);
            c.traffic_spike.window_seconds  = get_or<std::uint32_t>(ts, "window_seconds", 5);
        }
        if (rj.contains("syn_dominance")) {
            const auto& sd = rj["syn_dominance"];
            c.syn_dominance.ratio_threshold = get_or<double>(sd, "ratio_threshold", 0.8);
            c.syn_dominance.min_syns        = get_or<std::size_t>(sd, "min_syns", 50);
            c.syn_dominance.window_seconds  = get_or<std::uint32_t>(sd, "window_seconds", 30);
        }
    }

    if (j.contains("output")) {
        const auto& oj = j["output"];
        c.output.alerts_path        = get_or<std::string>(oj, "alerts_path", "-");
        c.output.risk_register_json = get_or<std::string>(oj, "risk_register_json", "risk_register.json");
        c.output.risk_register_csv  = get_or<std::string>(oj, "risk_register_csv",  "risk_register.csv");
        c.output.risk_register_md   = get_or<std::string>(oj, "risk_register_md",   "risk_register.md");
        c.output.client_report_md   = get_or<std::string>(oj, "client_report_md",   "client_report.md");
    }

    if (j.contains("metrics")) {
        const auto& mj = j["metrics"];
        c.metrics.bind_address = get_or<std::string>(mj, "bind_address", "0.0.0.0");
        c.metrics.port         = static_cast<std::uint16_t>(get_or<int>(mj, "port", 9090));
        c.metrics.enabled      = get_or<bool>(mj, "enabled", true);
    }

    if (j.contains("vendor")) {
        const auto& vj = j["vendor"];
        c.vendor.questionnaire_path = get_or<std::string>(vj, "questionnaire_path", "");
        c.vendor.output_path        = get_or<std::string>(vj, "output_path", "");
    }

    if (j.contains("phishing")) {
        const auto& pj = j["phishing"];
        c.phishing.campaign_csv = get_or<std::string>(pj, "campaign_csv", "");
    }

    c.compliance_mapping_path = get_or<std::string>(j, "compliance_mapping_path", "");
    c.log_level               = get_or<std::string>(j, "log_level", "info");

    if (c.capture.interface.empty() && c.capture.pcap_file.empty()) {
        throw std::runtime_error("config: either capture.interface or capture.pcap_file must be set");
    }
    if (c.compliance_mapping_path.empty()) {
        throw std::runtime_error("config: compliance_mapping_path is required");
    }
    return c;
}

} // namespace ntg
