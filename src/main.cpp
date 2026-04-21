// main.cpp - wires capture -> queue -> worker pool -> rules -> mapper -> sinks.
// Deliberately linear and readable: if you need to change how the pipeline
// behaves, this is the only file you should need to read.

#include "telemetry/BoundedQueue.h"
#include "telemetry/ComplianceMapper.h"
#include "telemetry/Config.h"
#include "telemetry/FlowTable.h"
#include "telemetry/Logger.h"
#include "telemetry/MetricsServer.h"
#include "telemetry/PcapCapture.h"
#include "telemetry/PhishingModule.h"
#include "telemetry/PortScanRule.h"
#include "telemetry/ReportGenerator.h"
#include "telemetry/RiskRegisterEngine.h"
#include "telemetry/SynDominanceRule.h"
#include "telemetry/TrafficSpikeRule.h"
#include "telemetry/VendorRiskEngine.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sstream>
#include <thread>
#include <vector>

namespace {
std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop.store(true); }
} // namespace

using namespace ntg;

static std::string iso8601_now(std::chrono::system_clock::time_point tp) {
    auto t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

static log::Level parse_level(const std::string& s) {
    if (s == "debug") return log::Level::Debug;
    if (s == "warn")  return log::Level::Warn;
    if (s == "error") return log::Level::Error;
    return log::Level::Info;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <config.json>\n";
        return 2;
    }

    AppConfig cfg;
    try {
        cfg = load_config(argv[1]);
    } catch (const std::exception& e) {
        std::cerr << "config error: " << e.what() << '\n';
        return 2;
    }
    log::set_level(parse_level(cfg.log_level));
    log::info("ntg_engine starting");

    std::signal(SIGINT,  on_signal);
    std::signal(SIGTERM, on_signal);

    ComplianceMapper mapper{cfg.compliance_mapping_path};

    std::vector<RulePtr> rules;
    rules.emplace_back(std::make_shared<PortScanRule>(cfg.port_scan));
    rules.emplace_back(std::make_shared<TrafficSpikeRule>(cfg.traffic_spike));
    rules.emplace_back(std::make_shared<SynDominanceRule>(cfg.syn_dominance));

    FlowTable flows{cfg.flow_table};
    RiskRegisterEngine risk;
    BoundedQueue<Packet> queue{cfg.pipeline.queue_capacity};
    CaptureStats cap_stats;

    std::atomic<std::uint64_t> alerts_emitted{0};
    std::atomic<std::uint64_t> worker_packets{0};

    // Alert sink: JSON-lines, one per line. stdout if path == "-".
    std::mutex sink_mu;
    std::ofstream alert_file;
    std::ostream* alert_out = &std::cout;
    if (cfg.output.alerts_path != "-" && !cfg.output.alerts_path.empty()) {
        alert_file.open(cfg.output.alerts_path, std::ios::app);
        if (!alert_file.good()) {
            log::error("cannot open alerts file: " + cfg.output.alerts_path);
            return 1;
        }
        alert_out = &alert_file;
    }

    auto emit_alert = [&](const Finding& f) {
        nlohmann::json j;
        j["rule_id"]                   = f.rule_id;
        j["rule_name"]                 = f.rule_name;
        j["severity"]                  = to_string(f.severity);
        j["observed_at"]               = iso8601_now(f.observed_at);
        j["subject"]                   = f.subject;
        j["summary"]                   = f.summary;
        j["evidence"]                  = f.evidence;
        j["nist_refs"]                 = f.nist_refs;
        j["iso_refs"]                  = f.iso_refs;
        j["recommended_remediation"]   = f.recommended_remediation;
        {
            std::lock_guard<std::mutex> lk(sink_mu);
            (*alert_out) << j.dump() << '\n';
            alert_out->flush();
        }
        alerts_emitted.fetch_add(1, std::memory_order_relaxed);
    };

    // Worker function: drain queue, run rules, map to controls, emit and log.
    auto worker = [&]() {
        for (;;) {
            auto pkt_opt = queue.pop();
            if (!pkt_opt) return;
            const Packet& p = *pkt_opt;
            worker_packets.fetch_add(1, std::memory_order_relaxed);

            FlowState fs = flows.update(p);
            for (auto& r : rules) {
                auto findings = r->on_packet(p, fs);
                for (auto& f : findings) {
                    mapper.enrich(f);
                    risk.ingest(f);
                    emit_alert(f);
                }
            }
        }
    };

    std::vector<std::thread> pool;
    pool.reserve(cfg.pipeline.worker_threads);
    for (std::size_t i = 0; i < cfg.pipeline.worker_threads; ++i) {
        pool.emplace_back(worker);
    }

    // Background sweeper for the flow table.
    std::thread sweeper([&]() {
        while (!g_stop.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(cfg.flow_table.sweep_interval_seconds));
            if (g_stop.load()) break;
            auto removed = flows.sweep(std::chrono::system_clock::now());
            if (removed > 0) {
                log::debug("flow sweeper evicted " + std::to_string(removed) + " flows");
            }
        }
    });

    MetricsServer metrics(cfg.metrics, [&]() {
        MetricsSnapshot s;
        s.packets_processed        = cap_stats.packets_captured.load();
        s.parse_failures           = cap_stats.parse_failures.load();
        s.queue_depth              = queue.size();
        s.queue_high_watermark     = queue.high_watermark();
        s.alerts_emitted           = alerts_emitted.load();
        s.risks_generated          = risk.size();
        s.flows_tracked            = flows.size();
        s.worker_packets_processed = worker_packets.load();
        return s;
    });
    metrics.start();

    auto run_start = std::chrono::system_clock::now();

    PcapCapture capture(cfg.capture, queue, cap_stats);
    try {
        capture.start();
    } catch (const std::exception& e) {
        log::error(std::string("capture failed: ") + e.what());
        queue.close();
        for (auto& t : pool) if (t.joinable()) t.join();
        metrics.stop();
        g_stop.store(true);
        if (sweeper.joinable()) sweeper.join();
        return 1;
    }

    // Main loop: sleep until SIGINT/SIGTERM or capture completes (EOF on pcap).
    while (!g_stop.load() && capture.running()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    log::info("shutting down");

    capture.stop();
    queue.close();
    for (auto& t : pool) if (t.joinable()) t.join();
    g_stop.store(true);
    if (sweeper.joinable()) sweeper.join();
    metrics.stop();

    // Optional phishing awareness ingestion.
    std::optional<AwarenessStats> awareness;
    if (!cfg.phishing.campaign_csv.empty()) {
        awareness = PhishingModule::load_csv(cfg.phishing.campaign_csv);
        if (awareness) {
            Finding f = PhishingModule::to_finding(*awareness);
            mapper.enrich(f);
            risk.ingest(f);
        } else {
            log::warn("phishing: failed to open " + cfg.phishing.campaign_csv);
        }
    }

    std::optional<VendorAssessment> vendor;
    if (!cfg.vendor.questionnaire_path.empty()) {
        try {
            vendor = VendorRiskEngine::assess_from_file(cfg.vendor.questionnaire_path);
            if (!cfg.vendor.output_path.empty()) {
                std::ofstream vf(cfg.vendor.output_path);
                VendorRiskEngine::export_markdown(*vendor, vf);
            }
        } catch (const std::exception& e) {
            log::warn(std::string("vendor assessment skipped: ") + e.what());
        }
    }

    try {
        if (!cfg.output.risk_register_json.empty())
            risk.export_json_to(cfg.output.risk_register_json);
        if (!cfg.output.risk_register_csv.empty())
            risk.export_csv_to(cfg.output.risk_register_csv);
        if (!cfg.output.risk_register_md.empty())
            risk.export_markdown_to(cfg.output.risk_register_md);
    } catch (const std::exception& e) {
        log::error(std::string("failed to export risk register: ") + e.what());
    }

    if (!cfg.output.client_report_md.empty()) {
        ReportInputs ri;
        ri.risk_register = &risk;
        ri.environment   = "captured on " + (cfg.capture.interface.empty()
                             ? cfg.capture.pcap_file : cfg.capture.interface);
        std::ostringstream win;
        win << iso8601_now(run_start) << " to " << iso8601_now(std::chrono::system_clock::now());
        ri.run_window = win.str();
        ri.vendor = vendor;
        if (awareness) {
            ri.awareness_risk_score = awareness->awareness_risk_score;
            ri.phishing_total_recipients = awareness->total;
            ri.phishing_clickers = awareness->clicks;
        }
        try {
            ReportGenerator::write_markdown_to(ri, cfg.output.client_report_md);
        } catch (const std::exception& e) {
            log::error(std::string("failed to write client report: ") + e.what());
        }
    }

    log::info("ntg_engine exiting; packets=" +
              std::to_string(cap_stats.packets_captured.load()) +
              " parse_failures=" + std::to_string(cap_stats.parse_failures.load()) +
              " alerts=" + std::to_string(alerts_emitted.load()) +
              " risks=" + std::to_string(risk.size()));
    return 0;
}
