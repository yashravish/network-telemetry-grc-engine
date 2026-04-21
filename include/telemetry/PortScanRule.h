// PortScanRule.h - detects destination-port fanout from a single source within a
// sliding window. Failure modes:
//   - false positive bias on multi-service scans from legitimate probes (Nmap-lite
//     load balancers, k8s health checkers); mitigated by window + threshold tuning.
//   - false negative on slow scans (one port every few minutes) because the
//     window rolls old observations out. A slow-scan detector belongs in a
//     separate rule with a longer window and a smaller threshold.
#pragma once

#include "telemetry/Config.h"
#include "telemetry/Rule.h"
#include <chrono>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace ntg {

class PortScanRule : public Rule {
public:
    explicit PortScanRule(PortScanConfig cfg);

    const std::string& id() const override { return id_; }
    const std::string& name() const override { return name_; }

    std::vector<Finding> on_packet(const Packet& p, const FlowState& flow) override;

private:
    struct Window {
        // Each entry is (timestamp, dst_port); we use a deque so old entries can
        // be popped from the front in O(1) when they fall out of the window.
        std::deque<std::pair<std::chrono::system_clock::time_point, std::uint16_t>> events;
        std::unordered_map<std::uint16_t, std::size_t> port_refcount;
        std::chrono::system_clock::time_point last_alert{};
    };

    PortScanConfig cfg_;
    std::string id_{"port_scan.v1"};
    std::string name_{"Port Scan"};

    std::mutex mu_;
    std::unordered_map<std::uint32_t, Window> per_source_;
};

} // namespace ntg
