// TrafficSpikeRule.h - per-destination packets-per-second anomaly detector.
// Uses EWMA to track baseline and alerts when the observed rate in the current
// bucket exceeds k * baseline, once the baseline is above a floor (so we do not
// alert on the first few packets after startup).
//
// Failure modes: sensitive to sudden legitimate traffic shifts (new rollout,
// diurnal ramp); biased toward false positives during the warm-up window.
// Operators tune k and min_baseline_pps; document both in the runbook.
#pragma once

#include "telemetry/Config.h"
#include "telemetry/Rule.h"
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ntg {

class TrafficSpikeRule : public Rule {
public:
    explicit TrafficSpikeRule(TrafficSpikeConfig cfg);

    const std::string& id() const override { return id_; }
    const std::string& name() const override { return name_; }

    std::vector<Finding> on_packet(const Packet& p, const FlowState& flow) override;

private:
    struct State {
        std::chrono::system_clock::time_point bucket_start{};
        std::uint64_t bucket_packets = 0;
        double ewma_pps = 0.0;
        bool warm = false;
        std::chrono::system_clock::time_point last_alert{};
    };

    TrafficSpikeConfig cfg_;
    std::string id_{"traffic_spike.v1"};
    std::string name_{"Traffic Spike"};

    std::mutex mu_;
    std::unordered_map<std::uint32_t, State> per_dst_;
};

} // namespace ntg
