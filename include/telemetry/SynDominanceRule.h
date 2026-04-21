// SynDominanceRule.h - flags sources sending many SYNs relative to SYN-ACKs they
// receive, i.e. half-open connection flood or aggressive connect scan.
//
// We require a minimum sample size (min_syns) before alerting; otherwise a source
// that sends one unacknowledged SYN would trip the ratio. We compare SYN count
// from the source against SYN-ACK count from the *destination of those flows*
// back to the source so direction matters.
#pragma once

#include "telemetry/Config.h"
#include "telemetry/Rule.h"
#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace ntg {

class SynDominanceRule : public Rule {
public:
    explicit SynDominanceRule(SynDominanceConfig cfg);

    const std::string& id() const override { return id_; }
    const std::string& name() const override { return name_; }

    std::vector<Finding> on_packet(const Packet& p, const FlowState& flow) override;

private:
    struct SourceWindow {
        // Timestamps of SYNs emitted by this source (for windowing).
        std::deque<std::chrono::system_clock::time_point> syns;
        // SYN-ACKs received by this source in the window.
        std::deque<std::chrono::system_clock::time_point> syn_acks;
        std::chrono::system_clock::time_point last_alert{};
    };

    SynDominanceConfig cfg_;
    std::string id_{"syn_dominance.v1"};
    std::string name_{"SYN Dominance"};

    std::mutex mu_;
    std::unordered_map<std::uint32_t, SourceWindow> per_source_;
};

} // namespace ntg
