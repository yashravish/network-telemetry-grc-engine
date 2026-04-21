// FlowTable.h - per-flow state with idle expiration and a hard memory bound.
//
// Expiration policy: any flow that has not seen a packet for `idle_expiry_seconds`
// is removed on the next sweep. Sweeps run on a timer (sweep_interval_seconds) to
// keep the update path lock-cheap. Memory bound is max_flows * sizeof(FlowState);
// when we hit the cap we evict the oldest-updated flow to make room, so a hostile
// source cannot drive the process OOM.
#pragma once

#include "telemetry/Config.h"
#include "telemetry/FlowKey.h"
#include "telemetry/Packet.h"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace ntg {

struct FlowState {
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
    std::uint64_t syn_count = 0;
    std::uint64_t syn_ack_count = 0;
    std::uint64_t ack_count = 0;
    std::uint64_t fin_count = 0;
    std::uint64_t rst_count = 0;
};

class FlowTable {
public:
    explicit FlowTable(const FlowTableConfig& cfg);

    // Upserts flow state for `p`; thread-safe. Returns a snapshot of the updated
    // state so callers do not need to hold the internal mutex.
    FlowState update(const Packet& p);

    // Removes flows idle beyond the configured idle timeout. Returns the number
    // of entries evicted. Safe to call from any thread.
    std::size_t sweep(std::chrono::system_clock::time_point now);

    std::size_t size() const;
    std::size_t capacity() const noexcept { return cfg_.max_flows; }

private:
    void evict_oldest_locked();

    FlowTableConfig cfg_;
    mutable std::mutex mu_;
    std::unordered_map<FlowKey, FlowState> flows_;
};

} // namespace ntg
