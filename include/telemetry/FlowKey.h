// FlowKey.h - 5-tuple key for per-flow state. Order-preserving (no canonicalization)
// because direction matters for SYN-dominance and scan detection.
#pragma once

#include "telemetry/Packet.h"
#include <cstdint>
#include <functional>

namespace ntg {

struct FlowKey {
    std::uint32_t src_ip = 0;
    std::uint32_t dst_ip = 0;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    L4Proto proto = L4Proto::Other;

    bool operator==(const FlowKey& other) const noexcept {
        return src_ip == other.src_ip && dst_ip == other.dst_ip &&
               src_port == other.src_port && dst_port == other.dst_port &&
               proto == other.proto;
    }

    static FlowKey from(const Packet& p) noexcept {
        return FlowKey{p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.proto};
    }
};

} // namespace ntg

namespace std {
template <>
struct hash<ntg::FlowKey> {
    // FNV-1a over the tuple; fast and collision-acceptable for flow tables.
    std::size_t operator()(const ntg::FlowKey& k) const noexcept {
        std::uint64_t h = 1469598103934665603ULL;
        auto mix = [&](std::uint64_t v) {
            h ^= v;
            h *= 1099511628211ULL;
        };
        mix(k.src_ip);
        mix(k.dst_ip);
        mix(static_cast<std::uint64_t>(k.src_port) << 16 | k.dst_port);
        mix(static_cast<std::uint64_t>(k.proto));
        return static_cast<std::size_t>(h);
    }
};
} // namespace std
