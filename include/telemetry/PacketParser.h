// PacketParser.h - stateless parser from raw Ethernet/IPv4 bytes to Packet.
// Malformed inputs return std::nullopt; the caller increments the parse-failures
// metric and drops the packet without disrupting the pipeline.
#pragma once

#include "telemetry/Packet.h"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace ntg {

class PacketParser {
public:
    // `data` points to the start of an Ethernet frame; caplen is the captured
    // length and wire_len is what the NIC saw. Returns nullopt for non-IPv4,
    // truncated headers, bad header lengths, or unsupported L4 protocols.
    static std::optional<Packet> parse_ethernet(const std::uint8_t* data,
                                                std::size_t caplen,
                                                std::uint32_t wire_len,
                                                std::chrono::system_clock::time_point ts) noexcept;
};

} // namespace ntg
