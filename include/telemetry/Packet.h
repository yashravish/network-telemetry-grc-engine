// Packet.h - parsed packet representation passed between capture and workers.
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <vector>

namespace ntg {

enum class L4Proto : std::uint8_t { Other = 0, TCP = 6, UDP = 17 };

// TCP flag bits in standard order; the parser fills this only for TCP packets.
struct TcpFlags {
    bool fin = false;
    bool syn = false;
    bool rst = false;
    bool psh = false;
    bool ack = false;
    bool urg = false;
};

struct Packet {
    // Nanosecond timestamp from the kernel capture (converted from pcap timeval).
    std::chrono::system_clock::time_point ts;

    // 5-tuple in host byte order; IPv4 only in this build.
    std::uint32_t src_ip = 0;
    std::uint32_t dst_ip = 0;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    L4Proto proto = L4Proto::Other;

    // Wire length (not caplen) so metrics reflect what the NIC actually saw.
    std::uint32_t wire_bytes = 0;

    TcpFlags tcp_flags{};
};

} // namespace ntg
