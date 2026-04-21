#include "telemetry/PacketParser.h"

#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

using ntg::PacketParser;
using ntg::L4Proto;

namespace {

// Builds an Ethernet + IPv4 + (TCP|UDP) frame. Helper lives here so the test
// file is self-contained (no lab pcaps required for CI).
std::vector<std::uint8_t> make_frame(std::uint8_t l4_proto,
                                     std::uint16_t sport,
                                     std::uint16_t dport,
                                     std::uint8_t tcp_flags = 0,
                                     std::uint16_t payload_len = 0) {
    std::vector<std::uint8_t> f;
    const std::size_t l4_hdr = (l4_proto == 6) ? 20 : 8;
    const std::size_t ip_total = 20 + l4_hdr + payload_len;
    f.resize(14 + ip_total);
    // Ethernet: dst(6) src(6) type(2)
    std::memset(f.data(), 0xaa, 6);
    std::memset(f.data() + 6, 0xbb, 6);
    f[12] = 0x08; f[13] = 0x00;
    // IPv4
    std::uint8_t* ip = f.data() + 14;
    ip[0] = 0x45; // version 4, IHL 5
    ip[1] = 0;
    ip[2] = static_cast<std::uint8_t>((ip_total >> 8) & 0xff);
    ip[3] = static_cast<std::uint8_t>(ip_total & 0xff);
    ip[4] = 0; ip[5] = 0; ip[6] = 0; ip[7] = 0;
    ip[8] = 64; // TTL
    ip[9] = l4_proto;
    ip[10] = 0; ip[11] = 0;
    // src IP 10.0.0.1
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
    // dst IP 10.0.0.2
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;
    // L4
    std::uint8_t* l4 = ip + 20;
    l4[0] = static_cast<std::uint8_t>(sport >> 8);
    l4[1] = static_cast<std::uint8_t>(sport & 0xff);
    l4[2] = static_cast<std::uint8_t>(dport >> 8);
    l4[3] = static_cast<std::uint8_t>(dport & 0xff);
    if (l4_proto == 6) {
        // TCP: seq(4) ack(4) data_off(1)=5<<4 flags(1) window(2) checksum(2) urg(2)
        std::memset(l4 + 4, 0, 8);
        l4[12] = 0x50; // data_off = 5 (20 bytes)
        l4[13] = tcp_flags;
        l4[14] = 0; l4[15] = 0; l4[16] = 0; l4[17] = 0; l4[18] = 0; l4[19] = 0;
    } else {
        // UDP: length(2) checksum(2)
        const std::uint16_t udp_len = static_cast<std::uint16_t>(8 + payload_len);
        l4[4] = static_cast<std::uint8_t>(udp_len >> 8);
        l4[5] = static_cast<std::uint8_t>(udp_len & 0xff);
        l4[6] = 0; l4[7] = 0;
    }
    return f;
}

} // namespace

TEST(PacketParser, ParsesTcpSyn) {
    auto f = make_frame(6, 54321, 443, 0x02);
    auto p = PacketParser::parse_ethernet(f.data(), f.size(), static_cast<std::uint32_t>(f.size()),
                                          std::chrono::system_clock::now());
    ASSERT_TRUE(p.has_value());
    EXPECT_EQ(p->proto, L4Proto::TCP);
    EXPECT_EQ(p->src_port, 54321);
    EXPECT_EQ(p->dst_port, 443);
    EXPECT_TRUE(p->tcp_flags.syn);
    EXPECT_FALSE(p->tcp_flags.ack);
    EXPECT_EQ(p->src_ip, 0x0a000001u);
    EXPECT_EQ(p->dst_ip, 0x0a000002u);
}

TEST(PacketParser, ParsesUdp) {
    auto f = make_frame(17, 53, 9999);
    auto p = PacketParser::parse_ethernet(f.data(), f.size(), static_cast<std::uint32_t>(f.size()),
                                          std::chrono::system_clock::now());
    ASSERT_TRUE(p.has_value());
    EXPECT_EQ(p->proto, L4Proto::UDP);
    EXPECT_EQ(p->src_port, 53);
    EXPECT_EQ(p->dst_port, 9999);
}

TEST(PacketParser, RejectsTruncated) {
    auto f = make_frame(6, 1, 2);
    f.resize(20); // too short
    auto p = PacketParser::parse_ethernet(f.data(), f.size(), static_cast<std::uint32_t>(f.size()),
                                          std::chrono::system_clock::now());
    EXPECT_FALSE(p.has_value());
}

TEST(PacketParser, RejectsNonIpv4) {
    auto f = make_frame(6, 1, 2);
    f[12] = 0x86; f[13] = 0xdd; // IPv6 ethertype
    auto p = PacketParser::parse_ethernet(f.data(), f.size(), static_cast<std::uint32_t>(f.size()),
                                          std::chrono::system_clock::now());
    EXPECT_FALSE(p.has_value());
}

TEST(PacketParser, StripsVlanTag) {
    auto f = make_frame(6, 80, 8080, 0x10);
    std::vector<std::uint8_t> tagged(f.size() + 4);
    std::memcpy(tagged.data(), f.data(), 12);
    tagged[12] = 0x81; tagged[13] = 0x00;       // VLAN tag
    tagged[14] = 0x00; tagged[15] = 0x64;       // VLAN ID 100
    tagged[16] = 0x08; tagged[17] = 0x00;       // inner ethertype: IPv4
    std::memcpy(tagged.data() + 18, f.data() + 14, f.size() - 14);
    auto p = PacketParser::parse_ethernet(tagged.data(), tagged.size(),
                                          static_cast<std::uint32_t>(tagged.size()),
                                          std::chrono::system_clock::now());
    ASSERT_TRUE(p.has_value());
    EXPECT_EQ(p->proto, L4Proto::TCP);
    EXPECT_EQ(p->dst_port, 8080);
    EXPECT_TRUE(p->tcp_flags.ack);
}
