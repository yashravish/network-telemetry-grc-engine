#include "telemetry/PacketParser.h"

#include <arpa/inet.h>
#include <cstring>

namespace ntg {

namespace {

// We avoid <netinet/ip.h> and friends so this code compiles in any libc by
// walking the headers ourselves. All multi-byte fields are big-endian on the
// wire; we convert to host order before storing.

constexpr std::uint16_t ETHERTYPE_IPV4  = 0x0800;
constexpr std::uint16_t ETHERTYPE_VLAN  = 0x8100;
constexpr std::uint16_t ETHERTYPE_QINQ  = 0x88A8;

constexpr std::size_t ETH_HDR_LEN = 14;

struct EthHeader {
    std::uint8_t dst[6];
    std::uint8_t src[6];
    std::uint16_t ethertype;
};

// Walks past any 802.1Q/802.1ad tags and returns (ethertype, header_length) or
// nullopt if we run off the end.
std::optional<std::pair<std::uint16_t, std::size_t>>
strip_vlans(const std::uint8_t* data, std::size_t caplen) noexcept {
    if (caplen < ETH_HDR_LEN) return std::nullopt;
    std::uint16_t et = static_cast<std::uint16_t>((data[12] << 8) | data[13]);
    std::size_t off = ETH_HDR_LEN;
    while (et == ETHERTYPE_VLAN || et == ETHERTYPE_QINQ) {
        if (caplen < off + 4) return std::nullopt;
        et = static_cast<std::uint16_t>((data[off + 2] << 8) | data[off + 3]);
        off += 4;
    }
    return std::make_pair(et, off);
}

} // namespace

std::optional<Packet> PacketParser::parse_ethernet(const std::uint8_t* data,
                                                   std::size_t caplen,
                                                   std::uint32_t wire_len,
                                                   std::chrono::system_clock::time_point ts) noexcept {
    if (data == nullptr) return std::nullopt;
    auto stripped = strip_vlans(data, caplen);
    if (!stripped) return std::nullopt;
    auto [ethertype, l3_off] = *stripped;
    if (ethertype != ETHERTYPE_IPV4) return std::nullopt;

    if (caplen < l3_off + 20) return std::nullopt; // min IPv4 header
    const std::uint8_t* ip = data + l3_off;

    const std::uint8_t version_ihl = ip[0];
    const std::uint8_t version = static_cast<std::uint8_t>(version_ihl >> 4);
    const std::uint8_t ihl_words = static_cast<std::uint8_t>(version_ihl & 0x0F);
    if (version != 4) return std::nullopt;
    if (ihl_words < 5) return std::nullopt;
    const std::size_t ip_hdr_len = static_cast<std::size_t>(ihl_words) * 4;
    if (caplen < l3_off + ip_hdr_len) return std::nullopt;

    const std::uint16_t total_len = static_cast<std::uint16_t>((ip[2] << 8) | ip[3]);
    if (total_len < ip_hdr_len) return std::nullopt;

    const std::uint8_t proto = ip[9];
    std::uint32_t src_ip = 0;
    std::uint32_t dst_ip = 0;
    std::memcpy(&src_ip, ip + 12, 4);
    std::memcpy(&dst_ip, ip + 16, 4);
    src_ip = ntohl(src_ip);
    dst_ip = ntohl(dst_ip);

    Packet p;
    p.ts         = ts;
    p.src_ip     = src_ip;
    p.dst_ip     = dst_ip;
    p.wire_bytes = wire_len;

    const std::size_t l4_off = l3_off + ip_hdr_len;

    if (proto == 6) { // TCP
        if (caplen < l4_off + 20) return std::nullopt;
        const std::uint8_t* tcp = data + l4_off;
        p.proto     = L4Proto::TCP;
        p.src_port  = static_cast<std::uint16_t>((tcp[0] << 8) | tcp[1]);
        p.dst_port  = static_cast<std::uint16_t>((tcp[2] << 8) | tcp[3]);
        const std::uint8_t data_off_words = static_cast<std::uint8_t>(tcp[12] >> 4);
        if (data_off_words < 5) return std::nullopt;
        const std::size_t tcp_hdr_len = static_cast<std::size_t>(data_off_words) * 4;
        if (caplen < l4_off + tcp_hdr_len) return std::nullopt;
        const std::uint8_t flags = tcp[13];
        p.tcp_flags.fin = (flags & 0x01) != 0;
        p.tcp_flags.syn = (flags & 0x02) != 0;
        p.tcp_flags.rst = (flags & 0x04) != 0;
        p.tcp_flags.psh = (flags & 0x08) != 0;
        p.tcp_flags.ack = (flags & 0x10) != 0;
        p.tcp_flags.urg = (flags & 0x20) != 0;
        return p;
    }
    if (proto == 17) { // UDP
        if (caplen < l4_off + 8) return std::nullopt;
        const std::uint8_t* udp = data + l4_off;
        p.proto    = L4Proto::UDP;
        p.src_port = static_cast<std::uint16_t>((udp[0] << 8) | udp[1]);
        p.dst_port = static_cast<std::uint16_t>((udp[2] << 8) | udp[3]);
        return p;
    }
    // Other L4 protocols are accepted at L3 but classified as Other; ports stay 0.
    p.proto = L4Proto::Other;
    return p;
}

} // namespace ntg
