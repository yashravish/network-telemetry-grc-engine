#include "telemetry/FlowTable.h"

#include <gtest/gtest.h>
#include <chrono>

using namespace ntg;

namespace {
Packet syn_packet(std::uint32_t src, std::uint32_t dst, std::uint16_t sport, std::uint16_t dport,
                  std::chrono::system_clock::time_point ts) {
    Packet p;
    p.src_ip = src; p.dst_ip = dst;
    p.src_port = sport; p.dst_port = dport;
    p.proto = L4Proto::TCP;
    p.wire_bytes = 64;
    p.tcp_flags.syn = true;
    p.ts = ts;
    return p;
}
} // namespace

TEST(FlowTable, AggregatesFlowCounters) {
    FlowTableConfig cfg{};
    cfg.max_flows = 1024;
    cfg.idle_expiry_seconds = 60;
    FlowTable ft(cfg);

    auto now = std::chrono::system_clock::now();
    auto fs1 = ft.update(syn_packet(1, 2, 10, 80, now));
    auto fs2 = ft.update(syn_packet(1, 2, 10, 80, now + std::chrono::seconds(1)));
    EXPECT_EQ(fs1.packets, 1u);
    EXPECT_EQ(fs2.packets, 2u);
    EXPECT_EQ(fs2.syn_count, 2u);
    EXPECT_EQ(fs2.bytes, 128u);
}

TEST(FlowTable, SweepExpiresIdleFlows) {
    FlowTableConfig cfg{};
    cfg.max_flows = 1024;
    cfg.idle_expiry_seconds = 5;
    FlowTable ft(cfg);

    auto t0 = std::chrono::system_clock::now();
    ft.update(syn_packet(1, 2, 10, 80, t0));
    ft.update(syn_packet(1, 3, 10, 81, t0));
    EXPECT_EQ(ft.size(), 2u);

    auto removed = ft.sweep(t0 + std::chrono::seconds(10));
    EXPECT_EQ(removed, 2u);
    EXPECT_EQ(ft.size(), 0u);
}

TEST(FlowTable, EvictsOldestWhenFull) {
    FlowTableConfig cfg{};
    cfg.max_flows = 2;
    FlowTable ft(cfg);

    auto t0 = std::chrono::system_clock::now();
    ft.update(syn_packet(1, 2, 10, 80, t0));
    ft.update(syn_packet(1, 2, 11, 80, t0 + std::chrono::seconds(1)));
    EXPECT_EQ(ft.size(), 2u);

    ft.update(syn_packet(1, 2, 12, 80, t0 + std::chrono::seconds(2)));
    EXPECT_EQ(ft.size(), 2u); // one was evicted to make room
}
