#include "telemetry/PortScanRule.h"

#include <gtest/gtest.h>

using namespace ntg;

namespace {
Packet tcp_syn(std::uint32_t src, std::uint16_t dport,
               std::chrono::system_clock::time_point ts) {
    Packet p;
    p.proto = L4Proto::TCP;
    p.src_ip = src; p.dst_ip = 0x0a000002;
    p.src_port = 40000; p.dst_port = dport;
    p.tcp_flags.syn = true;
    p.ts = ts;
    p.wire_bytes = 60;
    return p;
}
} // namespace

TEST(PortScanRule, FiresAboveThreshold) {
    PortScanConfig cfg;
    cfg.unique_dst_ports_threshold = 5;
    cfg.window_seconds = 10;
    PortScanRule rule(cfg);

    auto t0 = std::chrono::system_clock::now();
    FlowState fs{};
    std::vector<Finding> fired;
    for (std::uint16_t port = 1; port <= 10; ++port) {
        auto f = rule.on_packet(tcp_syn(0x01020304, port, t0 + std::chrono::milliseconds(port * 10)), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    ASSERT_FALSE(fired.empty());
    EXPECT_EQ(fired.front().rule_id, "port_scan.v1");
    EXPECT_EQ(fired.front().severity, Severity::High);
}

TEST(PortScanRule, QuietBelowThreshold) {
    PortScanConfig cfg;
    cfg.unique_dst_ports_threshold = 100;
    cfg.window_seconds = 10;
    PortScanRule rule(cfg);
    FlowState fs{};
    auto t0 = std::chrono::system_clock::now();
    for (std::uint16_t port = 1; port <= 50; ++port) {
        auto f = rule.on_packet(tcp_syn(0x01020304, port, t0), fs);
        EXPECT_TRUE(f.empty());
    }
}

TEST(PortScanRule, IgnoresNonSyn) {
    PortScanConfig cfg;
    cfg.unique_dst_ports_threshold = 2;
    cfg.window_seconds = 10;
    PortScanRule rule(cfg);
    FlowState fs{};
    auto t0 = std::chrono::system_clock::now();
    for (std::uint16_t port = 1; port <= 20; ++port) {
        Packet p = tcp_syn(0x01020304, port, t0);
        p.tcp_flags.syn = false;
        p.tcp_flags.ack = true;
        auto f = rule.on_packet(p, fs);
        EXPECT_TRUE(f.empty());
    }
}

TEST(PortScanRule, WindowRollsOff) {
    PortScanConfig cfg;
    cfg.unique_dst_ports_threshold = 10;
    cfg.window_seconds = 1;
    PortScanRule rule(cfg);
    FlowState fs{};
    auto t0 = std::chrono::system_clock::now();
    // 5 ports at t0
    for (std::uint16_t port = 1; port <= 5; ++port) {
        rule.on_packet(tcp_syn(0xdeadbeef, port, t0), fs);
    }
    // 5 more ports 2 seconds later - the earlier 5 rolled out of the window, so
    // we still are below the threshold.
    std::vector<Finding> fired;
    for (std::uint16_t port = 6; port <= 10; ++port) {
        auto f = rule.on_packet(tcp_syn(0xdeadbeef, port, t0 + std::chrono::seconds(2)), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    EXPECT_TRUE(fired.empty());
}
