#include "telemetry/TrafficSpikeRule.h"

#include <gtest/gtest.h>

using namespace ntg;

namespace {
Packet to_dst(std::uint32_t dst, std::chrono::system_clock::time_point ts) {
    Packet p;
    p.proto = L4Proto::TCP;
    p.src_ip = 0x01010101; p.dst_ip = dst;
    p.src_port = 1234; p.dst_port = 80;
    p.ts = ts; p.wire_bytes = 100;
    p.tcp_flags.ack = true;
    return p;
}
} // namespace

TEST(TrafficSpikeRule, FiresAfterBaselineEstablished) {
    TrafficSpikeConfig cfg;
    cfg.k = 3.0;
    cfg.ewma_alpha = 1.0; // immediately adopt new observation so test is deterministic
    cfg.min_baseline_pps = 10.0;
    cfg.window_seconds = 1;
    TrafficSpikeRule rule(cfg);
    FlowState fs{};

    auto t = std::chrono::system_clock::now();
    // Bucket 0: 100 packets => 100 pps.
    for (int i = 0; i < 100; ++i) {
        rule.on_packet(to_dst(0x0a000001, t + std::chrono::microseconds(i)), fs);
    }
    // Close bucket 0 / open bucket 1 by sending a packet 1s later.
    rule.on_packet(to_dst(0x0a000001, t + std::chrono::seconds(1)), fs);

    // Bucket 1: blast 1000 packets in the same 1s window => 1000 pps > 3*100.
    std::vector<Finding> fired;
    for (int i = 0; i < 1000; ++i) {
        auto f = rule.on_packet(
            to_dst(0x0a000001, t + std::chrono::seconds(1) + std::chrono::microseconds(i)), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    // Close bucket 1.
    auto last = rule.on_packet(to_dst(0x0a000001, t + std::chrono::seconds(2)), fs);
    for (auto& x : last) fired.push_back(std::move(x));

    ASSERT_FALSE(fired.empty());
    EXPECT_EQ(fired.front().rule_id, "traffic_spike.v1");
}

TEST(TrafficSpikeRule, QuietWhenBaselineNotMet) {
    TrafficSpikeConfig cfg;
    cfg.k = 3.0; cfg.ewma_alpha = 1.0;
    cfg.min_baseline_pps = 1000.0; // very high floor
    cfg.window_seconds = 1;
    TrafficSpikeRule rule(cfg);
    FlowState fs{};

    auto t = std::chrono::system_clock::now();
    for (int i = 0; i < 10; ++i) rule.on_packet(to_dst(0x0a000001, t), fs);
    rule.on_packet(to_dst(0x0a000001, t + std::chrono::seconds(1)), fs);
    std::vector<Finding> fired;
    for (int i = 0; i < 100; ++i) {
        auto f = rule.on_packet(to_dst(0x0a000001, t + std::chrono::seconds(1)), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    rule.on_packet(to_dst(0x0a000001, t + std::chrono::seconds(2)), fs);
    EXPECT_TRUE(fired.empty());
}
