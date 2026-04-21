#include "telemetry/SynDominanceRule.h"

#include <gtest/gtest.h>

using namespace ntg;

namespace {
Packet syn_from(std::uint32_t src, std::uint32_t dst, std::uint16_t dport,
                std::chrono::system_clock::time_point ts) {
    Packet p;
    p.proto = L4Proto::TCP;
    p.src_ip = src; p.dst_ip = dst;
    p.src_port = 40000; p.dst_port = dport;
    p.tcp_flags.syn = true;
    p.ts = ts;
    return p;
}
Packet synack_from(std::uint32_t src, std::uint32_t dst,
                   std::chrono::system_clock::time_point ts) {
    Packet p;
    p.proto = L4Proto::TCP;
    p.src_ip = src; p.dst_ip = dst;
    p.src_port = 80; p.dst_port = 40000;
    p.tcp_flags.syn = true;
    p.tcp_flags.ack = true;
    p.ts = ts;
    return p;
}
} // namespace

TEST(SynDominanceRule, FiresOnFlood) {
    SynDominanceConfig cfg;
    cfg.ratio_threshold = 0.9;
    cfg.min_syns = 20;
    cfg.window_seconds = 30;
    SynDominanceRule rule(cfg);
    FlowState fs{};

    auto t = std::chrono::system_clock::now();
    std::vector<Finding> fired;
    // 50 unacknowledged SYNs from 1.1.1.1 to varied destinations.
    for (int i = 0; i < 50; ++i) {
        auto f = rule.on_packet(syn_from(0x01010101, 0x02020200 + i, 80, t), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    ASSERT_FALSE(fired.empty());
    EXPECT_EQ(fired.front().rule_id, "syn_dominance.v1");
    EXPECT_EQ(fired.front().severity, Severity::High);
}

TEST(SynDominanceRule, QuietWhenSynsAcknowledged) {
    SynDominanceConfig cfg;
    cfg.ratio_threshold = 0.5;
    cfg.min_syns = 10;
    cfg.window_seconds = 30;
    SynDominanceRule rule(cfg);
    FlowState fs{};

    auto t = std::chrono::system_clock::now();
    std::vector<Finding> fired;
    for (int i = 0; i < 20; ++i) {
        auto f1 = rule.on_packet(syn_from(0x01010101, 0x02020200 + i, 80, t), fs);
        for (auto& x : f1) fired.push_back(std::move(x));
        auto f2 = rule.on_packet(synack_from(0x02020200 + i, 0x01010101, t), fs);
        for (auto& x : f2) fired.push_back(std::move(x));
    }
    EXPECT_TRUE(fired.empty());
}

TEST(SynDominanceRule, MinSynsGate) {
    SynDominanceConfig cfg;
    cfg.ratio_threshold = 0.1;
    cfg.min_syns = 100; // need many SYNs before alerting
    cfg.window_seconds = 30;
    SynDominanceRule rule(cfg);
    FlowState fs{};
    auto t = std::chrono::system_clock::now();
    std::vector<Finding> fired;
    for (int i = 0; i < 10; ++i) {
        auto f = rule.on_packet(syn_from(0x01010101, 0x02020200 + i, 80, t), fs);
        for (auto& x : f) fired.push_back(std::move(x));
    }
    EXPECT_TRUE(fired.empty());
}
