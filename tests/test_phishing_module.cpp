#include "telemetry/PhishingModule.h"

#include <gtest/gtest.h>
#include <cstdio>
#include <fstream>

using namespace ntg;

namespace {
std::string write_tmp(const std::string& content) {
    std::string path = std::tmpnam(nullptr);
    std::ofstream f(path);
    f << content;
    return path;
}
} // namespace

TEST(PhishingModule, ComputesRatesAndScore) {
    const char* csv =
        "recipient,sent_at,opened,clicked,reported,repeat_clicker\n"
        "a,t,1,1,0,0\n"
        "b,t,1,0,1,0\n"
        "c,t,1,1,0,1\n"
        "d,t,1,0,0,0\n";
    auto s = PhishingModule::load_csv(write_tmp(csv));
    ASSERT_TRUE(s.has_value());
    EXPECT_EQ(s->total, 4u);
    EXPECT_EQ(s->clicks, 2u);
    EXPECT_EQ(s->repeat_clickers, 1u);
    EXPECT_DOUBLE_EQ(s->click_rate, 0.5);
    EXPECT_GE(s->awareness_risk_score, 0.0);
    EXPECT_LE(s->awareness_risk_score, 1.0);
}

TEST(PhishingModule, ReturnsNulloptOnMissingFile) {
    auto s = PhishingModule::load_csv("/nonexistent/file.csv");
    EXPECT_FALSE(s.has_value());
}

TEST(PhishingModule, ThrowsOnMissingColumn) {
    const char* csv = "recipient,sent_at\na,t\n";
    EXPECT_THROW(PhishingModule::load_csv(write_tmp(csv)), std::runtime_error);
}

TEST(PhishingModule, FindingEvidencePresent) {
    AwarenessStats s{};
    s.total = 10; s.clicks = 5; s.repeat_clickers = 2; s.reported = 1;
    s.click_rate = 0.5; s.repeat_clicker_rate = 0.2; s.reported_rate = 0.1;
    s.awareness_risk_score = 0.4;
    auto f = PhishingModule::to_finding(s);
    EXPECT_EQ(f.rule_id, "awareness_phishing.v1");
    EXPECT_TRUE(f.evidence.contains("click_rate"));
    EXPECT_EQ(f.severity, Severity::Medium);
}
