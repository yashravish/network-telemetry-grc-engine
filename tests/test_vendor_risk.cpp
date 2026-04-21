#include "telemetry/VendorRiskEngine.h"

#include <gtest/gtest.h>
#include <sstream>

using namespace ntg;

TEST(VendorRisk, WeightedScore) {
    nlohmann::json q = {
        {"vendor", "Test Vendor"},
        {"weights", {{"a", 0.5}, {"b", 0.5}}},
        {"answers", {{"a", "yes"}, {"b", "no"}}}
    };
    auto a = VendorRiskEngine::assess(q);
    EXPECT_DOUBLE_EQ(a.overall_score, 0.5);
    EXPECT_EQ(a.findings.size(), 2u);
}

TEST(VendorRisk, WeightsMustSumToOne) {
    nlohmann::json q = {
        {"vendor", "bad"},
        {"weights", {{"a", 0.5}}},
        {"answers", {{"a", "yes"}}}
    };
    EXPECT_THROW(VendorRiskEngine::assess(q), std::runtime_error);
}

TEST(VendorRisk, FlagsWeaknessesAndProducesNotes) {
    nlohmann::json q = {
        {"vendor", "Test"},
        {"weights", {{"mfa", 0.5}, {"logs", 0.5}}},
        {"answers", {{"mfa", "yes"}, {"logs", "partial"}}},
        {"notes",   {{"logs", "audit logs only"}}}
    };
    auto a = VendorRiskEngine::assess(q);
    EXPECT_FALSE(a.due_diligence_notes.empty());
    bool contains_followup = false;
    for (const auto& n : a.due_diligence_notes) {
        if (n.find("logs") != std::string::npos) contains_followup = true;
    }
    EXPECT_TRUE(contains_followup);
}

TEST(VendorRisk, RiskTierBoundaries) {
    auto build = [](double yesw) {
        nlohmann::json q = {
            {"vendor", "T"},
            {"weights", {{"a", yesw}, {"b", 1.0 - yesw}}},
            {"answers", {{"a", "yes"}, {"b", "no"}}}
        };
        return VendorRiskEngine::assess(q);
    };
    EXPECT_EQ(build(0.95).risk_tier, "low");
    EXPECT_EQ(build(0.70).risk_tier, "moderate");
    EXPECT_EQ(build(0.55).risk_tier, "elevated");
    EXPECT_EQ(build(0.20).risk_tier, "high");
}

TEST(VendorRisk, MarkdownExportIncludesVendorName) {
    nlohmann::json q = {
        {"vendor", "Acme"},
        {"weights", {{"a", 1.0}}},
        {"answers", {{"a", "yes"}}}
    };
    auto a = VendorRiskEngine::assess(q);
    std::ostringstream os;
    VendorRiskEngine::export_markdown(a, os);
    EXPECT_NE(os.str().find("Acme"), std::string::npos);
}
