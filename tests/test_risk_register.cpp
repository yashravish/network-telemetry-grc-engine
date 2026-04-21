#include "telemetry/RiskRegisterEngine.h"

#include <gtest/gtest.h>
#include <sstream>

using namespace ntg;

namespace {
Finding make_finding(const std::string& rule_id, const std::string& subject, Severity s = Severity::Medium) {
    Finding f;
    f.rule_id = rule_id;
    f.rule_name = rule_id;
    f.subject = subject;
    f.severity = s;
    f.observed_at = std::chrono::system_clock::now();
    f.nist_refs = {"DE.CM-1"};
    f.iso_refs  = {"A.8.16"};
    f.recommended_remediation = "Investigate.";
    f.evidence = nlohmann::json{{"count", 3}};
    return f;
}
} // namespace

TEST(RiskRegister, DeduplicatesByRuleAndSubject) {
    RiskRegisterEngine r;
    r.ingest(make_finding("port_scan.v1", "1.1.1.1"));
    r.ingest(make_finding("port_scan.v1", "1.1.1.1"));
    r.ingest(make_finding("port_scan.v1", "2.2.2.2"));
    EXPECT_EQ(r.size(), 2u);
    auto snap = r.snapshot();
    ASSERT_EQ(snap.size(), 2u);
    bool saw_double = false;
    for (const auto& e : snap) {
        if (e.risk_id.find("1.1.1.1") != std::string::npos) {
            saw_double = e.occurrences == 2u;
        }
    }
    EXPECT_TRUE(saw_double);
}

TEST(RiskRegister, EscalatesSeverity) {
    RiskRegisterEngine r;
    r.ingest(make_finding("port_scan.v1", "1.1.1.1", Severity::Low));
    r.ingest(make_finding("port_scan.v1", "1.1.1.1", Severity::Critical));
    auto snap = r.snapshot();
    ASSERT_EQ(snap.size(), 1u);
    EXPECT_EQ(snap.front().severity, Severity::Critical);
}

TEST(RiskRegister, JsonExportRoundTripShape) {
    RiskRegisterEngine r;
    r.ingest(make_finding("port_scan.v1", "1.1.1.1"));
    std::ostringstream os;
    r.export_json(os);
    auto j = nlohmann::json::parse(os.str());
    ASSERT_TRUE(j.is_array());
    ASSERT_EQ(j.size(), 1u);
    EXPECT_TRUE(j[0].contains("risk_id"));
    EXPECT_TRUE(j[0].contains("nist_refs"));
    EXPECT_TRUE(j[0].contains("iso_refs"));
    EXPECT_EQ(j[0]["occurrences"], 1);
}

TEST(RiskRegister, CsvHeaderAndRowCount) {
    RiskRegisterEngine r;
    r.ingest(make_finding("port_scan.v1", "1.1.1.1"));
    r.ingest(make_finding("traffic_spike.v1", "2.2.2.2"));
    std::ostringstream os;
    r.export_csv(os);
    std::string s = os.str();
    std::size_t newlines = 0;
    for (char c : s) if (c == '\n') ++newlines;
    EXPECT_EQ(newlines, 3u); // header + 2 rows
    EXPECT_NE(s.find("risk_id,"), std::string::npos);
}

TEST(RiskRegister, MarkdownContainsControls) {
    RiskRegisterEngine r;
    r.ingest(make_finding("port_scan.v1", "1.1.1.1"));
    std::ostringstream os;
    r.export_markdown(os);
    auto md = os.str();
    EXPECT_NE(md.find("DE.CM-1"), std::string::npos);
    EXPECT_NE(md.find("A.8.16"), std::string::npos);
}
