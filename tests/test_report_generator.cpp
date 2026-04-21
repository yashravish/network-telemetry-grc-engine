#include "telemetry/ReportGenerator.h"

#include <gtest/gtest.h>
#include <sstream>

using namespace ntg;

namespace {
Finding mk(Severity s) {
    Finding f;
    f.rule_id = "port_scan.v1";
    f.rule_name = "Port Scan";
    f.subject = "1.1.1.1";
    f.severity = s;
    f.observed_at = std::chrono::system_clock::now();
    f.recommended_remediation = "Investigate source.";
    f.nist_refs = {"DE.CM-1"};
    return f;
}
} // namespace

TEST(ReportGenerator, WritesHeaderAndSections) {
    RiskRegisterEngine r;
    r.ingest(mk(Severity::High));
    r.ingest(mk(Severity::Medium));

    ReportInputs in;
    in.engagement_name = "Unit Test Run";
    in.risk_register = &r;
    in.environment = "CI test";
    in.run_window = "now..now";

    std::ostringstream os;
    ReportGenerator::write_markdown(in, os);
    const std::string md = os.str();

    EXPECT_NE(md.find("# Unit Test Run"), std::string::npos);
    EXPECT_NE(md.find("## Executive Summary"), std::string::npos);
    EXPECT_NE(md.find("## Findings Summary"), std::string::npos);
    EXPECT_NE(md.find("## Risk Register"), std::string::npos);
    EXPECT_NE(md.find("## Prioritised Remediation Recommendations"), std::string::npos);
    EXPECT_NE(md.find("## Limitations"), std::string::npos);
}

TEST(ReportGenerator, IncludesVendorSectionWhenProvided) {
    RiskRegisterEngine r;
    ReportInputs in;
    in.risk_register = &r;

    VendorAssessment v;
    v.vendor = "ExampleCo";
    v.overall_score = 0.72;
    v.risk_tier = "moderate";
    in.vendor = v;

    std::ostringstream os;
    ReportGenerator::write_markdown(in, os);
    EXPECT_NE(os.str().find("ExampleCo"), std::string::npos);
}

TEST(ReportGenerator, ThrowsWithoutRiskRegister) {
    ReportInputs in;
    in.risk_register = nullptr;
    std::ostringstream os;
    EXPECT_THROW(ReportGenerator::write_markdown(in, os), std::runtime_error);
}
