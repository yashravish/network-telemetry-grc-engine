#include "telemetry/ComplianceMapper.h"

#include <gtest/gtest.h>
#include <cstdio>
#include <fstream>

using namespace ntg;

namespace {
std::string write_tmp(const std::string& content) {
    std::string path = std::tmpnam(nullptr); // test-only usage; acceptable here.
    std::ofstream f(path);
    f << content;
    return path;
}
} // namespace

TEST(ComplianceMapper, EnrichesKnownRule) {
    const char* doc = R"({
      "rules": {
        "port_scan.v1": {
          "nist_csf": ["DE.CM-1"],
          "iso_27001": ["A.8.16"],
          "remediation": "Investigate source.",
          "default_severity": "high"
        }
      }
    })";
    auto path = write_tmp(doc);
    ComplianceMapper m(path);
    Finding f;
    f.rule_id = "port_scan.v1";
    f.severity = Severity::Info;
    m.enrich(f);
    ASSERT_EQ(f.nist_refs.size(), 1u);
    EXPECT_EQ(f.nist_refs.front(), "DE.CM-1");
    EXPECT_EQ(f.iso_refs.front(), "A.8.16");
    EXPECT_EQ(f.severity, Severity::High);
    EXPECT_EQ(f.recommended_remediation, "Investigate source.");
}

TEST(ComplianceMapper, UnknownRuleLeavesFieldsEmpty) {
    const char* doc = R"({ "rules": {} })";
    auto path = write_tmp(doc);
    ComplianceMapper m(path);
    Finding f;
    f.rule_id = "unmapped.v1";
    m.enrich(f);
    EXPECT_TRUE(f.nist_refs.empty());
    EXPECT_TRUE(f.iso_refs.empty());
}

TEST(ComplianceMapper, ThrowsOnMissingFile) {
    EXPECT_THROW(ComplianceMapper("/nonexistent/path/compliance.json"), std::runtime_error);
}

TEST(ComplianceMapper, ThrowsOnMalformedRoot) {
    auto path = write_tmp(R"({"not_rules":{}})");
    EXPECT_THROW(ComplianceMapper(path), std::runtime_error);
}
