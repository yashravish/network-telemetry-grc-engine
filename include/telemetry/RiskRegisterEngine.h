// RiskRegisterEngine.h - accumulates Findings into deduplicated risk entries and
// exports them as JSON, CSV, or Markdown. Deduplication collapses repeated
// findings for the same (rule_id, subject) into a single entry with incremented
// occurrence count and the most recent evidence; this keeps a long run from
// producing thousands of near-identical risks in the client report.
#pragma once

#include "telemetry/Finding.h"
#include <chrono>
#include <mutex>
#include <ostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntg {

struct RiskEntry {
    std::string risk_id;
    std::string finding;              // rule name + subject
    Severity severity = Severity::Medium;
    std::string control_gap;          // narrative gap statement
    std::string recommended_remediation;
    std::vector<std::string> nist_refs;
    std::vector<std::string> iso_refs;
    nlohmann::json evidence;          // last observed evidence
    std::size_t occurrences = 1;
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
};

class RiskRegisterEngine {
public:
    RiskRegisterEngine() = default;

    // Ingests an enriched finding (post-ComplianceMapper). Thread-safe.
    void ingest(const Finding& f);

    // Snapshot in deterministic order (by risk_id) for exporters/tests.
    std::vector<RiskEntry> snapshot() const;

    void export_json(std::ostream& os) const;
    void export_csv(std::ostream& os) const;
    void export_markdown(std::ostream& os) const;

    // Convenience wrappers for file paths; "-" writes to stdout.
    void export_json_to(const std::string& path) const;
    void export_csv_to(const std::string& path) const;
    void export_markdown_to(const std::string& path) const;

    std::size_t size() const;

private:
    static std::string make_risk_id(const Finding& f);
    static std::string control_gap_for(const Finding& f);

    mutable std::mutex mu_;
    std::unordered_map<std::string, RiskEntry> by_id_;
};

} // namespace ntg
