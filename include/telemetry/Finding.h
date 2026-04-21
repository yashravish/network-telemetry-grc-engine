// Finding.h - what a detection rule emits. Structured enough that mapping and
// reporting code never have to guess at fields.
#pragma once

#include <chrono>
#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace ntg {

enum class Severity { Info, Low, Medium, High, Critical };

inline std::string to_string(Severity s) {
    switch (s) {
        case Severity::Info:     return "info";
        case Severity::Low:      return "low";
        case Severity::Medium:   return "medium";
        case Severity::High:     return "high";
        case Severity::Critical: return "critical";
    }
    return "unknown";
}

struct Finding {
    std::string rule_id;            // stable identifier, e.g. "port_scan.v1"
    std::string rule_name;          // human name, e.g. "Port Scan"
    Severity severity = Severity::Medium;
    std::chrono::system_clock::time_point observed_at;

    // Source identity in whatever form the rule emits - for IP rules this is the
    // source IPv4 as dotted quad.
    std::string subject;

    std::string summary;            // one-line operator-facing description
    nlohmann::json evidence;        // rule-specific counts, thresholds, samples

    // Filled in downstream by ComplianceMapper; the rule itself does not know
    // which frameworks reference it.
    std::vector<std::string> nist_refs;
    std::vector<std::string> iso_refs;
    std::string recommended_remediation;
};

} // namespace ntg
