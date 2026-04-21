// ComplianceMapper.h - attaches NIST CSF and ISO 27001 references plus a
// recommended remediation to each Finding. Mappings are loaded from config so
// the compliance team owns the file and engineering does not need to ship a
// build to change a control reference.
#pragma once

#include "telemetry/Finding.h"
#include <string>
#include <unordered_map>
#include <vector>

namespace ntg {

struct ControlMapping {
    std::vector<std::string> nist_csf;   // e.g. ["DE.CM-1", "DE.AE-2"]
    std::vector<std::string> iso_27001;  // e.g. ["A.8.16", "A.12.4"]
    std::string remediation;
    std::string default_severity;        // overrides the rule's default if present
};

class ComplianceMapper {
public:
    // Loads rule_id -> ControlMapping from a JSON document. Missing or malformed
    // mappings throw so the service refuses to start in a half-mapped state.
    explicit ComplianceMapper(const std::string& path);

    // Enriches `f` in place. If no mapping is found for the rule we leave the
    // fields empty and log a warning once per rule; we do not invent controls.
    void enrich(Finding& f) const;

    bool has_mapping(const std::string& rule_id) const noexcept;

private:
    std::unordered_map<std::string, ControlMapping> by_rule_;
};

} // namespace ntg
