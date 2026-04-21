#include "telemetry/ComplianceMapper.h"

#include "telemetry/Logger.h"
#include <fstream>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <unordered_set>

namespace ntg {

namespace {
std::unordered_set<std::string> g_warned_once;
} // namespace

ComplianceMapper::ComplianceMapper(const std::string& path) {
    std::ifstream in(path);
    if (!in.good()) {
        throw std::runtime_error("cannot open compliance mapping: " + path);
    }
    nlohmann::json j;
    in >> j;

    if (!j.contains("rules") || !j["rules"].is_object()) {
        throw std::runtime_error("compliance mapping: missing object 'rules'");
    }

    for (auto it = j["rules"].begin(); it != j["rules"].end(); ++it) {
        const auto& rid = it.key();
        const auto& v = it.value();
        ControlMapping m;
        if (v.contains("nist_csf"))  m.nist_csf  = v["nist_csf"].get<std::vector<std::string>>();
        if (v.contains("iso_27001")) m.iso_27001 = v["iso_27001"].get<std::vector<std::string>>();
        if (v.contains("remediation")) m.remediation = v["remediation"].get<std::string>();
        if (v.contains("default_severity")) m.default_severity = v["default_severity"].get<std::string>();
        by_rule_[rid] = std::move(m);
    }
}

bool ComplianceMapper::has_mapping(const std::string& rule_id) const noexcept {
    return by_rule_.find(rule_id) != by_rule_.end();
}

void ComplianceMapper::enrich(Finding& f) const {
    auto it = by_rule_.find(f.rule_id);
    if (it == by_rule_.end()) {
        if (g_warned_once.insert(f.rule_id).second) {
            log::warn("no compliance mapping for rule_id=" + f.rule_id +
                      " (finding will be exported without controls)");
        }
        return;
    }
    const auto& m = it->second;
    f.nist_refs = m.nist_csf;
    f.iso_refs  = m.iso_27001;
    if (!m.remediation.empty()) f.recommended_remediation = m.remediation;
    if (!m.default_severity.empty()) {
        if      (m.default_severity == "info")     f.severity = Severity::Info;
        else if (m.default_severity == "low")      f.severity = Severity::Low;
        else if (m.default_severity == "medium")   f.severity = Severity::Medium;
        else if (m.default_severity == "high")     f.severity = Severity::High;
        else if (m.default_severity == "critical") f.severity = Severity::Critical;
    }
}

} // namespace ntg
