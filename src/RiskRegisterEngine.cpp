#include "telemetry/RiskRegisterEngine.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace ntg {

namespace {
std::string iso8601(std::chrono::system_clock::time_point tp) {
    auto t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return os.str();
}

std::string csv_escape(const std::string& s) {
    bool needs_quote = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') { needs_quote = true; break; }
    }
    if (!needs_quote) return s;
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (char c : s) {
        if (c == '"') out.push_back('"');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string out;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i) out += sep;
        out += v[i];
    }
    return out;
}

std::ofstream open_or_throw(const std::string& path) {
    std::ofstream f(path);
    if (!f.good()) throw std::runtime_error("cannot open output file: " + path);
    return f;
}
} // namespace

std::string RiskRegisterEngine::make_risk_id(const Finding& f) {
    std::string id = "RISK-";
    id += f.rule_id;
    id += "-";
    id += f.subject;
    return id;
}

std::string RiskRegisterEngine::control_gap_for(const Finding& f) {
    // Narrative framing the finding as a control gap. We keep this short and
    // factual; the full evidence blob carries the specifics.
    return "Detected activity consistent with '" + f.rule_name +
           "' from subject " + f.subject +
           "; indicates a potential gap in detection/preventive controls covering "
           "anomalous network behaviour.";
}

void RiskRegisterEngine::ingest(const Finding& f) {
    const std::string rid = make_risk_id(f);
    std::lock_guard<std::mutex> lock(mu_);
    auto it = by_id_.find(rid);
    if (it == by_id_.end()) {
        RiskEntry e;
        e.risk_id                 = rid;
        e.finding                 = f.rule_name + " from " + f.subject;
        e.severity                = f.severity;
        e.control_gap             = control_gap_for(f);
        e.recommended_remediation = f.recommended_remediation;
        e.nist_refs               = f.nist_refs;
        e.iso_refs                = f.iso_refs;
        e.evidence                = f.evidence;
        e.occurrences             = 1;
        e.first_seen              = f.observed_at;
        e.last_seen               = f.observed_at;
        by_id_.emplace(rid, std::move(e));
        return;
    }
    auto& e = it->second;
    e.occurrences += 1;
    e.last_seen = f.observed_at;
    e.evidence  = f.evidence;
    // If the new finding has a higher severity, escalate. We never downgrade.
    if (static_cast<int>(f.severity) > static_cast<int>(e.severity)) {
        e.severity = f.severity;
    }
}

std::vector<RiskEntry> RiskRegisterEngine::snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<RiskEntry> out;
    out.reserve(by_id_.size());
    for (const auto& [_, e] : by_id_) out.push_back(e);
    std::sort(out.begin(), out.end(), [](const RiskEntry& a, const RiskEntry& b) {
        return a.risk_id < b.risk_id;
    });
    return out;
}

std::size_t RiskRegisterEngine::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return by_id_.size();
}

void RiskRegisterEngine::export_json(std::ostream& os) const {
    auto entries = snapshot();
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& e : entries) {
        nlohmann::json j;
        j["risk_id"]                 = e.risk_id;
        j["finding"]                 = e.finding;
        j["severity"]                = to_string(e.severity);
        j["control_gap"]             = e.control_gap;
        j["recommended_remediation"] = e.recommended_remediation;
        j["nist_refs"]               = e.nist_refs;
        j["iso_refs"]                = e.iso_refs;
        j["evidence"]                = e.evidence;
        j["occurrences"]             = e.occurrences;
        j["first_seen"]              = iso8601(e.first_seen);
        j["last_seen"]               = iso8601(e.last_seen);
        arr.push_back(std::move(j));
    }
    os << arr.dump(2) << '\n';
}

void RiskRegisterEngine::export_csv(std::ostream& os) const {
    auto entries = snapshot();
    os << "risk_id,finding,severity,control_gap,recommended_remediation,"
          "nist_refs,iso_refs,occurrences,first_seen,last_seen\n";
    for (const auto& e : entries) {
        os << csv_escape(e.risk_id) << ','
           << csv_escape(e.finding) << ','
           << csv_escape(to_string(e.severity)) << ','
           << csv_escape(e.control_gap) << ','
           << csv_escape(e.recommended_remediation) << ','
           << csv_escape(join(e.nist_refs, "|")) << ','
           << csv_escape(join(e.iso_refs, "|")) << ','
           << e.occurrences << ','
           << iso8601(e.first_seen) << ','
           << iso8601(e.last_seen) << '\n';
    }
}

void RiskRegisterEngine::export_markdown(std::ostream& os) const {
    auto entries = snapshot();
    os << "# Risk Register\n\n";
    os << "Total entries: " << entries.size() << "\n\n";
    os << "| Risk ID | Finding | Severity | NIST CSF | ISO 27001 | Occurrences | First Seen | Last Seen |\n";
    os << "|---|---|---|---|---|---:|---|---|\n";
    for (const auto& e : entries) {
        os << "| " << e.risk_id
           << " | " << e.finding
           << " | " << to_string(e.severity)
           << " | " << join(e.nist_refs, ", ")
           << " | " << join(e.iso_refs, ", ")
           << " | " << e.occurrences
           << " | " << iso8601(e.first_seen)
           << " | " << iso8601(e.last_seen)
           << " |\n";
    }
    os << "\n## Control Gaps and Remediation\n\n";
    for (const auto& e : entries) {
        os << "### " << e.risk_id << " - " << e.finding << "\n\n";
        os << "- **Severity**: " << to_string(e.severity) << "\n";
        os << "- **Control gap**: " << e.control_gap << "\n";
        if (!e.recommended_remediation.empty()) {
            os << "- **Recommended remediation**: " << e.recommended_remediation << "\n";
        }
        if (!e.nist_refs.empty())  os << "- **NIST CSF**: " << join(e.nist_refs, ", ") << "\n";
        if (!e.iso_refs.empty())   os << "- **ISO 27001**: " << join(e.iso_refs, ", ") << "\n";
        os << "- **Evidence**: `" << e.evidence.dump() << "`\n\n";
    }
}

void RiskRegisterEngine::export_json_to(const std::string& path) const {
    if (path == "-") { export_json(std::cout); return; }
    auto f = open_or_throw(path); export_json(f);
}
void RiskRegisterEngine::export_csv_to(const std::string& path) const {
    if (path == "-") { export_csv(std::cout); return; }
    auto f = open_or_throw(path); export_csv(f);
}
void RiskRegisterEngine::export_markdown_to(const std::string& path) const {
    if (path == "-") { export_markdown(std::cout); return; }
    auto f = open_or_throw(path); export_markdown(f);
}

} // namespace ntg
