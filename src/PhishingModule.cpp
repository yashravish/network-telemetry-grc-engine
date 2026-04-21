#include "telemetry/PhishingModule.h"

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntg {

namespace {
std::vector<std::string> split_csv(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    for (char c : line) {
        if (in_quotes) {
            if (c == '"') in_quotes = false;
            else cur.push_back(c);
        } else {
            if (c == '"') in_quotes = true;
            else if (c == ',') { out.push_back(std::move(cur)); cur.clear(); }
            else cur.push_back(c);
        }
    }
    out.push_back(std::move(cur));
    return out;
}

bool is_truthy(const std::string& s) {
    return s == "1" || s == "true" || s == "yes" || s == "TRUE" || s == "True";
}
} // namespace

std::optional<AwarenessStats> PhishingModule::load_csv(const std::string& path) {
    std::ifstream in(path);
    if (!in.good()) return std::nullopt;

    std::string header;
    if (!std::getline(in, header)) return std::nullopt;
    auto cols = split_csv(header);
    std::unordered_map<std::string, std::size_t> idx;
    for (std::size_t i = 0; i < cols.size(); ++i) idx[cols[i]] = i;

    const std::vector<std::string> required = {"recipient", "clicked", "reported", "repeat_clicker"};
    for (const auto& r : required) {
        if (idx.find(r) == idx.end()) {
            throw std::runtime_error("phishing csv missing required column: " + r);
        }
    }

    AwarenessStats s;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto f = split_csv(line);
        if (f.size() < cols.size()) continue;
        s.total += 1;
        if (is_truthy(f[idx["clicked"]]))        s.clicks += 1;
        if (is_truthy(f[idx["reported"]]))       s.reported += 1;
        if (is_truthy(f[idx["repeat_clicker"]])) s.repeat_clickers += 1;
    }
    if (s.total == 0) return s;

    s.click_rate           = static_cast<double>(s.clicks) / static_cast<double>(s.total);
    s.repeat_clicker_rate  = static_cast<double>(s.repeat_clickers) / static_cast<double>(s.total);
    s.reported_rate        = static_cast<double>(s.reported) / static_cast<double>(s.total);

    // Composite: click rate weighted, repeat clickers double-weighted, reporting
    // subtracts (good behaviour reduces awareness risk). Clamped to [0, 1].
    double raw = 0.6 * s.click_rate + 0.5 * s.repeat_clicker_rate - 0.2 * s.reported_rate;
    if (raw < 0.0) raw = 0.0;
    if (raw > 1.0) raw = 1.0;
    s.awareness_risk_score = raw;
    return s;
}

Finding PhishingModule::to_finding(const AwarenessStats& s) {
    Finding f;
    f.rule_id     = "awareness_phishing.v1";
    f.rule_name   = "Phishing Awareness";
    f.observed_at = std::chrono::system_clock::now();
    f.subject     = "workforce";
    if      (s.awareness_risk_score >= 0.5) f.severity = Severity::High;
    else if (s.awareness_risk_score >= 0.25) f.severity = Severity::Medium;
    else                                     f.severity = Severity::Low;

    std::ostringstream msg;
    msg << "Click rate " << (s.click_rate * 100.0) << "% across " << s.total
        << " recipients; repeat-clicker rate " << (s.repeat_clicker_rate * 100.0) << "%";
    f.summary = msg.str();

    f.evidence["total_recipients"]    = s.total;
    f.evidence["clicks"]              = s.clicks;
    f.evidence["repeat_clickers"]     = s.repeat_clickers;
    f.evidence["reported"]            = s.reported;
    f.evidence["click_rate"]          = s.click_rate;
    f.evidence["repeat_clicker_rate"] = s.repeat_clicker_rate;
    f.evidence["reported_rate"]       = s.reported_rate;
    f.evidence["awareness_risk_score"] = s.awareness_risk_score;
    return f;
}

} // namespace ntg
