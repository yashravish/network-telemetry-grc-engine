// PhishingModule.h - optional awareness scoring from campaign CSV.
//
// Expected CSV schema (header required):
//   recipient,sent_at,opened,clicked,reported,repeat_clicker
// Each non-header row is one recipient per simulated campaign.
//
// We compute: click_rate, repeat_clicker_rate, reported_rate, and a single
// composite awareness_risk_score in [0,1] where higher is worse. The score is
// converted to a Finding so it lands in the same risk register as network
// findings.
#pragma once

#include "telemetry/Finding.h"
#include <optional>
#include <string>

namespace ntg {

struct AwarenessStats {
    std::size_t total = 0;
    std::size_t clicks = 0;
    std::size_t repeat_clickers = 0;
    std::size_t reported = 0;
    double click_rate = 0.0;
    double repeat_clicker_rate = 0.0;
    double reported_rate = 0.0;
    double awareness_risk_score = 0.0;
};

class PhishingModule {
public:
    // Returns nullopt if the file cannot be opened (optional module).
    static std::optional<AwarenessStats> load_csv(const std::string& path);

    static Finding to_finding(const AwarenessStats& s);
};

} // namespace ntg
