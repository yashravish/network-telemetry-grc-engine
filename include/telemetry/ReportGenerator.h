// ReportGenerator.h - builds the single-file Markdown client deliverable.
#pragma once

#include "telemetry/RiskRegisterEngine.h"
#include "telemetry/VendorRiskEngine.h"
#include <optional>
#include <ostream>
#include <string>

namespace ntg {

struct ReportInputs {
    std::string engagement_name = "Network Telemetry & GRC Assessment";
    std::string environment;         // e.g. "lab-1 / Ubuntu 22.04 / NIC eth0"
    std::string run_window;          // human-readable time window
    const RiskRegisterEngine* risk_register = nullptr;
    std::optional<VendorAssessment> vendor;
    std::optional<double> awareness_risk_score; // from PhishingModule
    std::size_t phishing_total_recipients = 0;
    std::size_t phishing_clickers = 0;
};

class ReportGenerator {
public:
    static void write_markdown(const ReportInputs& in, std::ostream& os);
    static void write_markdown_to(const ReportInputs& in, const std::string& path);
};

} // namespace ntg
