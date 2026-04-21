#include "telemetry/ReportGenerator.h"

#include <fstream>
#include <iostream>
#include <stdexcept>

namespace ntg {

namespace {
void severity_counts(const std::vector<RiskEntry>& rs, std::size_t& high, std::size_t& med, std::size_t& low) {
    high = med = low = 0;
    for (const auto& r : rs) {
        switch (r.severity) {
            case Severity::Critical:
            case Severity::High:   ++high; break;
            case Severity::Medium: ++med;  break;
            default:               ++low;  break;
        }
    }
}
} // namespace

void ReportGenerator::write_markdown(const ReportInputs& in, std::ostream& os) {
    if (in.risk_register == nullptr) {
        throw std::runtime_error("ReportGenerator: risk_register is required");
    }
    auto entries = in.risk_register->snapshot();

    std::size_t high=0, med=0, low=0;
    severity_counts(entries, high, med, low);

    os << "# " << in.engagement_name << "\n\n";
    os << "- **Environment**: " << (in.environment.empty() ? "n/a" : in.environment) << "\n";
    os << "- **Run window**: "  << (in.run_window.empty()  ? "n/a" : in.run_window)  << "\n\n";

    os << "## Executive Summary\n\n";
    os << "This engagement exercised the telemetry pipeline against the listed "
          "environment and produced "
       << entries.size()
       << " distinct risk register entries (" << high << " high/critical, "
       << med << " medium, " << low << " low/info). ";
    if (in.vendor) {
        os << "A vendor risk assessment for **" << in.vendor->vendor
           << "** was also performed and scored " << in.vendor->overall_score
           << " (" << in.vendor->risk_tier << "). ";
    }
    if (in.awareness_risk_score) {
        os << "Phishing awareness input produced a composite awareness risk score of "
           << *in.awareness_risk_score << " across "
           << in.phishing_total_recipients << " recipients ("
           << in.phishing_clickers << " clickers). ";
    }
    os << "Findings map to NIST CSF and ISO 27001 controls; recommended "
          "remediations are listed per entry.\n\n";

    os << "## Findings Summary\n\n";
    os << "| Severity | Count |\n|---|---:|\n";
    os << "| High / Critical | " << high << " |\n";
    os << "| Medium          | " << med  << " |\n";
    os << "| Low / Info      | " << low  << " |\n\n";

    os << "## Risk Register\n\n";
    in.risk_register->export_markdown(os);

    if (in.vendor) {
        os << "\n";
        VendorRiskEngine::export_markdown(*in.vendor, os);
    }

    os << "\n## Prioritised Remediation Recommendations\n\n";
    std::size_t rank = 1;
    for (const auto& r : entries) {
        if (r.severity == Severity::High || r.severity == Severity::Critical) {
            os << rank++ << ". **" << r.finding << "** (" << r.risk_id << "): "
               << (r.recommended_remediation.empty()
                     ? std::string("Tune detection thresholds, investigate source, and escalate per IR plan.")
                     : r.recommended_remediation)
               << "\n";
        }
    }
    if (rank == 1) {
        os << "No high or critical risks recorded during this run.\n";
    }

    os << "\n## Limitations\n\n"
       << "- Detections reflect the traffic observed during the run window only. "
          "Longer observation windows are required for baselining and slow-scan detection.\n"
       << "- Findings are based on libpcap-captured, unencrypted layer-3/4 metadata. "
          "Encrypted payload content is not inspected.\n"
       << "- Control mappings are as configured in `configs/compliance-mapping.json`. "
          "A compliance team should validate them against the target framework revision.\n";
}

void ReportGenerator::write_markdown_to(const ReportInputs& in, const std::string& path) {
    if (path == "-") { write_markdown(in, std::cout); return; }
    std::ofstream f(path);
    if (!f.good()) throw std::runtime_error("cannot open report file: " + path);
    write_markdown(in, f);
}

} // namespace ntg
