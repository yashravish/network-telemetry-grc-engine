#include "telemetry/VendorRiskEngine.h"

#include <cmath>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace ntg {

namespace {
double numeric(const std::string& ans) {
    if (ans == "yes")     return 1.0;
    if (ans == "partial") return 0.5;
    if (ans == "no")      return 0.0;
    return 0.0; // unknown / missing
}

std::string tier_for(double score) {
    if (score >= 0.85) return "low";
    if (score >= 0.65) return "moderate";
    if (score >= 0.45) return "elevated";
    return "high";
}
} // namespace

VendorAssessment VendorRiskEngine::assess(const nlohmann::json& q) {
    if (!q.contains("weights") || !q["weights"].is_object()) {
        throw std::runtime_error("vendor questionnaire: 'weights' object required");
    }
    if (!q.contains("answers") || !q["answers"].is_object()) {
        throw std::runtime_error("vendor questionnaire: 'answers' object required");
    }

    VendorAssessment a;
    a.vendor = q.value("vendor", std::string("(unnamed vendor)"));

    double weight_sum = 0.0;
    for (auto it = q["weights"].begin(); it != q["weights"].end(); ++it) {
        weight_sum += it.value().get<double>();
    }
    if (std::abs(weight_sum - 1.0) > 0.01) {
        std::ostringstream s;
        s << "vendor questionnaire: weights must sum to 1.0 (got " << weight_sum << ")";
        throw std::runtime_error(s.str());
    }

    const auto& notes = q.contains("notes") ? q["notes"] : nlohmann::json::object();

    for (auto it = q["weights"].begin(); it != q["weights"].end(); ++it) {
        VendorFinding vf;
        vf.control = it.key();
        vf.weight  = it.value().get<double>();
        vf.answer  = q["answers"].value(vf.control, std::string("unknown"));
        vf.note    = notes.value(vf.control, std::string(""));
        const double num = numeric(vf.answer);
        vf.contribution = num * vf.weight;
        vf.weakness = (vf.answer == "no" || vf.answer == "unknown" || vf.answer == "partial");
        a.overall_score += vf.contribution;
        a.findings.push_back(std::move(vf));
    }

    a.risk_tier = tier_for(a.overall_score);

    // Due-diligence narrative: one note per weakness so the consultant does not
    // have to re-read the raw answers during a client conversation.
    for (const auto& f : a.findings) {
        if (!f.weakness) continue;
        std::ostringstream s;
        s << "Follow up on '" << f.control << "': answer was '" << f.answer
          << "' (weight " << f.weight << ")";
        if (!f.note.empty()) s << ". Vendor note: " << f.note;
        s << ".";
        a.due_diligence_notes.push_back(s.str());
    }
    return a;
}

VendorAssessment VendorRiskEngine::assess_from_file(const std::string& path) {
    std::ifstream in(path);
    if (!in.good()) throw std::runtime_error("cannot open vendor questionnaire: " + path);
    nlohmann::json j;
    in >> j;
    return assess(j);
}

void VendorRiskEngine::export_markdown(const VendorAssessment& a, std::ostream& os) {
    os << "## Vendor Risk Assessment: " << a.vendor << "\n\n";
    os << "- **Overall score**: " << a.overall_score << " (0.0 worst - 1.0 best)\n";
    os << "- **Risk tier**: " << a.risk_tier << "\n\n";
    os << "| Control | Answer | Weight | Contribution | Note |\n";
    os << "|---|---|---:|---:|---|\n";
    for (const auto& f : a.findings) {
        os << "| " << f.control << " | " << f.answer << " | " << f.weight
           << " | " << f.contribution << " | " << f.note << " |\n";
    }
    if (!a.due_diligence_notes.empty()) {
        os << "\n### Due-Diligence Follow-Ups\n\n";
        for (const auto& n : a.due_diligence_notes) {
            os << "- " << n << "\n";
        }
    }
}

} // namespace ntg
