// VendorRiskEngine.h - consumes a vendor questionnaire, produces a weighted score
// and a narrative due-diligence summary. The questionnaire schema is:
//
// {
//   "vendor": "Acme SaaS",
//   "weights": { "mfa": 0.20, "encryption_at_rest": 0.15, ... },
//   "answers": { "mfa": "yes", "encryption_at_rest": "partial", ... },
//   "notes":   { "mfa": "SSO via Okta, MFA enforced for admins only" }
// }
//
// Weights must sum to 1.0 (we validate). Answers map to numeric scores:
//   yes=1.0, partial=0.5, no=0.0, unknown=0.0 (penalised as missing evidence).
#pragma once

#include <cstddef>
#include <nlohmann/json.hpp>
#include <ostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntg {

struct VendorFinding {
    std::string control;
    std::string answer;
    double weight = 0.0;
    double contribution = 0.0;  // weight * numeric(answer)
    std::string note;
    bool weakness = false;      // flagged as a gap requiring follow-up
};

struct VendorAssessment {
    std::string vendor;
    double overall_score = 0.0; // 0.0 - 1.0
    std::string risk_tier;      // low / moderate / elevated / high
    std::vector<VendorFinding> findings;
    std::vector<std::string> due_diligence_notes;
};

class VendorRiskEngine {
public:
    // Loads a questionnaire and evaluates it. Throws on schema errors.
    static VendorAssessment assess_from_file(const std::string& path);

    // Direct-object overload used in tests.
    static VendorAssessment assess(const nlohmann::json& questionnaire);

    static void export_markdown(const VendorAssessment& a, std::ostream& os);
};

} // namespace ntg
