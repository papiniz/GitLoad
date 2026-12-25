#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>
#include <vector>

namespace gitload::scanner {

enum class CertCategory {
    None,
    PrivateKey,
    PublicKey,
    PrivateKeyContainer,
    PublicCertificate,
    CertificateSigningRequest,
    CertificateChain,
    CodeSigningCertificate,
    ApplicationSigningMaterial,
    UnknownCryptographicFile
};

enum class CertFilterMode {
    IncludeAll,
    ExcludeAll,
    SelectIndividual,
    ExcludePrivateKeysOnly,
    ExcludeSigningCerts,
    ExcludeCertBundles,
    ManualReview
};

enum class CertDecision {
    Include,
    Exclude,
    ManualApprove,
    PendingReview
};

struct CertFinding {
    std::string id;
    std::string local_path;
    std::string repo_path;
    std::string extension;
    uint64_t size_bytes = 0;
    CertCategory category = CertCategory::UnknownCryptographicFile;
    bool contains_private_key = false;
    bool detected_by_content = false;
    bool detected_by_extension = false;
    std::string severity; // "critical" | "high" | "medium" | "info"
    std::string reason;
    std::string warning;  // non-empty if private key or signing material
    CertDecision decision = CertDecision::PendingReview;
};

struct CertSummary {
    int detected_certificate_files = 0;
    int detected_private_key_files = 0;
    int included_files = 0;
    int excluded_files = 0;
    int manually_approved_files = 0;
    int unknown_crypto_files = 0;
    int pending_review_files = 0;
};

class CertFilter {
public:
    static bool is_cert_extension(const std::string& ext_lower);
    static std::string category_to_string(CertCategory c);
    static std::string mode_to_string(CertFilterMode m);
    static CertFilterMode mode_from_string(const std::string& s);
    static std::string decision_to_string(CertDecision d);
    static CertDecision decision_from_string(const std::string& s);

    // Inspect a file strictly without ever returning raw private key material.
    static std::optional<CertFinding> inspect_file(
        const std::string& local_path,
        const std::string& repo_path,
        const std::vector<uint8_t>& sample_bytes,
        uint64_t full_size_bytes);

    // Compute default decision for a finding given the user-selected optional mode.
    // Note: GitLoad NEVER silently excludes certificate files without explicit policy.
    static CertDecision evaluate_decision(
        const CertFinding& finding,
        CertFilterMode mode,
        const std::unordered_map<std::string, CertDecision>& manual_overrides);

    static CertSummary summarize(const std::vector<CertFinding>& findings);
    static nlohmann::json finding_to_json(const CertFinding& f);
    static nlohmann::json summary_to_json(const CertSummary& s);
};

} // namespace gitload::scanner
