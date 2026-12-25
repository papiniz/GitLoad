#pragma once

#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace gitload::sanitizer {

enum class CleaningPolicy {
    AutomaticSafeExclusions,
    RecommendedCleanup,
    ManualCleanup
};

struct CleanupResult {
    int files_excluded = 0;
    int secrets_sanitized = 0;
    int cert_files_excluded = 0;
    int warnings_flagged = 0;
    std::vector<std::string> notes;
    bool git_history_revocation_warning = false;
};

struct BuildFilterResult {
    int included_distributables = 0;
    int excluded_artifacts = 0;
    int logs_kept_excluded = 0;
};

class SanitizerEngine {
public:
    static CleanupResult apply_policy(
        StagingManager& staging,
        const scanner::ScanReport& scan,
        CleaningPolicy policy);

    static int apply_cert_filter(
        StagingManager& staging,
        std::vector<scanner::CertFinding>& cert_findings,
        scanner::CertFilterMode mode,
        const std::unordered_map<std::string, scanner::CertDecision>& overrides);

    static BuildFilterResult apply_build_filter(
        StagingManager& staging,
        const scanner::ScanReport& scan,
        bool include_distributables);
};

}
