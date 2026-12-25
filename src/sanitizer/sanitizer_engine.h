#pragma once

#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"

#include <cstdint>
#include <nlohmann/json.hpp>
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

struct BulkCleanReport {
    int files_excluded = 0;
    int secrets_sanitized = 0;
    int paths_anonymized = 0;
    int duplicates_excluded = 0;
    int certs_excluded = 0;
    uint64_t bytes_saved = 0;
    bool gitignore_generated = false;
    bool git_history_revocation_warning = false;
    std::vector<std::string> actions;
    nlohmann::json to_json() const;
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

    static BulkCleanReport sanitize_all_secrets(
        StagingManager& staging,
        const scanner::ScanReport& scan);

    static BulkCleanReport clean_junk_and_build_artifacts(
        StagingManager& staging,
        const scanner::ScanReport& scan,
        bool include_distributables = false);

    static BulkCleanReport anonymize_all_local_paths(
        StagingManager& staging,
        const scanner::ScanReport& scan);

    static BulkCleanReport deduplicate_staged_files(
        StagingManager& staging,
        const scanner::ScanReport& scan);

    static BulkCleanReport generate_smart_gitignore(
        StagingManager& staging,
        const scanner::ScanReport& scan);

    static BulkCleanReport run_full_auto_clean(
        StagingManager& staging,
        scanner::ScanReport& scan,
        bool include_distributables = false);
};

}
