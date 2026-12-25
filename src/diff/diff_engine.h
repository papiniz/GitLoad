#pragma once

#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"

#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace gitload::diff {

struct DiffLine {
    char type = ' '; // ' ' context, '-' removed, '+' added
    int old_line = 0;
    int new_line = 0;
    std::string text; // ALWAYS redacted for secret lines!
};

struct FileDiffReport {
    std::string original_path;
    std::string destination_path;
    uint64_t original_size = 0;
    uint64_t final_size = 0;
    std::string operation; // included | excluded | modified | sanitized | kept_despite_warning | remote_delete
    std::string reason;
    std::string finding_ref;
    std::string status;
    bool is_binary = false;
    std::vector<DiffLine> lines;
    std::string unified_text;
};

struct DiffSummary {
    int files_selected = 0;
    int files_included = 0;
    int files_excluded = 0;
    int files_modified = 0;
    int sensitive_findings = 0;
    int secrets_sanitized = 0;
    int unnecessary_files_excluded = 0;
    int files_deleted_remotely = 0;
    uint64_t total_original_size = 0;
    uint64_t final_publishing_size = 0;
};

struct FullDiffReport {
    DiffSummary summary;
    scanner::CertSummary cert_summary;
    std::vector<FileDiffReport> file_diffs;
};

class DiffEngine {
public:
    // Myers line-level diff with secret redaction on removed/context lines.
    static std::vector<DiffLine> compute_line_diff(const std::string& before,
                                                   const std::string& after,
                                                   bool redact_secrets = true);

    static std::string to_unified_text(const std::string& path, const std::vector<DiffLine>& lines);

    static FullDiffReport build_report(
        const sanitizer::StagingManager& staging,
        const scanner::ScanReport& scan,
        const std::vector<std::string>& remote_deletes = {});

    static nlohmann::json report_to_json(const FullDiffReport& r);
};

} // namespace gitload::diff
