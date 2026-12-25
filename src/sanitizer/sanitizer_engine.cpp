#include "sanitizer/sanitizer_engine.h"

#include <algorithm>
#include <unordered_set>

namespace gitload::sanitizer {

CleanupResult SanitizerEngine::apply_policy(
    StagingManager& staging,
    const scanner::ScanReport& scan,
    CleaningPolicy policy) {

    CleanupResult res;
    if (policy == CleaningPolicy::ManualCleanup) {
        res.notes.push_back("Manual cleanup mode: no automatic exclusions or edits were applied.");
        return res;
    }

    // Track lines already replaced per file (avoid shifting issues)
    std::unordered_set<std::string> handled_files;

    // Safe automatic exclusions: strictly Temporary & DevelopmentOnly (NEVER source/unknown!)
    for (const auto& fm : scan.files) {
        if (fm.purpose == scanner::FilePurpose::Temporary ||
            fm.purpose == scanner::FilePurpose::DevelopmentOnly) {
            if (staging.exclude_file(fm.repo_path, fm.purpose_reason)) {
                res.files_excluded++;
                handled_files.insert(fm.repo_path);
            }
        }
    }

    if (policy == CleaningPolicy::RecommendedCleanup) {
        // Also exclude build artifacts, broken symlinks, and known sensitive files (.env, credentials, etc.)
        for (const auto& fm : scan.files) {
            if (handled_files.count(fm.repo_path)) continue;
            if (fm.purpose == scanner::FilePurpose::BuildArtifact || fm.is_broken_symlink) {
                if (staging.exclude_file(fm.repo_path, fm.is_broken_symlink ? "Broken symbolic link." : fm.purpose_reason)) {
                    res.files_excluded++;
                    handled_files.insert(fm.repo_path);
                }
            }
        }
        for (const auto& f : scan.findings) {
            if (handled_files.count(f.repo_path)) continue;
            if (f.category == scanner::FindingCategory::SensitiveFile && f.suggested_action == "exclude") {
                if (staging.exclude_file(f.repo_path, f.description, f.id)) {
                    res.files_excluded++;
                    handled_files.insert(f.repo_path);
                    if (scan.inside_git_repo) res.git_history_revocation_warning = true;
                }
            } else if (f.category == scanner::FindingCategory::Secret &&
                       f.line > 0 &&
                       f.suggested_action == "replace_secret" &&
                       !f.suggested_placeholder.empty()) {
                if (staging.replace_secret_on_line(f.repo_path, f.line, f.suggested_placeholder, f.description, f.id)) {
                    res.secrets_sanitized++;
                    if (scan.inside_git_repo) res.git_history_revocation_warning = true;
                }
            } else if (f.severity == scanner::Severity::Critical || f.severity == scanner::Severity::High) {
                res.warnings_flagged++;
                if (scan.inside_git_repo && f.category == scanner::FindingCategory::Secret) {
                    res.git_history_revocation_warning = true;
                }
            }
        }
    }

    if (res.git_history_revocation_warning) {
        res.notes.push_back(
            "Warning: Removing a secret from the next commit does NOT erase it from existing Git history. "
            "If this credential was ever committed or pushed before, revoke and rotate it immediately.");
    }
    return res;
}

int SanitizerEngine::apply_cert_filter(
    StagingManager& staging,
    std::vector<scanner::CertFinding>& cert_findings,
    scanner::CertFilterMode mode,
    const std::unordered_map<std::string, scanner::CertDecision>& overrides) {

    int excluded = 0;
    for (auto& cf : cert_findings) {
        cf.decision = scanner::CertFilter::evaluate_decision(cf, mode, overrides);
        if (cf.decision == scanner::CertDecision::Exclude) {
            if (staging.exclude_file(cf.repo_path,
                                     "Certificate filter policy (" + scanner::CertFilter::mode_to_string(mode) + "): " + cf.reason,
                                     cf.id)) {
                excluded++;
            }
        } else if (cf.decision == scanner::CertDecision::Include ||
                   cf.decision == scanner::CertDecision::ManualApprove) {
            auto it = staging.files().find(cf.repo_path);
            if (it != staging.files().end() && it->second.op == StagedOp::Excluded) {
                staging.restore_file(cf.repo_path);
            }
        }
    }
    return excluded;
}

} // namespace gitload::sanitizer
