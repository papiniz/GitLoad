#include "sanitizer/sanitizer_engine.h"
#include "core/path_utils.h"

#include <algorithm>
#include <set>
#include <sstream>
#include <unordered_set>

namespace gitload::sanitizer {

nlohmann::json BulkCleanReport::to_json() const {
    return {
        {"files_excluded", files_excluded},
        {"secrets_sanitized", secrets_sanitized},
        {"paths_anonymized", paths_anonymized},
        {"duplicates_excluded", duplicates_excluded},
        {"certs_excluded", certs_excluded},
        {"bytes_saved", bytes_saved},
        {"gitignore_generated", gitignore_generated},
        {"git_history_revocation_warning", git_history_revocation_warning},
        {"actions", actions}
    };
}

CleanupResult SanitizerEngine::apply_policy(
    StagingManager& staging,
    const scanner::ScanReport& scan,
    CleaningPolicy policy) {

    CleanupResult res;
    if (policy == CleaningPolicy::ManualCleanup) {
        res.notes.push_back("Manual cleanup mode: no automatic exclusions or edits were applied.");
        return res;
    }

    std::unordered_set<std::string> handled_files;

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
            if ((f.category == scanner::FindingCategory::SensitiveFile || f.category == scanner::FindingCategory::DangerousConfig) &&
                f.suggested_action == "exclude") {
                if (staging.exclude_file(f.repo_path, f.description, f.id)) {
                    res.files_excluded++;
                    handled_files.insert(f.repo_path);
                    if (scan.inside_git_repo) res.git_history_revocation_warning = true;
                }
            } else if ((f.category == scanner::FindingCategory::Secret || f.category == scanner::FindingCategory::CustomRule) &&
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

BuildFilterResult SanitizerEngine::apply_build_filter(
    StagingManager& staging,
    const scanner::ScanReport& scan,
    bool include_distributables) {

    BuildFilterResult res;
    for (const auto& fm : scan.files) {
        if (fm.build_kind == scanner::BuildArtifactKind::None) continue;

        if (fm.build_kind == scanner::BuildArtifactKind::BuildLog) {
            staging.exclude_file(fm.repo_path, "Build logs are always excluded from build artifact inclusion.");
            res.logs_kept_excluded++;
            res.excluded_artifacts++;
            continue;
        }

        bool is_distributable =
            fm.build_kind == scanner::BuildArtifactKind::DistributableBinary ||
            fm.build_kind == scanner::BuildArtifactKind::Installer ||
            fm.build_kind == scanner::BuildArtifactKind::RuntimeDependency;

        if (is_distributable && include_distributables) {
            auto it = staging.files().find(fm.repo_path);
            if (it != staging.files().end() && it->second.op == StagedOp::Excluded) {
                staging.restore_file(fm.repo_path);
            }
            res.included_distributables++;
        } else {
            staging.exclude_file(fm.repo_path, "Build artifact policy: " + fm.purpose_reason);
            res.excluded_artifacts++;
        }
    }
    return res;
}

BulkCleanReport SanitizerEngine::sanitize_all_secrets(
    StagingManager& staging,
    const scanner::ScanReport& scan) {

    BulkCleanReport rep;
    uint64_t before = staging.get_staging_stats(scan).final_bytes;

    for (const auto& f : scan.findings) {
        auto it = staging.files().find(f.repo_path);
        if (it == staging.files().end() || it->second.op == StagedOp::Excluded) continue;

        if ((f.category == scanner::FindingCategory::SensitiveFile ||
             f.category == scanner::FindingCategory::DangerousConfig) &&
            f.suggested_action == "exclude") {
            if (staging.exclude_file(f.repo_path, "Auto-sanitized sensitive file: " + f.rule_name, f.id)) {
                rep.files_excluded++;
                rep.actions.push_back("Excluded sensitive file: " + f.repo_path);
                if (scan.inside_git_repo) rep.git_history_revocation_warning = true;
            }
            continue;
        }

        if ((f.category == scanner::FindingCategory::Secret ||
             f.category == scanner::FindingCategory::CustomRule) &&
            f.suggested_action == "replace_secret" && f.line > 0) {
            std::string ph = f.suggested_placeholder.empty() ? "YOUR_SECRET_HERE" : f.suggested_placeholder;
            if (staging.replace_secret_on_line(f.repo_path, f.line, ph, "Sanitized " + f.rule_name, f.id)) {
                rep.secrets_sanitized++;
                rep.actions.push_back("Replaced " + f.rule_name + " in " + f.repo_path + ":" + std::to_string(f.line));
                if (scan.inside_git_repo) rep.git_history_revocation_warning = true;
            }
        }
    }

    uint64_t after = staging.get_staging_stats(scan).final_bytes;
    rep.bytes_saved = before > after ? (before - after) : 0;
    return rep;
}

BulkCleanReport SanitizerEngine::clean_junk_and_build_artifacts(
    StagingManager& staging,
    const scanner::ScanReport& scan,
    bool include_distributables) {

    BulkCleanReport rep;
    uint64_t before = staging.get_staging_stats(scan).final_bytes;

    for (const auto& fm : scan.files) {
        auto it = staging.files().find(fm.repo_path);
        if (it == staging.files().end() || it->second.op == StagedOp::Excluded) continue;

        bool is_log = fm.build_kind == scanner::BuildArtifactKind::BuildLog;
        bool is_dist = fm.build_kind == scanner::BuildArtifactKind::DistributableBinary ||
                       fm.build_kind == scanner::BuildArtifactKind::Installer ||
                       fm.build_kind == scanner::BuildArtifactKind::RuntimeDependency;
        bool should_exclude =
            fm.is_broken_symlink ||
            is_log ||
            fm.purpose == scanner::FilePurpose::Temporary ||
            fm.purpose == scanner::FilePurpose::DevelopmentOnly ||
            (fm.purpose == scanner::FilePurpose::BuildArtifact && !(include_distributables && is_dist));

        if (should_exclude) {
            std::string reason = fm.is_broken_symlink ? "Broken symbolic link." : fm.purpose_reason;
            if (staging.exclude_file(fm.repo_path, reason)) {
                rep.files_excluded++;
                rep.actions.push_back("Excluded artifact/junk: " + fm.repo_path);
            }
        }
    }

    uint64_t after = staging.get_staging_stats(scan).final_bytes;
    rep.bytes_saved = before > after ? (before - after) : 0;
    return rep;
}

BulkCleanReport SanitizerEngine::anonymize_all_local_paths(
    StagingManager& staging,
    const scanner::ScanReport& scan) {

    BulkCleanReport rep;
    for (const auto& fm : scan.files) {
        if (fm.is_binary) continue;
        auto it = staging.files().find(fm.repo_path);
        if (it == staging.files().end() || it->second.op == StagedOp::Excluded) continue;
        int n = staging.anonymize_local_paths_in_file(fm.repo_path);
        if (n > 0) {
            rep.paths_anonymized += n;
            rep.actions.push_back("Anonymized " + std::to_string(n) + " local path(s) in " + fm.repo_path);
        }
    }
    return rep;
}

BulkCleanReport SanitizerEngine::deduplicate_staged_files(
    StagingManager& staging,
    const scanner::ScanReport& scan) {

    BulkCleanReport rep;
    uint64_t before = staging.get_staging_stats(scan).final_bytes;

    for (const auto& fm : scan.files) {
        if (fm.duplicate_of.empty()) continue;
        auto it = staging.files().find(fm.repo_path);
        if (it == staging.files().end() || it->second.op == StagedOp::Excluded) continue;
        if (staging.exclude_file(fm.repo_path, "Duplicate content of " + fm.duplicate_of)) {
            rep.duplicates_excluded++;
            rep.files_excluded++;
            rep.actions.push_back("Excluded duplicate: " + fm.repo_path + " (same as " + fm.duplicate_of + ")");
        }
    }

    uint64_t after = staging.get_staging_stats(scan).final_bytes;
    rep.bytes_saved = before > after ? (before - after) : 0;
    return rep;
}

BulkCleanReport SanitizerEngine::generate_smart_gitignore(
    StagingManager& staging,
    const scanner::ScanReport& scan) {

    BulkCleanReport rep;
    bool has_cpp = false, has_node = false, has_py = false, has_rust = false, has_go = false, has_dotnet = false;

    for (const auto& fm : scan.files) {
        std::string l = path_utils::to_lower_ascii(fm.repo_path);
        std::string ext = fm.extension;
        if (ext == ".cpp" || ext == ".c" || ext == ".h" || ext == ".hpp" || ext == ".vcxproj" || ext == ".sln" || ext == ".sys" || l.find("cmakelists.txt") != std::string::npos) has_cpp = true;
        if (ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || l.find("package.json") != std::string::npos) has_node = true;
        if (ext == ".py" || l.find("requirements.txt") != std::string::npos || l.find("pyproject.toml") != std::string::npos) has_py = true;
        if (ext == ".rs" || l.find("cargo.toml") != std::string::npos) has_rust = true;
        if (ext == ".go" || l.find("go.mod") != std::string::npos) has_go = true;
        if (ext == ".cs" || ext == ".csproj") has_dotnet = true;
    }

    std::vector<std::string> wanted = {
        ".env", ".env.*", "!.env.example", "!.env.template",
        "*.log", "*.tmp", "*.bak", "*.swp", "*.dmp", "*.mdmp",
        "Thumbs.db", ".DS_Store", "desktop.ini",
        "*.pfx", "*.p12", "*.key", "*.pem", "id_rsa", "id_ed25519",
        "terraform.tfstate", "terraform.tfstate.*", "*.tfvars"
    };

    if (has_cpp) {
        for (const char* e : {"build/", "out/", "x64/", "x86/", "Debug/", "Release/", ".vs/",
                              "CMakeFiles/", "CMakeCache.txt", "*.obj", "*.o", "*.pch", "*.pdb",
                              "*.ilk", "*.exp", "*.idb", "*.tlog", "*.lastbuildstate", "*.sbr",
                              "*.bsc", "*.ipch", "*.aps", "*.ncb", "*.suo", "*.user", "*.vcxproj.user"}) {
            wanted.push_back(e);
        }
    }
    if (has_node) {
        for (const char* e : {"node_modules/", "dist/", ".next/", ".nuxt/", ".turbo/", "coverage/", "npm-debug.log*"}) {
            wanted.push_back(e);
        }
    }
    if (has_py) {
        for (const char* e : {"__pycache__/", "*.py[cod]", ".venv/", "venv/", ".pytest_cache/", ".mypy_cache/", ".ruff_cache/"}) {
            wanted.push_back(e);
        }
    }
    if (has_rust) {
        wanted.push_back("target/");
    }
    if (has_go) {
        wanted.push_back("bin/");
    }
    if (has_dotnet) {
        for (const char* e : {"bin/", "obj/", "*.user", "*.suo", ".vs/"}) {
            wanted.push_back(e);
        }
    }

    std::string existing;
    if (auto cur = staging.read_staged_text(".gitignore")) {
        existing = *cur;
    }

    std::set<std::string> present;
    std::istringstream iss(existing);
    std::string ln;
    while (std::getline(iss, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        present.insert(path_utils::trim(ln));
    }

    std::vector<std::string> added;
    for (const auto& w : wanted) {
        if (!present.count(w)) {
            added.push_back(w);
            present.insert(w);
        }
    }

    if (added.empty() && staging.files().count(".gitignore")) {
        rep.actions.push_back(".gitignore already covers all detected patterns.");
        return rep;
    }

    std::string next = existing;
    if (!next.empty() && next.back() != '\n') next.push_back('\n');
    if (!existing.empty()) next.push_back('\n');
    next += "# Generated by GitLoad\n";
    for (const auto& a : added) {
        next += a + "\n";
    }

    if (!staging.is_active()) staging.create_session();
    if (staging.files().count(".gitignore") == 0) {
        StagedFile sf;
        sf.repo_path = ".gitignore";
        sf.original_local_path = "";
        sf.op = StagedOp::Modified;
        sf.reason = "Generated smart .gitignore in staging.";
        staging.files_mut()[".gitignore"] = sf;
    }
    if (staging.write_staged_content(".gitignore", next, "Updated .gitignore with smart project rules")) {
        rep.gitignore_generated = true;
        rep.actions.push_back("Generated .gitignore with " + std::to_string(added.size()) + " rule(s) in staging.");
    }
    return rep;
}

BulkCleanReport SanitizerEngine::run_full_auto_clean(
    StagingManager& staging,
    scanner::ScanReport& scan,
    bool include_distributables) {

    BulkCleanReport total;
    uint64_t before = staging.get_staging_stats(scan).final_bytes;

    auto junk = clean_junk_and_build_artifacts(staging, scan, include_distributables);
    total.files_excluded += junk.files_excluded;
    total.actions.insert(total.actions.end(), junk.actions.begin(), junk.actions.end());

    auto sec = sanitize_all_secrets(staging, scan);
    total.files_excluded += sec.files_excluded;
    total.secrets_sanitized += sec.secrets_sanitized;
    total.git_history_revocation_warning |= sec.git_history_revocation_warning;
    total.actions.insert(total.actions.end(), sec.actions.begin(), sec.actions.end());

    int certs = apply_cert_filter(staging, scan.cert_findings, scanner::CertFilterMode::ExcludePrivateKeysOnly, {});
    scan.cert_summary = scanner::CertFilter::summarize(scan.cert_findings);
    total.certs_excluded += certs;
    if (certs > 0) total.actions.push_back("Excluded " + std::to_string(certs) + " private-key certificate file(s).");

    auto dup = deduplicate_staged_files(staging, scan);
    total.duplicates_excluded += dup.duplicates_excluded;
    total.files_excluded += dup.duplicates_excluded;
    total.actions.insert(total.actions.end(), dup.actions.begin(), dup.actions.end());

    auto paths = anonymize_all_local_paths(staging, scan);
    total.paths_anonymized += paths.paths_anonymized;
    total.actions.insert(total.actions.end(), paths.actions.begin(), paths.actions.end());

    uint64_t after = staging.get_staging_stats(scan).final_bytes;
    total.bytes_saved = before > after ? (before - after) : 0;
    return total;
}

}
