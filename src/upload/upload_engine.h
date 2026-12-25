#pragma once

#include "auth/github_auth.h"
#include "core/database.h"
#include "github/repo_manager.h"
#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"

#include <atomic>
#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>
#include <vector>

namespace gitload::upload {

enum class UploadMode {
    PreserveExisting,
    ReplaceMatching,
    SyncDirectory,
    ReplaceRepository
};

struct GateCheckItem {
    std::string name;
    bool passed = true;
    std::string detail;
};

struct FinalGateReport {
    bool passed = false;
    bool blocked = true;
    int unresolved_criticals = 0;
    std::vector<GateCheckItem> checks;
    scanner::ScanReport rescan_report;
};

struct PublishPlan {
    std::string owner;
    std::string repo;
    std::string branch;
    UploadMode mode = UploadMode::PreserveExisting;
    std::string sync_remote_dir; // for SyncDirectory mode
    std::string preview_head_sha;
    std::string preview_tree_sha;
    bool empty_repo = false;
    std::vector<std::string> files_to_add;
    std::vector<std::string> files_to_modify;
    std::vector<std::string> files_to_delete;
    uint64_t estimated_size = 0;
    bool requires_git_lfs = false;
};

struct PublishResult {
    bool ok = false;
    bool remote_verified = false;
    bool conflict_detected = false;
    bool gate_blocked = false;
    std::string commit_sha;
    std::string commit_url;
    std::string error;
    int64_t history_id = 0;
};

class UploadEngine {
public:
    UploadEngine(auth::GitHubAuth& auth, github::RepoManager& repos, core::Database& db);

    static std::string mode_to_string(UploadMode m);
    static UploadMode mode_from_string(const std::string& s);

    // Compute exact add/modify/delete plan against a previewed remote tree snapshot.
    static PublishPlan build_plan(
        const std::string& owner,
        const std::string& repo,
        const std::string& branch,
        UploadMode mode,
        const std::string& sync_remote_dir,
        const github::RemoteTreeSnapshot& remote_snap,
        const sanitizer::StagingManager& staging);

    // Mandatory second security scan executed on the exact isolated staging content.
    static FinalGateReport run_final_security_gate(
        const sanitizer::StagingManager& staging,
        const std::vector<core::CustomSecretRule>& custom_rules,
        const std::vector<core::IgnoreRule>& ignore_rules,
        scanner::CertFilterMode cert_mode,
        const std::unordered_map<std::string, scanner::CertDecision>& cert_overrides,
        bool remote_changed,
        bool has_unreviewed_changes = false,
        bool allow_lfs_for_oversized = true);

    // Execute atomic publish via Git Data API (or Git CLI+LFS if needed).
    // Verifies remote HEAD SHA hasn't drifted since preview, then verifies commit post-publish.
    PublishResult publish(
        const PublishPlan& plan,
        const sanitizer::StagingManager& staging,
        const FinalGateReport& gate,
        const std::string& commit_message,
        bool explicit_override_criticals = false,
        bool confirm_destructive = false,
        std::function<void(int percent, const std::string& stage)> on_progress = nullptr,
        std::atomic<bool>* cancel_flag = nullptr);

    static nlohmann::json plan_to_json(const PublishPlan& p);
    static nlohmann::json gate_to_json(const FinalGateReport& g);

private:
    std::map<std::string, std::string> headers() const;
    auth::GitHubAuth& auth_;
    github::RepoManager& repos_;
    core::Database& db_;
};

} // namespace gitload::upload
