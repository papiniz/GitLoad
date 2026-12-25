#include "upload/upload_engine.h"
#include "core/crypto_utils.h"
#include "core/http_client.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"
#include "git/git_integration.h"
#include "git/lfs_manager.h"

#include <algorithm>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

namespace gitload::upload {

UploadEngine::UploadEngine(auth::GitHubAuth& auth, github::RepoManager& repos, core::Database& db)
    : auth_(auth), repos_(repos), db_(db) {}

std::map<std::string, std::string> UploadEngine::headers() const {
    auto tok = auth_.get_active_token();
    std::map<std::string, std::string> h = {
        {"Accept", "application/vnd.github+json"},
        {"X-GitHub-Api-Version", "2022-11-28"}
    };
    if (tok && !tok->empty()) h["Authorization"] = "Bearer " + *tok;
    return h;
}

std::string UploadEngine::mode_to_string(UploadMode m) {
    switch (m) {
        case UploadMode::PreserveExisting: return "preserve_existing";
        case UploadMode::ReplaceMatching: return "replace_matching";
        case UploadMode::SyncDirectory: return "sync_directory";
        case UploadMode::ReplaceRepository: return "replace_repository";
    }
    return "preserve_existing";
}

UploadMode UploadEngine::mode_from_string(const std::string& s) {
    if (s == "replace_matching") return UploadMode::ReplaceMatching;
    if (s == "sync_directory") return UploadMode::SyncDirectory;
    if (s == "replace_repository") return UploadMode::ReplaceRepository;
    return UploadMode::PreserveExisting;
}

PublishPlan UploadEngine::build_plan(
    const std::string& owner,
    const std::string& repo,
    const std::string& branch,
    UploadMode mode,
    const std::string& sync_remote_dir,
    const github::RemoteTreeSnapshot& remote_snap,
    const sanitizer::StagingManager& staging) {

    PublishPlan plan;
    plan.owner = owner;
    plan.repo = repo;
    plan.branch = branch;
    plan.mode = mode;
    plan.sync_remote_dir = sync_remote_dir;
    plan.preview_head_sha = remote_snap.head_sha;
    plan.preview_tree_sha = remote_snap.tree_sha;
    plan.empty_repo = remote_snap.empty_repo;

    std::unordered_set<std::string> remote_blobs;
    for (const auto& e : remote_snap.entries) {
        if (e.type == "blob") remote_blobs.insert(e.path);
    }

    std::unordered_set<std::string> staged_set;
    for (const auto& [rp, sf] : staging.files()) {
        if (sf.op == sanitizer::StagedOp::Excluded || sf.staged_path.empty()) continue;
        staged_set.insert(rp);
        plan.estimated_size += sf.final_size;
        if (sf.lfs_tracked || sf.final_size > git::LfsManager::kGithubHardBytes) {
            plan.requires_git_lfs = true;
        }
        if (remote_blobs.count(rp)) {
            if (mode == UploadMode::PreserveExisting) {
                // Preserve mode never overwrites existing remote files
                continue;
            }
            plan.files_to_modify.push_back(rp);
        } else {
            plan.files_to_add.push_back(rp);
        }
    }

    if (mode == UploadMode::SyncDirectory) {
        std::string pref = path_utils::trim(sync_remote_dir);
        std::replace(pref.begin(), pref.end(), '\\', '/');
        while (!pref.empty() && pref.front() == '/') pref.erase(pref.begin());
        while (!pref.empty() && pref.back() == '/') pref.pop_back();
        if (!pref.empty()) pref.push_back('/');

        for (const auto& rb : remote_blobs) {
            bool in_dir = pref.empty() ? true : (rb.rfind(pref, 0) == 0);
            if (in_dir && !staged_set.count(rb)) {
                plan.files_to_delete.push_back(rb);
            }
        }
    } else if (mode == UploadMode::ReplaceRepository) {
        for (const auto& rb : remote_blobs) {
            if (!staged_set.count(rb)) {
                plan.files_to_delete.push_back(rb);
            }
        }
    }

    std::sort(plan.files_to_add.begin(), plan.files_to_add.end());
    std::sort(plan.files_to_modify.begin(), plan.files_to_modify.end());
    std::sort(plan.files_to_delete.begin(), plan.files_to_delete.end());
    return plan;
}

FinalGateReport UploadEngine::run_final_security_gate(
    const sanitizer::StagingManager& staging,
    const std::vector<core::CustomSecretRule>& custom_rules,
    const std::vector<core::IgnoreRule>& ignore_rules,
    scanner::CertFilterMode cert_mode,
    const std::unordered_map<std::string, scanner::CertDecision>& cert_overrides,
    bool remote_changed,
    bool has_unreviewed_changes,
    bool allow_lfs_for_oversized) {

    FinalGateReport gate;
    gate.checks.clear();

    // 1. Build discovery from EXACT isolated staging files
    scanner::DiscoveryResult disc;
    int path_traversal_hits = 0;
    int broken_symlinks = 0;
    int reintroduced_excluded = 0;
    int unexpected_binaries = 0;
    int oversized_blocked = 0;

    for (const auto& [rp, sf] : staging.files()) {
        if (!path_utils::normalize_repo_path(rp)) {
            path_traversal_hits++;
            continue;
        }
        if (sf.op == sanitizer::StagedOp::Excluded) {
            if (!sf.staged_path.empty() &&
                std::filesystem::exists(path_utils::utf8_to_wide(sf.staged_path))) {
                reintroduced_excluded++;
            }
            continue;
        }
        if (sf.is_broken_symlink) {
            broken_symlinks++;
            continue;
        }
        if (sf.staged_path.empty()) continue;

        scanner::DiscoveredFile df;
        df.local_path = sf.staged_path;
        df.repo_path = rp;
        df.extension = path_utils::lower_extension(rp);
        std::error_code ec;
        df.size_bytes = std::filesystem::file_size(path_utils::utf8_to_wide(sf.staged_path), ec);
        df.is_binary = sf.is_binary;
        df.is_archive = scanner::FsScanner::is_archive_ext(df.extension);
        df.is_symlink = path_utils::is_reparse_or_symlink(path_utils::utf8_to_wide(sf.staged_path));
        df.is_broken_symlink = df.is_symlink && path_utils::is_broken_symlink(path_utils::utf8_to_wide(sf.staged_path));
        if (df.is_broken_symlink) broken_symlinks++;
        if (df.size_bytes > git::LfsManager::kGithubHardBytes && !sf.lfs_tracked && !allow_lfs_for_oversized) {
            oversized_blocked++;
        }
        static const std::unordered_set<std::string> kBlockedBinaryExts = {
            ".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ".efi",
            ".dmp", ".mdmp", ".pdb", ".ilk", ".so", ".dylib"
        };
        if (df.is_binary && kBlockedBinaryExts.count(df.extension)) {
            if (sf.op != sanitizer::StagedOp::KeptDespiteWarning) {
                unexpected_binaries++;
            }
        }
        disc.total_size_bytes += df.size_bytes;
        disc.files.push_back(std::move(df));
    }

    // 2. Unexpected files added directly into staging dir
    auto unexpected = staging.find_unexpected_files_in_staging();

    // 3. Mandatory second scan on exact staging files
    gate.rescan_report = scanner::SecurityScanner::scan_discovery(
        disc, custom_rules, ignore_rules, cert_mode, cert_overrides);

    int unresolved_crit_secrets = 0;
    for (const auto& f : gate.rescan_report.findings) {
        if (f.severity == scanner::Severity::Critical &&
            (f.category == scanner::FindingCategory::Secret ||
             f.category == scanner::FindingCategory::SensitiveFile)) {
            auto it = staging.files().find(f.repo_path);
            if (it == staging.files().end() || it->second.op != sanitizer::StagedOp::KeptDespiteWarning) {
                unresolved_crit_secrets++;
            }
        }
    }
    int unresolved_priv_certs = 0;
    for (const auto& cf : gate.rescan_report.cert_findings) {
        if (cf.contains_private_key &&
            cf.decision != scanner::CertDecision::ManualApprove &&
            cf.decision != scanner::CertDecision::Include) {
            unresolved_priv_certs++;
        }
    }
    gate.unresolved_criticals = unresolved_crit_secrets + unresolved_priv_certs;

    gate.checks.push_back({"No unresolved critical secrets", unresolved_crit_secrets == 0,
        unresolved_crit_secrets == 0 ? "0 critical secret findings in final staging."
                                     : std::to_string(unresolved_crit_secrets) + " critical secret/sensitive file(s) remain."});
    gate.checks.push_back({"No unapproved private keys", unresolved_priv_certs == 0,
        unresolved_priv_certs == 0 ? "0 unapproved private-key certificates in final staging."
                                   : std::to_string(unresolved_priv_certs) + " private key file(s) require exclusion or explicit approval."});
    gate.checks.push_back({"No excluded files reintroduced", reintroduced_excluded == 0,
        reintroduced_excluded == 0 ? "Clean." : std::to_string(reintroduced_excluded) + " excluded file(s) found on disk."});
    gate.checks.push_back({"No unexpected files in staging", unexpected.empty(),
        unexpected.empty() ? "Clean." : std::to_string(unexpected.size()) + " unexpected file(s) found in staging."});
    gate.checks.push_back({"No path traversal entries", path_traversal_hits == 0,
        path_traversal_hits == 0 ? "All destination paths normalized and validated."
                                 : std::to_string(path_traversal_hits) + " unsafe path(s) rejected."});
    gate.checks.push_back({"No broken symbolic links", broken_symlinks == 0,
        broken_symlinks == 0 ? "Clean." : std::to_string(broken_symlinks) + " broken symlink(s) found."});
    gate.checks.push_back({"No unexpected executable/dump binaries", unexpected_binaries == 0,
        unexpected_binaries == 0 ? "Clean." : std::to_string(unexpected_binaries) + " unexpected binary file(s) present."});
    gate.checks.push_back({"Upload file-size limits respected", oversized_blocked == 0,
        oversized_blocked == 0 ? "All files within limits or marked for Git LFS."
                               : std::to_string(oversized_blocked) + " file(s) exceed 100 MB without LFS."});
    gate.checks.push_back({"No unreviewed changes", !has_unreviewed_changes,
        !has_unreviewed_changes ? "All changes reviewed." : "Unreviewed changes require confirmation."});
    gate.checks.push_back({"Remote branch unchanged since preview", !remote_changed,
        !remote_changed ? "Branch HEAD matches preview." : "Remote branch changed since preview; re-scan required."});

    bool all_ok = true;
    for (const auto& c : gate.checks) {
        if (!c.passed) all_ok = false;
    }
    gate.passed = all_ok;
    gate.blocked = !all_ok;
    return gate;
}

PublishResult UploadEngine::publish(
    const PublishPlan& plan,
    const sanitizer::StagingManager& staging,
    const FinalGateReport& gate,
    const std::string& commit_message,
    bool explicit_override_criticals,
    bool confirm_destructive,
    std::function<void(int, const std::string&)> on_progress,
    std::atomic<bool>* cancel_flag) {

    PublishResult res;
    if (cancel_flag && cancel_flag->load()) {
        res.error = "Publishing cancelled.";
        return res;
    }

    if (plan.mode == UploadMode::ReplaceRepository && !confirm_destructive) {
        res.gate_blocked = true;
        res.error = "Replace Repository mode requires explicit destructive confirmation.";
        return res;
    }

    if (gate.blocked && !explicit_override_criticals) {
        res.gate_blocked = true;
        res.error = "Final security gate blocked publishing. Resolve remaining findings first.";
        return res;
    }

    if (on_progress) on_progress(5, "Checking remote branch state...");

    // Branch drift safety check
    if (!plan.empty_repo && !plan.preview_head_sha.empty()) {
        int status = 0;
        auto cur_head = repos_.get_branch_head_sha(plan.owner, plan.repo, plan.branch, &status);
        if (cur_head && *cur_head != plan.preview_head_sha) {
            res.conflict_detected = true;
            res.error = "REMOTE_BRANCH_CHANGED: Remote branch moved since preview. Refresh and re-review before publishing.";
            return res;
        }
    }

    // Gather active files to upload
    std::vector<std::string> upload_paths;
    upload_paths.insert(upload_paths.end(), plan.files_to_add.begin(), plan.files_to_add.end());
    upload_paths.insert(upload_paths.end(), plan.files_to_modify.begin(), plan.files_to_modify.end());

    if (upload_paths.empty() && plan.files_to_delete.empty()) {
        res.error = "No changes to publish.";
        return res;
    }

    // Path for large files requiring Git LFS
    if (plan.requires_git_lfs) {
        if (on_progress) on_progress(25, "Publishing via Git CLI + LFS...");
        std::vector<std::string> lfs_pats;
        for (const auto& [rp, sf] : staging.files()) {
            if (sf.op != sanitizer::StagedOp::Excluded &&
                (sf.lfs_tracked || sf.final_size > git::LfsManager::kGithubHardBytes)) {
                lfs_pats.push_back(rp);
            }
        }
        auto tok = auth_.get_active_token().value_or("");
        std::string remote_url = "https://github.com/" + plan.owner + "/" + plan.repo + ".git";
        auto gr = git::GitIntegration::push_directory_with_lfs(
            remote_url, plan.branch, commit_message, staging.session_dir(),
            upload_paths, lfs_pats, tok);
        if (!gr.ok()) {
            res.error = "Git LFS push failed: " + gr.stderr_text;
            return res;
        }
        auto new_head = repos_.get_branch_head_sha(plan.owner, plan.repo, plan.branch);
        if (new_head) {
            res.commit_sha = *new_head;
            res.commit_url = "https://github.com/" + plan.owner + "/" + plan.repo + "/commit/" + *new_head;
            res.remote_verified = true;
        }
        res.ok = true;
    } else {
        // Atomic GitHub Git Data API publishing (blobs -> tree -> commit -> ref)
        const std::string repo_base = auth_.api_base() + "/repos/" +
            core::HttpClient::url_encode(plan.owner) + "/" + core::HttpClient::url_encode(plan.repo);

        // If repository is completely empty, bootstrap first file via Contents API so Git Data API has a base ref
        std::string base_commit_sha = plan.preview_head_sha;
        std::string base_tree_sha = plan.preview_tree_sha;
        bool need_create_ref = plan.empty_repo;

        if (need_create_ref && !upload_paths.empty()) {
            if (on_progress) on_progress(15, "Initializing empty repository branch...");
            std::string first_rp = upload_paths.front();
            auto it = staging.files().find(first_rp);
            std::ifstream ifs(path_utils::utf8_to_wide(it->second.staged_path), std::ios::binary);
            std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), {});
            core::HttpRequestOptions init_req;
            init_req.method = "PUT";
            init_req.url = repo_base + "/contents/" + first_rp;
            init_req.headers = headers();
            init_req.allow_http_loopback = auth_.allow_http_loopback();
            init_req.body = nlohmann::json({
                {"message", upload_paths.size() == 1 ? commit_message : "Initialize repository"},
                {"content", crypto::base64_encode(bytes)},
                {"branch", plan.branch}
            }).dump();
            auto init_resp = core::HttpClient::request(init_req);
            if (!init_resp.ok()) {
                res.error = "Failed to initialize empty repository (HTTP " + std::to_string(init_resp.status_code) + ").";
                return res;
            }
            try {
                auto ij = nlohmann::json::parse(init_resp.body);
                base_commit_sha = ij["commit"].value("sha", "");
                base_tree_sha = ij["commit"]["tree"].value("sha", "");
                need_create_ref = false;
                if (upload_paths.size() == 1 && plan.files_to_delete.empty()) {
                    res.commit_sha = base_commit_sha;
                    res.commit_url = "https://github.com/" + plan.owner + "/" + plan.repo + "/commit/" + res.commit_sha;
                    res.remote_verified = true;
                    res.ok = true;
                } else {
                    upload_paths.erase(upload_paths.begin());
                }
            } catch (...) {
                res.error = "Failed to parse initialization commit response.";
                return res;
            }
        }

        if (!res.ok) {
            nlohmann::json tree_items = nlohmann::json::array();
            size_t total = upload_paths.size();
            for (size_t i = 0; i < total; ++i) {
                if (cancel_flag && cancel_flag->load()) {
                    res.error = "Publishing cancelled.";
                    return res;
                }
                const std::string& rp = upload_paths[i];
                auto it = staging.files().find(rp);
                if (it == staging.files().end() || it->second.staged_path.empty()) continue;

                std::ifstream ifs(path_utils::utf8_to_wide(it->second.staged_path), std::ios::binary);
                std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), {});

                core::HttpRequestOptions breq;
                breq.method = "POST";
                breq.url = repo_base + "/git/blobs";
                breq.headers = headers();
                breq.allow_http_loopback = auth_.allow_http_loopback();
                breq.body = nlohmann::json({
                    {"content", crypto::base64_encode(bytes)},
                    {"encoding", "base64"}
                }).dump();
                auto bresp = core::HttpClient::request(breq);
                if (!bresp.ok()) {
                    res.error = "Blob upload failed for " + rp + " (HTTP " + std::to_string(bresp.status_code) + ").";
                    return res;
                }
                std::string blob_sha;
                try { blob_sha = nlohmann::json::parse(bresp.body).value("sha", ""); } catch (...) {}
                if (blob_sha.empty()) {
                    res.error = "Empty blob SHA returned for " + rp;
                    return res;
                }
                tree_items.push_back({
                    {"path", rp},
                    {"mode", "100644"},
                    {"type", "blob"},
                    {"sha", blob_sha}
                });
                if (on_progress) {
                    int pct = 15 + static_cast<int>((static_cast<double>(i + 1) / static_cast<double>(std::max<size_t>(1, total))) * 60.0);
                    on_progress(pct, "Uploaded " + rp);
                }
            }

            // Deletions for SyncDirectory (base_tree kept) -> sha: null
            if (plan.mode != UploadMode::ReplaceRepository) {
                for (const auto& del : plan.files_to_delete) {
                    tree_items.push_back({
                        {"path", del},
                        {"mode", "100644"},
                        {"type", "blob"},
                        {"sha", nullptr}
                    });
                }
            }

            if (on_progress) on_progress(80, "Creating atomic Git tree...");
            nlohmann::json tree_body = {{"tree", tree_items}};
            // For ReplaceRepository, omit base_tree so the new tree contains ONLY staged files!
            if (plan.mode != UploadMode::ReplaceRepository && !base_tree_sha.empty()) {
                tree_body["base_tree"] = base_tree_sha;
            }
            core::HttpRequestOptions treq;
            treq.method = "POST";
            treq.url = repo_base + "/git/trees";
            treq.headers = headers();
            treq.allow_http_loopback = auth_.allow_http_loopback();
            treq.body = tree_body.dump();
            auto tresp = core::HttpClient::request(treq);
            if (!tresp.ok()) {
                res.error = "Failed to create Git tree (HTTP " + std::to_string(tresp.status_code) + ").";
                return res;
            }
            std::string new_tree_sha;
            try { new_tree_sha = nlohmann::json::parse(tresp.body).value("sha", ""); } catch (...) {}
            if (new_tree_sha.empty()) { res.error = "Empty tree SHA returned."; return res; }

            if (on_progress) on_progress(88, "Creating commit...");
            nlohmann::json commit_body = {
                {"message", commit_message},
                {"tree", new_tree_sha}
            };
            if (!base_commit_sha.empty()) {
                commit_body["parents"] = nlohmann::json::array({base_commit_sha});
            }
            core::HttpRequestOptions creq;
            creq.method = "POST";
            creq.url = repo_base + "/git/commits";
            creq.headers = headers();
            creq.allow_http_loopback = auth_.allow_http_loopback();
            creq.body = commit_body.dump();
            auto cresp = core::HttpClient::request(creq);
            if (!cresp.ok()) {
                res.error = "Failed to create commit (HTTP " + std::to_string(cresp.status_code) + ").";
                return res;
            }
            try { res.commit_sha = nlohmann::json::parse(cresp.body).value("sha", ""); } catch (...) {}
            if (res.commit_sha.empty()) { res.error = "Empty commit SHA returned."; return res; }

            if (on_progress) on_progress(94, "Updating branch ref...");
            core::HttpRequestOptions rreq;
            rreq.headers = headers();
            rreq.allow_http_loopback = auth_.allow_http_loopback();
            if (need_create_ref) {
                rreq.method = "POST";
                rreq.url = repo_base + "/git/refs";
                rreq.body = nlohmann::json({{"ref", "refs/heads/" + plan.branch}, {"sha", res.commit_sha}}).dump();
            } else {
                rreq.method = "PATCH";
                rreq.url = repo_base + "/git/refs/heads/" + core::HttpClient::url_encode(plan.branch);
                rreq.body = nlohmann::json({{"sha", res.commit_sha}, {"force", false}}).dump();
            }
            auto rresp = core::HttpClient::request(rreq);
            if (!rresp.ok()) {
                res.error = "Failed to update branch ref (HTTP " + std::to_string(rresp.status_code) + "). Remote may have changed.";
                if (rresp.status_code == 422 || rresp.status_code == 409) res.conflict_detected = true;
                return res;
            }

            // Post-publish remote verification
            if (on_progress) on_progress(98, "Verifying remote commit...");
            auto verified_head = repos_.get_branch_head_sha(plan.owner, plan.repo, plan.branch);
            res.remote_verified = (verified_head && *verified_head == res.commit_sha);
            res.commit_url = "https://github.com/" + plan.owner + "/" + plan.repo + "/commit/" + res.commit_sha;
            res.ok = true;
        }
    }

    // Record publishing history in SQLite
    core::HistoryRecord rec;
    rec.owner = plan.owner;
    rec.repo = plan.repo;
    rec.branch = plan.branch;
    rec.commit_sha = res.commit_sha;
    rec.commit_url = res.commit_url;
    rec.commit_message = commit_message;
    rec.upload_mode = mode_to_string(plan.mode);
    rec.files_added = static_cast<int>(plan.files_to_add.size());
    rec.files_modified = static_cast<int>(plan.files_to_modify.size());
    rec.files_removed = static_cast<int>(plan.files_to_delete.size());
    int excluded_cnt = 0, sec_cnt = 0;
    for (const auto& [rp, sf] : staging.files()) {
        (void)rp;
        if (sf.op == sanitizer::StagedOp::Excluded) excluded_cnt++;
        if (sf.op == sanitizer::StagedOp::Sanitized) sec_cnt++;
    }
    rec.files_excluded = excluded_cnt;
    rec.security_changes = sec_cnt;
    rec.final_size = plan.estimated_size;
    rec.status = res.ok ? "success" : "failed";
    rec.details_json = nlohmann::json({
        {"remote_verified", res.remote_verified},
        {"gate_passed", gate.passed},
        {"override_used", explicit_override_criticals}
    }).dump();
    res.history_id = db_.insert_history(rec);

    if (on_progress) on_progress(100, "Published and verified.");
    diagnostics::Logger::instance().info("upload", "Published " + plan.owner + "/" + plan.repo + "@" + plan.branch + " commit=" + res.commit_sha);
    return res;
}

nlohmann::json UploadEngine::plan_to_json(const PublishPlan& p) {
    return {
        {"owner", p.owner},
        {"repo", p.repo},
        {"branch", p.branch},
        {"mode", mode_to_string(p.mode)},
        {"sync_remote_dir", p.sync_remote_dir},
        {"preview_head_sha", p.preview_head_sha},
        {"empty_repo", p.empty_repo},
        {"files_to_add", p.files_to_add},
        {"files_to_modify", p.files_to_modify},
        {"files_to_delete", p.files_to_delete},
        {"estimated_size", p.estimated_size},
        {"requires_git_lfs", p.requires_git_lfs}
    };
}

nlohmann::json UploadEngine::gate_to_json(const FinalGateReport& g) {
    nlohmann::json checks = nlohmann::json::array();
    for (const auto& c : g.checks) {
        checks.push_back({{"name", c.name}, {"passed", c.passed}, {"detail", c.detail}});
    }
    return {
        {"passed", g.passed},
        {"blocked", g.blocked},
        {"unresolved_criticals", g.unresolved_criticals},
        {"checks", checks},
        {"rescan_counts", {
            {"total_files", g.rescan_report.files.size()},
            {"critical", g.rescan_report.critical_count},
            {"high", g.rescan_report.high_count},
            {"medium", g.rescan_report.medium_count},
            {"low", g.rescan_report.low_count},
            {"cert_files", g.rescan_report.cert_findings.size()}
        }},
        {"cert_summary", scanner::CertFilter::summary_to_json(g.rescan_report.cert_summary)}
    };
}

} // namespace gitload::upload
