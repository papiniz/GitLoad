#pragma once

#include "auth/github_auth.h"

#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace gitload::github {

struct RepoInfo {
    std::string name;
    std::string owner;
    std::string full_name;
    std::string description;
    bool is_private = false;
    bool is_empty = false;
    std::string default_branch = "main";
    std::string updated_at;
    std::string html_url;
    std::string clone_url;
    std::string language;
    int stargazers_count = 0;
    uint64_t size_kb = 0;
    bool permissions_admin = false;
    bool permissions_push = false;
};

struct CommitInfo {
    std::string sha;
    std::string message;
    std::string author_name;
    std::string date;
    std::string html_url;
};

struct RepoMutationResult {
    bool ok = false;
    bool verified = false;
    RepoInfo repo;
    std::string error;
    int status_code = 0;
};

struct DeleteRepoResult {
    bool ok = false;
    bool verified_deleted = false;
    bool missing_permission = false;
    std::string error;
    int status_code = 0;
};

struct CreateRepoRequest {
    std::string name;
    std::string owner_org;
    std::string description;
    bool is_private = true;
    bool auto_init = false;
    std::string gitignore_template;
    std::string license_template;
    std::string default_branch = "main";
};

struct BranchInfo {
    std::string name;
    std::string commit_sha;
    bool is_protected = false;
};

struct TreeEntry {
    std::string path;
    std::string mode;
    std::string type;
    std::string sha;
    uint64_t size = 0;
};

struct RemoteTreeSnapshot {
    bool ok = false;
    bool empty_repo = false;
    std::string head_sha;
    std::string tree_sha;
    bool truncated = false;
    std::vector<TreeEntry> entries;
    std::string error;
};

struct RepoResult {
    bool ok = false;
    RepoInfo repo;
    std::string error;
    int status_code = 0;
};

class RepoManager {
public:
    explicit RepoManager(auth::GitHubAuth& auth);

    std::vector<RepoInfo> list_repositories(std::string* out_error = nullptr, int max_pages = 5);
    std::optional<RepoInfo> get_repository(const std::string& owner, const std::string& repo, int* out_status = nullptr);
    RepoResult create_repository(const CreateRepoRequest& req);
    RepoMutationResult update_repository_visibility(const std::string& owner, const std::string& repo, bool make_private);
    RepoMutationResult update_repository_settings(const std::string& owner, const std::string& repo,
                                                  const std::string& description, const std::string& default_branch);
    DeleteRepoResult delete_repository(const std::string& owner, const std::string& repo,
                                       const std::string& typed_confirmation);

    std::vector<BranchInfo> list_branches(const std::string& owner, const std::string& repo, std::string* out_error = nullptr);
    std::vector<CommitInfo> list_commits(const std::string& owner, const std::string& repo,
                                         const std::string& branch, int per_page = 25, std::string* out_error = nullptr);
    std::optional<std::string> get_branch_head_sha(const std::string& owner, const std::string& repo, const std::string& branch, int* out_status = nullptr);
    RemoteTreeSnapshot fetch_recursive_tree(const std::string& owner, const std::string& repo, const std::string& branch);

    std::optional<std::string> fetch_file_content(const std::string& owner, const std::string& repo,
                                                  const std::string& path, const std::string& ref);
    std::vector<std::string> list_gitignore_templates();
    std::vector<nlohmann::json> list_licenses();

    static nlohmann::json repo_to_json(const RepoInfo& r);
    static nlohmann::json branch_to_json(const BranchInfo& b);
    static nlohmann::json commit_to_json(const CommitInfo& c);
    static nlohmann::json tree_entry_to_json(const TreeEntry& e);

private:
    std::map<std::string, std::string> headers() const;
    auth::GitHubAuth& auth_;
};

} // namespace gitload::github
