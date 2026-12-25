#include "git/lfs_manager.h"
#include "core/path_utils.h"

namespace gitload::git {

LargeFileAssessment LfsManager::assess(const std::string& repo_path, uint64_t size_bytes) {
    LargeFileAssessment a;
    a.repo_path = repo_path;
    a.size_bytes = size_bytes;
    a.size_formatted = path_utils::format_bytes(size_bytes);

    if (size_bytes <= kGithubWarnBytes) {
        a.supported_methods = {"GitHub Git Data API", "Git CLI", "Git LFS (optional)"};
        a.recommended_method = "git_data_api";
        a.limitation_note = "Within standard GitHub file size limits (< 50 MB).";
    } else if (size_bytes <= kGithubHardBytes) {
        a.exceeds_github_warn = true;
        a.supported_methods = {"Git LFS (recommended)", "Git CLI", "GitHub Releases asset"};
        a.recommended_method = "git_cli_lfs";
        a.limitation_note = "GitHub warns on files over 50 MB. Git LFS keeps repository clones fast.";
    } else if (size_bytes <= kGithubLfsFreeFileBytes) {
        a.exceeds_github_warn = true;
        a.requires_lfs = true;
        a.supported_methods = {"Git LFS", "GitHub Releases asset"};
        a.recommended_method = "git_cli_lfs";
        a.limitation_note = "Exceeds GitHub's 100 MB regular Git object limit. Git LFS is required (GitHub Free LFS quota: 10 GB storage / 10 GB bandwidth per month; check current plan quota).";
    } else {
        a.exceeds_github_warn = true;
        a.requires_lfs = true;
        a.exceeds_lfs_free_limit = true;
        a.supported_methods = {"GitHub Releases asset (<= 2 GB)", "External object storage"};
        a.recommended_method = "external_release_asset";
        a.limitation_note = "Exceeds standard 2 GB single-file limit for GitHub Free LFS and Release assets. Use external storage or upgrade LFS plan.";
    }
    return a;
}

nlohmann::json LfsManager::to_json(const LargeFileAssessment& a) {
    return {
        {"repo_path", a.repo_path},
        {"size_bytes", a.size_bytes},
        {"size_formatted", a.size_formatted},
        {"requires_lfs", a.requires_lfs},
        {"exceeds_github_warn", a.exceeds_github_warn},
        {"exceeds_lfs_free_limit", a.exceeds_lfs_free_limit},
        {"supported_methods", a.supported_methods},
        {"recommended_method", a.recommended_method},
        {"limitation_note", a.limitation_note}
    };
}

} // namespace gitload::git
