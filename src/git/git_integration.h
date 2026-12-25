#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace gitload::git {

struct ProcessResult {
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
    bool ok() const { return exit_code == 0; }
};

class GitIntegration {
public:
    static bool is_git_installed();
    static bool is_git_lfs_installed();
    static std::string git_version();
    static std::string git_lfs_version();

    static ProcessResult run_command(const std::wstring& cmdline,
                                     const std::filesystem::path& cwd = {},
                                     const std::map<std::string, std::string>& extra_env = {},
                                     int timeout_ms = 60000);

    // Push staged files into a repository URL (HTTPS or local bare path) using Git CLI + optional LFS.
    // Never embeds tokens in URLs or logs; uses temporary GIT_ASKPASS helper script deleted immediately.
    static ProcessResult push_directory_with_lfs(
        const std::string& remote_url,
        const std::string& branch,
        const std::string& commit_message,
        const std::filesystem::path& staging_dir,
        const std::vector<std::string>& relative_files,
        const std::vector<std::string>& lfs_patterns,
        const std::string& auth_token = "",
        const std::string& author_name = "GitLoad",
        const std::string& author_email = "gitload@users.noreply.github.com");

    static bool repo_has_secret_in_history(const std::filesystem::path& repo_dir);
};

} // namespace gitload::git
