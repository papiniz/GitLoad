#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace gitload::git {

struct LargeFileAssessment {
    std::string repo_path;
    uint64_t size_bytes = 0;
    std::string size_formatted;
    bool requires_lfs = false;
    bool exceeds_github_warn = false; // > 50 MB
    bool exceeds_lfs_free_limit = false; // > 2 GB per file
    std::vector<std::string> supported_methods;
    std::string recommended_method; // git_data_api | git_cli_lfs | external_release_asset
    std::string limitation_note;
};

class LfsManager {
public:
    static constexpr uint64_t kGithubWarnBytes = 50ULL * 1024ULL * 1024ULL;      // 50 MB
    static constexpr uint64_t kGithubHardBytes = 100ULL * 1024ULL * 1024ULL;     // 100 MB
    static constexpr uint64_t kGithubLfsFreeFileBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL; // 2 GB

    static LargeFileAssessment assess(const std::string& repo_path, uint64_t size_bytes);
    static nlohmann::json to_json(const LargeFileAssessment& a);
};

} // namespace gitload::git
