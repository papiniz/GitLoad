#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace gitload::scanner {

struct SourceMapping {
    std::string local_path;
    std::string dest_prefix; // "" => repo root, e.g. "src", "docs", "resources"
    bool is_directory = false;
};

struct DiscoveredFile {
    std::string local_path;
    std::string repo_path;
    std::string extension;
    uint64_t size_bytes = 0;
    bool is_binary = false;
    bool is_executable = false;
    bool is_symlink = false;
    bool is_broken_symlink = false;
    bool is_archive = false;
    std::string file_type_label;
};

struct DiscoveryResult {
    std::vector<DiscoveredFile> files;
    std::vector<std::string> warnings;
    std::string inferred_project_type; // node | python | cpp | rust | go | dotnet | mixed | static
    uint64_t total_size_bytes = 0;
    bool inside_git_repo = false;
};

class FsScanner {
public:
    static DiscoveryResult discover(const std::vector<SourceMapping>& mappings,
                                    bool skip_dot_git = true,
                                    size_t max_files = 20000);

    static bool is_binary_sample(const std::vector<uint8_t>& sample);
    static bool is_executable_sample(const std::string& ext_lower, const std::vector<uint8_t>& sample);
    static bool is_archive_ext(const std::string& ext_lower);
    static std::string classify_file_type(const std::string& ext_lower, bool is_binary);

    static nlohmann::json file_to_json(const DiscoveredFile& f);
};

} // namespace gitload::scanner
