#pragma once

#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"

#include <cstdint>
#include <filesystem>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace gitload::sanitizer {

enum class StagedOp {
    Included,
    Excluded,
    Modified,
    Sanitized,
    KeptDespiteWarning
};

struct StagedFile {
    std::string repo_path;
    std::string original_local_path;
    std::string staged_path; // empty if excluded
    uint64_t original_size = 0;
    uint64_t final_size = 0;
    StagedOp op = StagedOp::Included;
    std::string reason;
    std::string finding_ref;
    bool is_binary = false;
    bool is_symlink = false;
    bool is_broken_symlink = false;
    bool lfs_tracked = false;
    std::vector<std::string> redacted_secrets; // hashes or redacted tokens for diff redaction
    std::vector<std::string> undo_snapshots;   // previous staged content versions (text files)
    bool was_previously_excluded = false;
};

class StagingManager {
public:
    StagingManager();
    explicit StagingManager(const std::filesystem::path& custom_root);
    ~StagingManager();

    bool create_session(const std::string& session_id = "");
    void destroy_session();
    std::filesystem::path session_dir() const { return session_dir_; }
    bool is_active() const { return active_; }

    // Populate isolated staging copies from a ScanReport (original files are NEVER modified!)
    bool populate_from_scan(const scanner::ScanReport& report);

    // Individual staging operations
    bool exclude_file(const std::string& repo_path, const std::string& reason, const std::string& finding_ref = "");
    bool exclude_directory(const std::string& dir_prefix, const std::string& reason);
    bool restore_file(const std::string& repo_path);
    bool keep_despite_warning(const std::string& repo_path, const std::string& note);
    bool replace_secret_on_line(const std::string& repo_path, int line_no,
                                const std::string& placeholder, const std::string& reason,
                                const std::string& finding_ref = "");
    bool remove_line(const std::string& repo_path, int line_no,
                     const std::string& reason, const std::string& finding_ref = "");
    bool write_staged_content(const std::string& repo_path, const std::string& new_content,
                              const std::string& reason = "Manual edit in staging");
    bool undo_file(const std::string& repo_path);
    bool set_lfs_tracked(const std::string& repo_path, bool enabled);

    std::optional<std::string> read_original_text(const std::string& repo_path) const;
    std::optional<std::string> read_staged_text(const std::string& repo_path) const;

    const std::map<std::string, StagedFile>& files() const { return files_; }
    std::map<std::string, StagedFile>& files_mut() { return files_; }

    std::vector<std::string> find_unexpected_files_in_staging() const;
    static std::string op_to_string(StagedOp op);

private:
    bool copy_file_to_staging(StagedFile& sf);

    std::filesystem::path root_dir_;
    std::filesystem::path session_dir_;
    bool active_ = false;
    std::map<std::string, StagedFile> files_;
};

} // namespace gitload::sanitizer
