#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace gitload::path_utils {

std::wstring utf8_to_wide(const std::string& str);
std::string wide_to_utf8(const std::wstring& wstr);

std::filesystem::path get_app_data_dir();
std::filesystem::path get_logs_dir();
std::filesystem::path get_staging_root_dir();
std::filesystem::path get_downloads_dir();
std::filesystem::path get_exe_dir();

// Normalize a repository path to forward slashes, stripping leading slashes.
// Returns std::nullopt if traversal ('..'), drive letters, UNC, NUL bytes,
// backtick/control chars, or Windows reserved device names are present.
std::optional<std::string> normalize_repo_path(const std::string& raw);

// Safely join root + relative repo path, verifying result remains strictly within root.
std::optional<std::filesystem::path> safe_join_under(const std::filesystem::path& root,
                                                     const std::string& rel_repo_path);

// Check if path is a Windows reparse point / symlink / junction.
bool is_reparse_or_symlink(const std::filesystem::path& p);

// Check if path is a symlink whose target cannot be resolved/accessed.
bool is_broken_symlink(const std::filesystem::path& p);

// Extract lowercase filename extension (including leading dot, e.g., ".pfx").
std::string lower_extension(const std::filesystem::path& p);
std::string lower_extension(const std::string& filename);

std::string to_lower_ascii(std::string s);
std::string trim(const std::string& s);
std::string format_bytes(uint64_t bytes);

// Returns true if path is inside a directory containing a .git entry.
std::optional<std::filesystem::path> find_enclosing_git_root(const std::filesystem::path& p);

} // namespace gitload::path_utils
