#include "sanitizer/staging_manager.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"

#include <fstream>
#include <regex>
#include <sstream>

namespace gitload::sanitizer {

StagingManager::StagingManager() : root_dir_(path_utils::get_staging_root_dir()) {}
StagingManager::StagingManager(const std::filesystem::path& custom_root) : root_dir_(custom_root) {}
StagingManager::~StagingManager() = default;

bool StagingManager::create_session(const std::string& session_id) {
    std::string id = session_id.empty() ? crypto::random_hex_id(8) : session_id;
    session_dir_ = root_dir_ / path_utils::utf8_to_wide(id);
    std::error_code ec;
    std::filesystem::remove_all(session_dir_, ec);
    ec.clear();
    std::filesystem::create_directories(session_dir_, ec);
    if (ec) {
        diagnostics::Logger::instance().error("staging", "Failed to create staging dir.");
        return false;
    }
    files_.clear();
    active_ = true;
    return true;
}

void StagingManager::destroy_session() {
    if (!session_dir_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(session_dir_, ec);
    }
    files_.clear();
    active_ = false;
}

bool StagingManager::copy_file_to_staging(StagedFile& sf) {
    auto target = path_utils::safe_join_under(session_dir_, sf.repo_path);
    if (!target) {
        diagnostics::Logger::instance().warn("staging", "Rejected unsafe staging path: " + sf.repo_path);
        return false;
    }
    std::error_code ec;
    if (target->has_parent_path()) {
        std::filesystem::create_directories(target->parent_path(), ec);
    }
    if (sf.is_broken_symlink) {
        sf.staged_path.clear();
        return false;
    }
    std::filesystem::path src(path_utils::utf8_to_wide(sf.original_local_path));
    std::filesystem::copy_file(src, *target, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        diagnostics::Logger::instance().error("staging", "Failed copying to staging: " + sf.repo_path);
        return false;
    }
    sf.staged_path = path_utils::wide_to_utf8(target->wstring());
    sf.final_size = std::filesystem::file_size(*target, ec);
    return true;
}

bool StagingManager::populate_from_scan(const scanner::ScanReport& report) {
    if (!active_ && !create_session()) return false;
    files_.clear();
    for (const auto& fm : report.files) {
        StagedFile sf;
        sf.repo_path = fm.repo_path;
        sf.original_local_path = fm.local_path;
        sf.original_size = fm.size_bytes;
        sf.final_size = fm.size_bytes;
        sf.is_binary = fm.is_binary;
        sf.is_broken_symlink = fm.is_broken_symlink;
        sf.is_symlink = path_utils::is_reparse_or_symlink(path_utils::utf8_to_wide(fm.local_path));
        sf.op = StagedOp::Included;
        sf.reason = "Included from selection.";
        if (!sf.is_broken_symlink) {
            copy_file_to_staging(sf);
        }
        files_[sf.repo_path] = std::move(sf);
    }
    return true;
}

bool StagingManager::exclude_file(const std::string& repo_path, const std::string& reason, const std::string& finding_ref) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    auto& sf = it->second;
    if (!sf.staged_path.empty()) {
        std::error_code ec;
        std::filesystem::remove(path_utils::utf8_to_wide(sf.staged_path), ec);
        sf.staged_path.clear();
    }
    sf.final_size = 0;
    sf.op = StagedOp::Excluded;
    sf.was_previously_excluded = true;
    sf.reason = reason;
    if (!finding_ref.empty()) sf.finding_ref = finding_ref;
    return true;
}

bool StagingManager::exclude_directory(const std::string& dir_prefix, const std::string& reason) {
    std::string pref = dir_prefix;
    std::replace(pref.begin(), pref.end(), '\\', '/');
    while (!pref.empty() && pref.front() == '/') pref.erase(pref.begin());
    while (!pref.empty() && pref.back() == '/') pref.pop_back();
    if (pref.empty()) return false;
    pref.push_back('/');
    bool any = false;
    for (auto& [rp, sf] : files_) {
        if (rp.rfind(pref, 0) == 0) {
            exclude_file(rp, reason);
            any = true;
        }
    }
    return any;
}

bool StagingManager::restore_file(const std::string& repo_path) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    auto& sf = it->second;
    if (!copy_file_to_staging(sf)) return false;
    sf.op = StagedOp::Included;
    sf.reason = "Restored to publishing selection.";
    sf.finding_ref.clear();
    sf.undo_snapshots.clear();
    return true;
}

bool StagingManager::keep_despite_warning(const std::string& repo_path, const std::string& note) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    auto& sf = it->second;
    if (sf.staged_path.empty() && !copy_file_to_staging(sf)) return false;
    sf.op = StagedOp::KeptDespiteWarning;
    sf.reason = note.empty() ? "Manually kept despite scanner warning." : note;
    return true;
}

static std::vector<std::string> split_lines_keep_lf(const std::string& content) {
    std::vector<std::string> lines;
    std::string cur;
    for (char c : content) {
        if (c == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty() || (!content.empty() && content.back() == '\n')) {
        lines.push_back(cur);
    }
    return lines;
}

static std::string join_lines_lf(const std::vector<std::string>& lines) {
    std::string out;
    for (size_t i = 0; i < lines.size(); ++i) {
        out += lines[i];
        if (i + 1 < lines.size()) out.push_back('\n');
    }
    return out;
}

std::optional<std::string> StagingManager::read_original_text(const std::string& repo_path) const {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return std::nullopt;
    if (it->second.is_binary) return std::nullopt;
    std::ifstream ifs(path_utils::utf8_to_wide(it->second.original_local_path), std::ios::binary);
    if (!ifs) return std::nullopt;
    return std::string(std::istreambuf_iterator<char>(ifs), {});
}

std::optional<std::string> StagingManager::read_staged_text(const std::string& repo_path) const {
    auto it = files_.find(repo_path);
    if (it == files_.end() || it->second.staged_path.empty()) return std::nullopt;
    if (it->second.is_binary) return std::nullopt;
    std::ifstream ifs(path_utils::utf8_to_wide(it->second.staged_path), std::ios::binary);
    if (!ifs) return std::nullopt;
    return std::string(std::istreambuf_iterator<char>(ifs), {});
}

bool StagingManager::write_staged_content(const std::string& repo_path,
                                          const std::string& new_content,
                                          const std::string& reason) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    auto& sf = it->second;
    if (sf.staged_path.empty()) {
        auto target = path_utils::safe_join_under(session_dir_, sf.repo_path);
        if (!target) return false;
        std::error_code ec;
        if (target->has_parent_path()) std::filesystem::create_directories(target->parent_path(), ec);
        sf.staged_path = path_utils::wide_to_utf8(target->wstring());
    } else if (!sf.is_binary) {
        if (auto prev = read_staged_text(repo_path)) {
            sf.undo_snapshots.push_back(*prev);
        }
    }
    std::ofstream ofs(path_utils::utf8_to_wide(sf.staged_path), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(new_content.data(), static_cast<std::streamsize>(new_content.size()));
    ofs.close();
    sf.final_size = new_content.size();
    if (sf.op != StagedOp::Sanitized) sf.op = StagedOp::Modified;
    sf.reason = reason;
    return true;
}

bool StagingManager::replace_secret_on_line(const std::string& repo_path, int line_no,
                                            const std::string& placeholder, const std::string& reason,
                                            const std::string& finding_ref) {
    auto cur_opt = read_staged_text(repo_path);
    if (!cur_opt || line_no <= 0) return false;
    auto lines = split_lines_keep_lf(*cur_opt);
    if (static_cast<size_t>(line_no) > lines.size()) return false;

    std::string& line = lines[static_cast<size_t>(line_no - 1)];
    std::string cr;
    if (!line.empty() && line.back() == '\r') { cr = "\r"; line.pop_back(); }

    // Replace assignment value preserving quotes if present, or known token pattern
    static const std::regex kQuotedAssign(R"(^([^:=]+[:=]\s*)(['"])(.*)\2(.*)$)");
    static const std::regex kUnquotedAssign(R"(^([^:=]+[:=]\s*)(\S+)(.*)$)");
    std::smatch m;
    std::string updated;
    if (std::regex_match(line, m, kQuotedAssign)) {
        updated = m[1].str() + m[2].str() + placeholder + m[2].str() + m[4].str();
    } else if (std::regex_match(line, m, kUnquotedAssign)) {
        updated = m[1].str() + placeholder + m[3].str();
    } else {
        updated = placeholder;
    }

    auto& sf = files_[repo_path];
    sf.undo_snapshots.push_back(*cur_opt);
    line = updated + cr;
    std::string new_content = join_lines_lf(lines);
    std::ofstream ofs(path_utils::utf8_to_wide(sf.staged_path), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(new_content.data(), static_cast<std::streamsize>(new_content.size()));
    ofs.close();
    sf.final_size = new_content.size();
    sf.op = StagedOp::Sanitized;
    sf.reason = reason;
    if (!finding_ref.empty()) sf.finding_ref = finding_ref;
    return true;
}

bool StagingManager::remove_line(const std::string& repo_path, int line_no,
                                 const std::string& reason, const std::string& finding_ref) {
    auto cur_opt = read_staged_text(repo_path);
    if (!cur_opt || line_no <= 0) return false;
    auto lines = split_lines_keep_lf(*cur_opt);
    if (static_cast<size_t>(line_no) > lines.size()) return false;

    auto& sf = files_[repo_path];
    sf.undo_snapshots.push_back(*cur_opt);
    lines.erase(lines.begin() + (line_no - 1));
    std::string new_content = join_lines_lf(lines);
    std::ofstream ofs(path_utils::utf8_to_wide(sf.staged_path), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(new_content.data(), static_cast<std::streamsize>(new_content.size()));
    ofs.close();
    sf.final_size = new_content.size();
    sf.op = StagedOp::Sanitized;
    sf.reason = reason;
    if (!finding_ref.empty()) sf.finding_ref = finding_ref;
    return true;
}

bool StagingManager::undo_file(const std::string& repo_path) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    auto& sf = it->second;
    if (!sf.undo_snapshots.empty()) {
        std::string prev = std::move(sf.undo_snapshots.back());
        sf.undo_snapshots.pop_back();
        if (sf.staged_path.empty()) {
            auto target = path_utils::safe_join_under(session_dir_, sf.repo_path);
            if (!target) return false;
            sf.staged_path = path_utils::wide_to_utf8(target->wstring());
        }
        std::ofstream ofs(path_utils::utf8_to_wide(sf.staged_path), std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs.write(prev.data(), static_cast<std::streamsize>(prev.size()));
        ofs.close();
        sf.final_size = prev.size();
        if (sf.undo_snapshots.empty()) {
            auto orig = read_original_text(repo_path);
            if (orig && *orig == prev) {
                sf.op = StagedOp::Included;
                sf.reason = "Reverted to original file content.";
            }
        }
        return true;
    }
    return restore_file(repo_path);
}

bool StagingManager::set_lfs_tracked(const std::string& repo_path, bool enabled) {
    auto it = files_.find(repo_path);
    if (it == files_.end()) return false;
    it->second.lfs_tracked = enabled;
    return true;
}

std::vector<std::string> StagingManager::find_unexpected_files_in_staging() const {
    std::vector<std::string> unexpected;
    if (session_dir_.empty()) return unexpected;
    std::error_code ec;
    if (!std::filesystem::exists(session_dir_, ec)) return unexpected;
    for (std::filesystem::recursive_directory_iterator it(session_dir_, ec), end; it != end && !ec; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        auto rel = std::filesystem::relative(it->path(), session_dir_, ec);
        if (ec) continue;
        std::string rp = path_utils::wide_to_utf8(rel.generic_wstring());
        auto fit = files_.find(rp);
        if (fit == files_.end() || fit->second.op == StagedOp::Excluded) {
            unexpected.push_back(rp);
        }
    }
    return unexpected;
}

std::string StagingManager::op_to_string(StagedOp op) {
    switch (op) {
        case StagedOp::Included: return "included";
        case StagedOp::Excluded: return "excluded";
        case StagedOp::Modified: return "modified";
        case StagedOp::Sanitized: return "sanitized";
        case StagedOp::KeptDespiteWarning: return "kept_despite_warning";
    }
    return "included";
}

} // namespace gitload::sanitizer
