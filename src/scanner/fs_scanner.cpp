#include "scanner/fs_scanner.h"
#include "core/path_utils.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace gitload::scanner {

bool FsScanner::is_binary_sample(const std::vector<uint8_t>& sample) {
    if (sample.empty()) return false;
    size_t check = std::min<size_t>(sample.size(), 4096);
    size_t ctrl = 0;
    for (size_t i = 0; i < check; ++i) {
        uint8_t b = sample[i];
        if (b == 0) return true;
        if (b < 0x09 || (b > 0x0D && b < 0x20)) ++ctrl;
    }
    return (static_cast<double>(ctrl) / static_cast<double>(check)) > 0.15;
}

bool FsScanner::is_executable_sample(const std::string& ext_lower, const std::vector<uint8_t>& sample) {
    static const std::unordered_set<std::string> kExecExt = {
        ".exe", ".dll", ".sys", ".so", ".dylib", ".msi", ".bat", ".cmd", ".com", ".scr"
    };
    if (kExecExt.count(ext_lower)) return true;
    if (sample.size() >= 2 && sample[0] == 'M' && sample[1] == 'Z') return true; // PE
    if (sample.size() >= 4 && sample[0] == 0x7F && sample[1] == 'E' && sample[2] == 'L' && sample[3] == 'F') return true; // ELF
    if (sample.size() >= 4 &&
        ((sample[0] == 0xFE && sample[1] == 0xED && sample[2] == 0xFA && (sample[3] == 0xCE || sample[3] == 0xCF)) ||
         (sample[0] == 0xCF && sample[1] == 0xFA && sample[2] == 0xED && sample[3] == 0xFE))) return true; // Mach-O
    return false;
}

bool FsScanner::is_archive_ext(const std::string& ext_lower) {
    static const std::unordered_set<std::string> kArch = {
        ".zip", ".jar", ".whl", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".nupkg"
    };
    return kArch.count(ext_lower) > 0;
}

std::string FsScanner::classify_file_type(const std::string& ext_lower, bool is_binary) {
    if (ext_lower == ".json") return "json";
    if (ext_lower == ".yaml" || ext_lower == ".yml") return "yaml";
    if (ext_lower == ".xml" || ext_lower == ".svg" || ext_lower == ".csproj") return "xml";
    if (ext_lower == ".md" || ext_lower == ".markdown") return "markdown";
    if (ext_lower == ".csv" || ext_lower == ".tsv") return "csv";
    if (ext_lower == ".log") return "log";
    if (ext_lower == ".ini" || ext_lower == ".toml" || ext_lower == ".cfg" || ext_lower == ".conf" || ext_lower == ".env") return "config";
    if (is_archive_ext(ext_lower)) return "archive";
    static const std::unordered_set<std::string> kSource = {
        ".c",".cc",".cpp",".cxx",".h",".hpp",".cs",".py",".js",".jsx",".ts",".tsx",".mjs",".cjs",
        ".rs",".go",".java",".kt",".swift",".rb",".php",".sh",".ps1",".sql",".html",".css",".scss",".lua",".vue",".svelte"
    };
    if (kSource.count(ext_lower)) return "source";
    static const std::unordered_set<std::string> kDocs = {".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",".txt",".rtf"};
    if (kDocs.count(ext_lower)) return "document";
    return is_binary ? "binary" : "text";
}

static std::vector<uint8_t> read_head(const std::filesystem::path& p, size_t max_bytes = 4096) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    std::vector<uint8_t> buf(max_bytes);
    ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(max_bytes));
    buf.resize(static_cast<size_t>(ifs.gcount()));
    return buf;
}

static void add_discovered_file(const std::filesystem::path& fp,
                                const std::string& raw_repo_path,
                                DiscoveryResult& out,
                                std::unordered_set<std::string>& seen_repo_paths) {
    auto norm = path_utils::normalize_repo_path(raw_repo_path);
    if (!norm) {
        out.warnings.push_back("Rejected unsafe repository path: " + raw_repo_path);
        return;
    }
    if (!seen_repo_paths.insert(*norm).second) {
        out.warnings.push_back("Duplicate destination path skipped: " + *norm);
        return;
    }

    DiscoveredFile df;
    df.local_path = path_utils::wide_to_utf8(fp.wstring());
    df.repo_path = *norm;
    df.extension = path_utils::lower_extension(*norm);
    df.is_symlink = path_utils::is_reparse_or_symlink(fp);
    df.is_broken_symlink = df.is_symlink && path_utils::is_broken_symlink(fp);
    df.is_archive = FsScanner::is_archive_ext(df.extension);

    if (!df.is_broken_symlink) {
        std::error_code ec;
        df.size_bytes = std::filesystem::file_size(fp, ec);
        if (ec) df.size_bytes = 0;
        if (df.size_bytes > 0) {
            auto sample = read_head(fp, 4096);
            df.is_binary = FsScanner::is_binary_sample(sample);
            df.is_executable = FsScanner::is_executable_sample(df.extension, sample);
        }
    }
    df.file_type_label = FsScanner::classify_file_type(df.extension, df.is_binary);
    out.total_size_bytes += df.size_bytes;
    out.files.push_back(std::move(df));
}

DiscoveryResult FsScanner::discover(const std::vector<SourceMapping>& mappings,
                                    bool skip_dot_git,
                                    size_t max_files) {
    DiscoveryResult out;
    std::unordered_set<std::string> seen;

    bool has_pkg_json = false, has_py = false, has_cmake = false, has_cargo = false, has_gomod = false, has_csproj = false;

    for (const auto& m : mappings) {
        std::filesystem::path lp(path_utils::utf8_to_wide(m.local_path));
        std::error_code ec;
        if (!std::filesystem::exists(lp, ec) && !path_utils::is_reparse_or_symlink(lp)) {
            out.warnings.push_back("Path does not exist: " + m.local_path);
            continue;
        }
        if (!out.inside_git_repo && path_utils::find_enclosing_git_root(lp).has_value()) {
            out.inside_git_repo = true;
        }

        std::string prefix = path_utils::trim(m.dest_prefix);
        std::replace(prefix.begin(), prefix.end(), '\\', '/');
        while (!prefix.empty() && prefix.front() == '/') prefix.erase(prefix.begin());
        while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();

        if (std::filesystem::is_directory(lp, ec)) {
            std::filesystem::recursive_directory_iterator it(
                lp, std::filesystem::directory_options::skip_permission_denied, ec);
            std::filesystem::recursive_directory_iterator end;
            for (; it != end && !ec; it.increment(ec)) {
                if (out.files.size() >= max_files) {
                    out.warnings.push_back("Reached max file scan limit (" + std::to_string(max_files) + ").");
                    break;
                }
                const auto& entry_path = it->path();
                auto fname = path_utils::wide_to_utf8(entry_path.filename().wstring());
                if (skip_dot_git && fname == ".git") {
                    it.disable_recursion_pending();
                    continue;
                }
                if (path_utils::is_reparse_or_symlink(entry_path)) {
                    std::error_code tec;
                    if (std::filesystem::is_directory(entry_path, tec)) {
                        it.disable_recursion_pending();
                        continue;
                    }
                    auto rel = std::filesystem::relative(entry_path, lp, tec);
                    std::string rel_str = path_utils::wide_to_utf8(rel.generic_wstring());
                    std::string rp = prefix.empty() ? rel_str : (prefix + "/" + rel_str);
                    add_discovered_file(entry_path, rp, out, seen);
                    continue;
                }
                std::error_code rec;
                if (!it->is_regular_file(rec)) continue;
                auto rel = std::filesystem::relative(entry_path, lp, rec);
                if (rec) continue;
                std::string rel_str = path_utils::wide_to_utf8(rel.generic_wstring());
                std::string rp = prefix.empty() ? rel_str : (prefix + "/" + rel_str);
                add_discovered_file(entry_path, rp, out, seen);
            }
        } else {
            std::string fname = path_utils::wide_to_utf8(lp.filename().wstring());
            std::string rp = prefix.empty() ? fname : (prefix + "/" + fname);
            add_discovered_file(lp, rp, out, seen);
        }
    }

    for (const auto& f : out.files) {
        std::string lower = path_utils::to_lower_ascii(f.repo_path);
        auto slash = lower.find_last_of('/');
        std::string base = (slash == std::string::npos) ? lower : lower.substr(slash + 1);
        if (base == "package.json") has_pkg_json = true;
        if (base == "pyproject.toml" || base == "requirements.txt" || base == "setup.py") has_py = true;
        if (base == "cmakelists.txt") has_cmake = true;
        if (base == "cargo.toml") has_cargo = true;
        if (base == "go.mod") has_gomod = true;
        if (f.extension == ".csproj" || f.extension == ".sln") has_csproj = true;
    }

    int kinds = (has_pkg_json ? 1 : 0) + (has_py ? 1 : 0) + (has_cmake ? 1 : 0) +
                (has_cargo ? 1 : 0) + (has_gomod ? 1 : 0) + (has_csproj ? 1 : 0);
    if (kinds > 1) out.inferred_project_type = "mixed";
    else if (has_pkg_json) out.inferred_project_type = "node";
    else if (has_py) out.inferred_project_type = "python";
    else if (has_cmake) out.inferred_project_type = "cpp";
    else if (has_cargo) out.inferred_project_type = "rust";
    else if (has_gomod) out.inferred_project_type = "go";
    else if (has_csproj) out.inferred_project_type = "dotnet";
    else out.inferred_project_type = "general";

    return out;
}

nlohmann::json FsScanner::file_to_json(const DiscoveredFile& f) {
    return {
        {"local_path", f.local_path},
        {"repo_path", f.repo_path},
        {"extension", f.extension},
        {"size_bytes", f.size_bytes},
        {"is_binary", f.is_binary},
        {"is_executable", f.is_executable},
        {"is_symlink", f.is_symlink},
        {"is_broken_symlink", f.is_broken_symlink},
        {"is_archive", f.is_archive},
        {"file_type_label", f.file_type_label}
    };
}

} // namespace gitload::scanner
