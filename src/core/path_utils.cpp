#include "core/path_utils.h"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <sstream>

namespace gitload::path_utils {

std::wstring utf8_to_wide(const std::string& str) {
    if (str.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), needed);
    return out;
}

std::string wide_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::filesystem::path get_app_data_dir() {
    PWSTR raw = nullptr;
    std::filesystem::path base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) && raw) {
        base = std::filesystem::path(raw) / L"GitLoad";
        CoTaskMemFree(raw);
    } else {
        base = std::filesystem::temp_directory_path() / L"GitLoad";
    }
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    return base;
}

std::filesystem::path get_logs_dir() {
    auto d = get_app_data_dir() / L"logs";
    std::error_code ec;
    std::filesystem::create_directories(d, ec);
    return d;
}

std::filesystem::path get_staging_root_dir() {
    auto d = get_app_data_dir() / L"staging";
    std::error_code ec;
    std::filesystem::create_directories(d, ec);
    return d;
}

std::filesystem::path get_downloads_dir() {
    auto d = get_app_data_dir() / L"downloads";
    std::error_code ec;
    std::filesystem::create_directories(d, ec);
    return d;
}

std::filesystem::path get_exe_dir() {
    std::wstring buf(MAX_PATH * 4, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return std::filesystem::path(buf).parent_path();
}

std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

static bool is_windows_reserved_name(const std::string& segment) {
    std::string stem = to_lower_ascii(segment);
    auto dot = stem.find('.');
    if (dot != std::string::npos) stem = stem.substr(0, dot);
    static constexpr std::array<const char*, 22> kReserved = {
        "con","prn","aux","nul",
        "com1","com2","com3","com4","com5","com6","com7","com8","com9",
        "lpt1","lpt2","lpt3","lpt4","lpt5","lpt6","lpt7","lpt8","lpt9"
    };
    for (const char* r : kReserved) {
        if (stem == r) return true;
    }
    return false;
}

std::optional<std::string> normalize_repo_path(const std::string& raw) {
    if (raw.empty()) return std::nullopt;
    for (unsigned char c : raw) {
        if (c == 0 || c < 0x20 || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            return std::nullopt;
        }
    }
    // Reject UNC paths
    if (raw.size() >= 2 && ((raw[0] == '\\' && raw[1] == '\\') || (raw[0] == '/' && raw[1] == '/'))) {
        return std::nullopt;
    }
    std::string norm = raw;
    std::replace(norm.begin(), norm.end(), '\\', '/');

    // Strip leading slashes if single root slash
    while (!norm.empty() && norm.front() == '/') norm.erase(norm.begin());
    while (!norm.empty() && norm.back() == '/') norm.pop_back();
    if (norm.empty()) return std::nullopt;

    std::vector<std::string> parts;
    std::stringstream ss(norm);
    std::string seg;
    while (std::getline(ss, seg, '/')) {
        if (seg.empty() || seg == ".") continue;
        if (seg == "..") return std::nullopt; // path traversal rejected
        if (seg.back() == ' ' || seg.back() == '.') return std::nullopt;
        if (is_windows_reserved_name(seg)) return std::nullopt;
        parts.push_back(seg);
    }
    if (parts.empty()) return std::nullopt;

    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back('/');
        out += parts[i];
    }
    return out;
}

std::optional<std::filesystem::path> safe_join_under(const std::filesystem::path& root,
                                                     const std::string& rel_repo_path) {
    auto norm = normalize_repo_path(rel_repo_path);
    if (!norm) return std::nullopt;

    std::error_code ec;
    auto abs_root = std::filesystem::weakly_canonical(root, ec);
    if (ec) return std::nullopt;

    std::filesystem::path candidate = abs_root;
    std::stringstream ss(*norm);
    std::string seg;
    while (std::getline(ss, seg, '/')) {
        candidate /= utf8_to_wide(seg);
    }
    auto abs_cand = std::filesystem::weakly_canonical(candidate, ec);
    if (ec) return std::nullopt;

    auto root_str = to_lower_ascii(wide_to_utf8(abs_root.wstring()));
    auto cand_str = to_lower_ascii(wide_to_utf8(abs_cand.wstring()));
    if (!root_str.empty() && root_str.back() != '\\' && root_str.back() != '/') {
        root_str.push_back('\\');
    }
    std::replace(root_str.begin(), root_str.end(), '/', '\\');
    std::replace(cand_str.begin(), cand_str.end(), '/', '\\');

    if (cand_str.rfind(root_str, 0) != 0) {
        return std::nullopt;
    }
    return abs_cand;
}

bool is_reparse_or_symlink(const std::filesystem::path& p) {
    DWORD attrs = GetFileAttributesW(p.wstring().c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool is_broken_symlink(const std::filesystem::path& p) {
    if (!is_reparse_or_symlink(p)) return false;
    std::error_code ec;
    auto target = std::filesystem::read_symlink(p, ec);
    if (ec) return true;
    auto resolved = target.is_absolute() ? target : (p.parent_path() / target);
    return !std::filesystem::exists(resolved, ec) || static_cast<bool>(ec);
}

std::string lower_extension(const std::filesystem::path& p) {
    return to_lower_ascii(wide_to_utf8(p.extension().wstring()));
}

std::string lower_extension(const std::string& filename) {
    auto slash = filename.find_last_of("/\\");
    std::string base = (slash == std::string::npos) ? filename : filename.substr(slash + 1);
    auto dot = base.find_last_of('.');
    if (dot == std::string::npos || dot == 0) return {};
    return to_lower_ascii(base.substr(dot));
}

std::string format_bytes(uint64_t bytes) {
    char buf[64];
    if (bytes < 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    } else if (bytes < 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.2f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    }
    return std::string(buf);
}

std::optional<std::filesystem::path> find_enclosing_git_root(const std::filesystem::path& p) {
    std::error_code ec;
    auto cur = std::filesystem::exists(p, ec) ? std::filesystem::weakly_canonical(p, ec) : p;
    if (ec) return std::nullopt;
    if (!std::filesystem::is_directory(cur, ec)) {
        cur = cur.parent_path();
    }
    while (!cur.empty()) {
        if (std::filesystem::exists(cur / L".git", ec)) {
            return cur;
        }
        auto parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return std::nullopt;
}

} // namespace gitload::path_utils
