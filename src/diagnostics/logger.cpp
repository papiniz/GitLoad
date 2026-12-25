#include "diagnostics/logger.h"
#include "core/path_utils.h"

#include <chrono>
#include <ctime>
#include <fstream>
#include <regex>

namespace gitload::diagnostics {

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::init() {
    std::lock_guard<std::mutex> lock(mu_);
    if (initialized_) return;
    auto path = path_utils::get_logs_dir() / L"gitload.log";
    log_file_path_ = path_utils::wide_to_utf8(path.wstring());
    initialized_ = true;
}

std::string Logger::level_to_string(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warning: return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";
}

std::string Logger::redact_secrets(const std::string& input) {
    static const std::vector<std::regex> kPatterns = {
        std::regex(R"(gh[pousr]_[A-Za-z0-9_]{20,})"),
        std::regex(R"(github_pat_[A-Za-z0-9_]{20,})"),
        std::regex(R"(glpat-[A-Za-z0-9_\-]{16,})"),
        std::regex(R"(xox[baprs]-[A-Za-z0-9\-]{10,})"),
        std::regex(R"(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,})"),
        std::regex(R"(AKIA[0-9A-Z]{16})"),
        std::regex(R"(Bearer\s+[A-Za-z0-9\._\-]{16,})", std::regex::icase),
        std::regex(R"(Basic\s+[A-Za-z0-9+/=]{12,})", std::regex::icase),
        std::regex(R"((password|token|secret|api_key|apikey|access_token)\s*[:=]\s*[^\s&"',;]+)", std::regex::icase),
        std::regex(R"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)")
    };
    std::string out = input;
    for (const auto& re : kPatterns) {
        out = std::regex_replace(out, re, "[REDACTED]");
    }
    return out;
}

static std::string current_iso_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_s(&utc, &tt);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return std::string(buf);
}

void Logger::log(LogLevel level, const std::string& category, const std::string& message) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) {
        auto path = path_utils::get_logs_dir() / L"gitload.log";
        log_file_path_ = path_utils::wide_to_utf8(path.wstring());
        initialized_ = true;
    }
    std::string safe = redact_secrets(message);
    LogEntry entry{current_iso_timestamp(), level, category, safe};
    if (ring_.size() >= 1000) {
        ring_.erase(ring_.begin());
    }
    ring_.push_back(entry);

    if (!log_file_path_.empty()) {
        std::error_code ec;
        auto wp = std::filesystem::path(path_utils::utf8_to_wide(log_file_path_));
        if (std::filesystem::exists(wp, ec) && std::filesystem::file_size(wp, ec) > 5 * 1024 * 1024) {
            auto backup = wp;
            backup += L".1";
            std::filesystem::rename(wp, backup, ec);
        }
        std::ofstream ofs(wp, std::ios::app);
        if (ofs) {
            ofs << entry.timestamp << " [" << level_to_string(level) << "] [" << category << "] " << safe << "\n";
        }
    }
}

std::vector<LogEntry> Logger::recent_entries(size_t limit) {
    std::lock_guard<std::mutex> lock(mu_);
    if (limit == 0 || ring_.size() <= limit) return ring_;
    return std::vector<LogEntry>(ring_.end() - static_cast<std::ptrdiff_t>(limit), ring_.end());
}

void Logger::clear_buffer() {
    std::lock_guard<std::mutex> lock(mu_);
    ring_.clear();
}

} // namespace gitload::diagnostics
