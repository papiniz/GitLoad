#pragma once

#include <mutex>
#include <string>
#include <vector>

namespace gitload::diagnostics {

enum class LogLevel { Debug, Info, Warning, Error };

struct LogEntry {
    std::string timestamp;
    LogLevel level = LogLevel::Info;
    std::string category;
    std::string message;
};

class Logger {
public:
    static Logger& instance();

    void init();
    void log(LogLevel level, const std::string& category, const std::string& message);
    void debug(const std::string& cat, const std::string& msg) { log(LogLevel::Debug, cat, msg); }
    void info(const std::string& cat, const std::string& msg) { log(LogLevel::Info, cat, msg); }
    void warn(const std::string& cat, const std::string& msg) { log(LogLevel::Warning, cat, msg); }
    void error(const std::string& cat, const std::string& msg) { log(LogLevel::Error, cat, msg); }

    std::vector<LogEntry> recent_entries(size_t limit = 200);
    void clear_buffer();

    static std::string redact_secrets(const std::string& input);
    static std::string level_to_string(LogLevel lvl);

private:
    Logger() = default;
    std::mutex mu_;
    std::vector<LogEntry> ring_;
    bool initialized_ = false;
    std::string log_file_path_;
};

} // namespace gitload::diagnostics
