#pragma once

#include <nlohmann/json.hpp>

#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace gitload::core {

struct HistoryRecord {
    int64_t id = 0;
    std::string owner;
    std::string repo;
    std::string branch;
    std::string commit_sha;
    std::string commit_url;
    std::string commit_message;
    std::string upload_mode;
    std::string timestamp;
    int files_added = 0;
    int files_modified = 0;
    int files_removed = 0;
    int files_excluded = 0;
    int security_changes = 0;
    uint64_t final_size = 0;
    std::string status; // success | failed | cancelled
    std::string details_json;
};

struct IgnoreRule {
    int64_t id = 0;
    std::string pattern;
    std::string rule_type; // glob | prefix | filename | dir
    std::string created_at;
};

struct CustomSecretRule {
    int64_t id = 0;
    std::string name;
    std::string pattern;
    std::string severity;
    std::string placeholder;
    bool enabled = true;
};

struct SavedReadmeTemplate {
    int64_t id = 0;
    std::string name;
    std::string description;
    std::string markdown;
    std::string created_at;
};

class Database {
public:
    Database() = default;
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    bool open(const std::string& path_utf8);
    void close();
    bool is_open() const;

    // Settings (non-secret only!)
    bool set_setting(const std::string& key, const std::string& value);
    std::optional<std::string> get_setting(const std::string& key);

    // Recent repositories
    bool upsert_recent_repo(const std::string& full_name, const std::string& metadata_json);
    std::vector<nlohmann::json> list_recent_repos(size_t limit = 15);

    // Upload history
    int64_t insert_history(const HistoryRecord& rec);
    std::vector<HistoryRecord> list_history(size_t limit = 100);
    std::optional<HistoryRecord> get_history(int64_t id);

    // Ignore rules
    int64_t add_ignore_rule(const std::string& pattern, const std::string& rule_type);
    bool delete_ignore_rule(int64_t id);
    std::vector<IgnoreRule> list_ignore_rules();

    // Custom secret rules
    int64_t add_custom_rule(const CustomSecretRule& rule);
    bool update_custom_rule(const CustomSecretRule& rule);
    bool delete_custom_rule(int64_t id);
    std::vector<CustomSecretRule> list_custom_rules();

    int64_t add_readme_template(const std::string& name, const std::string& description, const std::string& markdown);
    bool delete_readme_template(int64_t id);
    std::vector<SavedReadmeTemplate> list_readme_templates();

    // Diagnostics events
    void add_diagnostic_event(const std::string& category, const std::string& severity, const std::string& message);

private:
    bool exec_sql(const char* sql);
    bool run_migrations();

    mutable std::mutex mu_;
    sqlite3* db_ = nullptr;
};

} // namespace gitload::core
