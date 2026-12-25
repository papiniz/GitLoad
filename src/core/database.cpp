#include "core/database.h"
#include "diagnostics/logger.h"

#include <sqlite3.h>

#include <chrono>
#include <ctime>

namespace gitload::core {

static std::string now_iso() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_s(&utc, &tt);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return std::string(buf);
}

Database::~Database() {
    close();
}

bool Database::open(const std::string& path_utf8) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    int rc = sqlite3_open_v2(path_utf8.c_str(), &db_,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
    if (rc != SQLITE_OK) {
        diagnostics::Logger::instance().error("db", std::string("sqlite3_open_v2 failed: ") + (db_ ? sqlite3_errmsg(db_) : "oom"));
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }
    sqlite3_busy_timeout(db_, 5000);
    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA foreign_keys=ON;");
    return run_migrations();
}

void Database::close() {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Database::is_open() const {
    std::lock_guard<std::mutex> lock(mu_);
    return db_ != nullptr;
}

bool Database::exec_sql(const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err) {
            diagnostics::Logger::instance().error("db", std::string("SQL error: ") + err);
            sqlite3_free(err);
        }
        return false;
    }
    return true;
}

bool Database::run_migrations() {
    const char* schema = R"SQL(
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS recent_repos (
            full_name TEXT PRIMARY KEY,
            last_accessed TEXT NOT NULL,
            metadata_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS upload_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            repo TEXT NOT NULL,
            branch TEXT NOT NULL,
            commit_sha TEXT,
            commit_url TEXT,
            commit_message TEXT,
            upload_mode TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            files_added INTEGER DEFAULT 0,
            files_modified INTEGER DEFAULT 0,
            files_removed INTEGER DEFAULT 0,
            files_excluded INTEGER DEFAULT 0,
            security_changes INTEGER DEFAULT 0,
            final_size INTEGER DEFAULT 0,
            status TEXT NOT NULL,
            details_json TEXT
        );
        CREATE TABLE IF NOT EXISTS ignore_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern TEXT NOT NULL UNIQUE,
            rule_type TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS custom_secret_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            pattern TEXT NOT NULL,
            severity TEXT NOT NULL,
            placeholder TEXT NOT NULL,
            enabled INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS diagnostics_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS readme_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            markdown TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    )SQL";
    return exec_sql(schema);
}

bool Database::set_setting(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value;", -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, value.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::optional<std::string> Database::get_setting(const std::string& key) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return std::nullopt;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT value FROM settings WHERE key = ?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return std::nullopt;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<std::string> out;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char* txt = sqlite3_column_text(stmt, 0);
        if (txt) out = reinterpret_cast<const char*>(txt);
    }
    sqlite3_finalize(stmt);
    return out;
}

bool Database::upsert_recent_repo(const std::string& full_name, const std::string& metadata_json) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"SQL(
        INSERT INTO recent_repos(full_name, last_accessed, metadata_json)
        VALUES(?, ?, ?)
        ON CONFLICT(full_name) DO UPDATE SET last_accessed=excluded.last_accessed, metadata_json=excluded.metadata_json;
    )SQL";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    std::string ts = now_iso();
    sqlite3_bind_text(stmt, 1, full_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, metadata_json.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::vector<nlohmann::json> Database::list_recent_repos(size_t limit) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<nlohmann::json> out;
    if (!db_) return out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT full_name, last_accessed, metadata_json FROM recent_repos ORDER BY last_accessed DESC LIMIT ?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int(stmt, 1, static_cast<int>(limit));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        auto fn = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        auto ts = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        auto mj = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        nlohmann::json item = {
            {"full_name", fn ? fn : ""},
            {"last_accessed", ts ? ts : ""}
        };
        if (mj) {
            try {
                item["metadata"] = nlohmann::json::parse(mj);
            } catch (...) {
                item["metadata"] = nlohmann::json::object();
            }
        }
        out.push_back(std::move(item));
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t Database::insert_history(const HistoryRecord& rec) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return 0;
    const char* sql = R"SQL(
        INSERT INTO upload_history(
            owner, repo, branch, commit_sha, commit_url, commit_message,
            upload_mode, timestamp, files_added, files_modified, files_removed,
            files_excluded, security_changes, final_size, status, details_json
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
    )SQL";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return 0;
    std::string ts = rec.timestamp.empty() ? now_iso() : rec.timestamp;
    sqlite3_bind_text(stmt, 1, rec.owner.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rec.repo.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, rec.branch.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, rec.commit_sha.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, rec.commit_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, rec.commit_message.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, rec.upload_mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, rec.files_added);
    sqlite3_bind_int(stmt, 10, rec.files_modified);
    sqlite3_bind_int(stmt, 11, rec.files_removed);
    sqlite3_bind_int(stmt, 12, rec.files_excluded);
    sqlite3_bind_int(stmt, 13, rec.security_changes);
    sqlite3_bind_int64(stmt, 14, static_cast<sqlite3_int64>(rec.final_size));
    sqlite3_bind_text(stmt, 15, rec.status.c_str(), -1, SQLITE_TRANSIENT);
    std::string safe_details = diagnostics::Logger::redact_secrets(rec.details_json);
    sqlite3_bind_text(stmt, 16, safe_details.c_str(), -1, SQLITE_TRANSIENT);
    int64_t row_id = 0;
    if (sqlite3_step(stmt) == SQLITE_DONE) {
        row_id = sqlite3_last_insert_rowid(db_);
    }
    sqlite3_finalize(stmt);
    return row_id;
}

static HistoryRecord read_history_row(sqlite3_stmt* stmt) {
    auto col_str = [&](int c) -> std::string {
        const unsigned char* t = sqlite3_column_text(stmt, c);
        return t ? reinterpret_cast<const char*>(t) : "";
    };
    HistoryRecord r;
    r.id = sqlite3_column_int64(stmt, 0);
    r.owner = col_str(1);
    r.repo = col_str(2);
    r.branch = col_str(3);
    r.commit_sha = col_str(4);
    r.commit_url = col_str(5);
    r.commit_message = col_str(6);
    r.upload_mode = col_str(7);
    r.timestamp = col_str(8);
    r.files_added = sqlite3_column_int(stmt, 9);
    r.files_modified = sqlite3_column_int(stmt, 10);
    r.files_removed = sqlite3_column_int(stmt, 11);
    r.files_excluded = sqlite3_column_int(stmt, 12);
    r.security_changes = sqlite3_column_int(stmt, 13);
    r.final_size = static_cast<uint64_t>(sqlite3_column_int64(stmt, 14));
    r.status = col_str(15);
    r.details_json = col_str(16);
    return r;
}

std::vector<HistoryRecord> Database::list_history(size_t limit) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<HistoryRecord> out;
    if (!db_) return out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id,owner,repo,branch,commit_sha,commit_url,commit_message,upload_mode,timestamp,files_added,files_modified,files_removed,files_excluded,security_changes,final_size,status,details_json FROM upload_history ORDER BY id DESC LIMIT ?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int(stmt, 1, static_cast<int>(limit));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(read_history_row(stmt));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::optional<HistoryRecord> Database::get_history(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return std::nullopt;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id,owner,repo,branch,commit_sha,commit_url,commit_message,upload_mode,timestamp,files_added,files_modified,files_removed,files_excluded,security_changes,final_size,status,details_json FROM upload_history WHERE id = ?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return std::nullopt;
    }
    sqlite3_bind_int64(stmt, 1, id);
    std::optional<HistoryRecord> out;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        out = read_history_row(stmt);
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t Database::add_ignore_rule(const std::string& pattern, const std::string& rule_type) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO ignore_rules(pattern, rule_type, created_at) VALUES(?,?,?);", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    std::string ts = now_iso();
    sqlite3_bind_text(stmt, 1, pattern.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rule_type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, ts.c_str(), -1, SQLITE_TRANSIENT);
    int64_t id = 0;
    if (sqlite3_step(stmt) == SQLITE_DONE) id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return id;
}

bool Database::delete_ignore_rule(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "DELETE FROM ignore_rules WHERE id = ?;", -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::vector<IgnoreRule> Database::list_ignore_rules() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<IgnoreRule> out;
    if (!db_) return out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id, pattern, rule_type, created_at FROM ignore_rules ORDER BY id DESC;", -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        IgnoreRule r;
        r.id = sqlite3_column_int64(stmt, 0);
        r.pattern = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        r.rule_type = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        r.created_at = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
        out.push_back(std::move(r));
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t Database::add_custom_rule(const CustomSecretRule& rule) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT INTO custom_secret_rules(name, pattern, severity, placeholder, enabled) VALUES(?,?,?,?,?);", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(stmt, 1, rule.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rule.pattern.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, rule.severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, rule.placeholder.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 5, rule.enabled ? 1 : 0);
    int64_t id = 0;
    if (sqlite3_step(stmt) == SQLITE_DONE) id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return id;
}

bool Database::update_custom_rule(const CustomSecretRule& rule) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "UPDATE custom_secret_rules SET name=?, pattern=?, severity=?, placeholder=?, enabled=? WHERE id=?;", -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(stmt, 1, rule.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rule.pattern.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, rule.severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, rule.placeholder.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 5, rule.enabled ? 1 : 0);
    sqlite3_bind_int64(stmt, 6, rule.id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::delete_custom_rule(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "DELETE FROM custom_secret_rules WHERE id=?;", -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::vector<CustomSecretRule> Database::list_custom_rules() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<CustomSecretRule> out;
    if (!db_) return out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id, name, pattern, severity, placeholder, enabled FROM custom_secret_rules ORDER BY id DESC;", -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        CustomSecretRule r;
        r.id = sqlite3_column_int64(stmt, 0);
        r.name = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        r.pattern = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        r.severity = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
        r.placeholder = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));
        r.enabled = sqlite3_column_int(stmt, 5) != 0;
        out.push_back(std::move(r));
    }
    sqlite3_finalize(stmt);
    return out;
}

int64_t Database::add_readme_template(const std::string& name, const std::string& description, const std::string& markdown) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT INTO readme_templates(name, description, markdown, created_at) VALUES(?,?,?,?);", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    std::string ts = now_iso();
    sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, markdown.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, ts.c_str(), -1, SQLITE_TRANSIENT);
    int64_t id = 0;
    if (sqlite3_step(stmt) == SQLITE_DONE) id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return id;
}

bool Database::delete_readme_template(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "DELETE FROM readme_templates WHERE id=?;", -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::vector<SavedReadmeTemplate> Database::list_readme_templates() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SavedReadmeTemplate> out;
    if (!db_) return out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id, name, description, markdown, created_at FROM readme_templates ORDER BY id DESC;", -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        SavedReadmeTemplate t;
        t.id = sqlite3_column_int64(stmt, 0);
        auto col = [&](int c) -> std::string {
            const unsigned char* s = sqlite3_column_text(stmt, c);
            return s ? reinterpret_cast<const char*>(s) : "";
        };
        t.name = col(1);
        t.description = col(2);
        t.markdown = col(3);
        t.created_at = col(4);
        out.push_back(std::move(t));
    }
    sqlite3_finalize(stmt);
    return out;
}

void Database::add_diagnostic_event(const std::string& category, const std::string& severity, const std::string& message) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT INTO diagnostics_events(timestamp, category, severity, message) VALUES(?,?,?,?);", -1, &stmt, nullptr) != SQLITE_OK) {
        return;
    }
    std::string ts = now_iso();
    std::string safe = diagnostics::Logger::redact_secrets(message);
    sqlite3_bind_text(stmt, 1, ts.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, category.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, safe.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
}

} // namespace gitload::core
