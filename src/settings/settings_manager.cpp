#include "settings/settings_manager.h"

namespace gitload::settings {

std::string SettingsManager::get_language() {
    return db_.get_setting("language").value_or("en");
}
void SettingsManager::set_language(const std::string& lang) {
    if (lang == "en" || lang == "tr" || lang == "de") {
        db_.set_setting("language", lang);
    }
}

std::string SettingsManager::get_update_channel() {
    return db_.get_setting("update_channel").value_or("stable");
}
void SettingsManager::set_update_channel(const std::string& channel) {
    if (channel == "stable" || channel == "prerelease") {
        db_.set_setting("update_channel", channel);
    }
}

std::string SettingsManager::get_default_cert_mode() {
    return db_.get_setting("default_cert_mode").value_or("manual_review");
}
void SettingsManager::set_default_cert_mode(const std::string& mode) {
    db_.set_setting("default_cert_mode", mode);
}

std::string SettingsManager::get_official_repo_owner() {
    return db_.get_setting("official_repo_owner").value_or("");
}
void SettingsManager::set_official_repo_owner(const std::string& owner) {
    db_.set_setting("official_repo_owner", owner);
}

std::string SettingsManager::get_official_repo_name() {
    return db_.get_setting("official_repo_name").value_or("GitLoad");
}
void SettingsManager::set_official_repo_name(const std::string& name) {
    db_.set_setting("official_repo_name", name);
}

std::string SettingsManager::get_oauth_client_id() {
    return db_.get_setting("oauth_client_id").value_or("");
}
void SettingsManager::set_oauth_client_id(const std::string& client_id) {
    db_.set_setting("oauth_client_id", client_id);
}

std::string SettingsManager::get_skipped_update_version() {
    return db_.get_setting("skipped_update_version").value_or("");
}
void SettingsManager::set_skipped_update_version(const std::string& ver) {
    db_.set_setting("skipped_update_version", ver);
}

nlohmann::json SettingsManager::get_all_json() {
    return {
        {"language", get_language()},
        {"update_channel", get_update_channel()},
        {"default_cert_mode", get_default_cert_mode()},
        {"official_repo_owner", get_official_repo_owner()},
        {"official_repo_name", get_official_repo_name()},
        {"oauth_client_id", get_oauth_client_id()},
        {"skipped_update_version", get_skipped_update_version()}
    };
}

} // namespace gitload::settings
