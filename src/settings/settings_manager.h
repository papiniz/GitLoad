#pragma once

#include "core/database.h"
#include <string>

namespace gitload::settings {

class SettingsManager {
public:
    explicit SettingsManager(core::Database& db) : db_(db) {}

    std::string get_language();
    void set_language(const std::string& lang);

    std::string get_update_channel(); // stable | prerelease
    void set_update_channel(const std::string& channel);

    std::string get_default_cert_mode(); // include_all | exclude_all | exclude_private_keys_only | ...
    void set_default_cert_mode(const std::string& mode);

    std::string get_official_repo_owner();
    void set_official_repo_owner(const std::string& owner);

    std::string get_official_repo_name();
    void set_official_repo_name(const std::string& name);

    std::string get_oauth_client_id();
    void set_oauth_client_id(const std::string& client_id);

    std::string get_skipped_update_version();
    void set_skipped_update_version(const std::string& ver);

    nlohmann::json get_all_json();

private:
    core::Database& db_;
};

} // namespace gitload::settings
