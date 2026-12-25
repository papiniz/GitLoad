#pragma once

#include <atomic>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace gitload::auth {

struct AccountInfo {
    bool connected = false;
    bool expired = false;
    std::string login;
    std::string name;
    std::string email;
    std::string avatar_url;
    std::string html_url;
    std::vector<std::string> scopes;
    std::vector<std::string> organizations;
    std::string error;
    int rate_limit_remaining = -1;
};

struct DeviceFlowStart {
    bool ok = false;
    std::string device_code;
    std::string user_code;
    std::string verification_uri;
    int expires_in = 0;
    int interval = 5;
    std::string error;
};

struct AuthResult {
    bool ok = false;
    AccountInfo account;
    std::string error;
};

class GitHubAuth {
public:
    explicit GitHubAuth(std::string api_base = "https://api.github.com",
                        bool allow_http_loopback = false);

    // Returns current token ONLY for internal backend HTTP/Git calls — never expose to frontend!
    std::optional<std::string> get_active_token() const;
    void set_ephemeral_token_for_test(const std::string& token);

    AccountInfo inspect_session();
    AuthResult connect_with_token(const std::string& token);
    AuthResult connect_from_git_credential_manager();
    bool disconnect();

    // GitHub OAuth Device Flow
    DeviceFlowStart start_device_flow(const std::string& client_id,
                                      const std::string& scope = "repo read:org gist workflow");
    AuthResult poll_device_flow(const std::string& client_id,
                                const DeviceFlowStart& flow,
                                std::function<void(const std::string& status)> on_status = nullptr,
                                std::atomic<bool>* cancel_flag = nullptr);

    // Helper for internal Git CLI integration (never prints secret)
    static std::optional<std::string> read_token_from_git_credential_manager();

    nlohmann::json account_to_json(const AccountInfo& a) const;

    std::string api_base() const { return api_base_; }
    bool allow_http_loopback() const { return allow_http_loopback_; }

private:
    std::map<std::string, std::string> auth_headers(const std::string& token) const;

    std::string api_base_;
    bool allow_http_loopback_ = false;
    std::optional<std::string> test_token_;
};

} // namespace gitload::auth
