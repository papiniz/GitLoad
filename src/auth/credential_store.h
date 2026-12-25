#pragma once

#include <optional>
#include <string>

namespace gitload::auth {

class CredentialStore {
public:
    static bool save_github_token(const std::string& token);
    static std::optional<std::string> load_github_token();
    static bool delete_github_token();
    static bool has_github_token();

    // Generic named credential support for tests / extra accounts
    static bool save(const std::string& target, const std::string& secret);
    static std::optional<std::string> load(const std::string& target);
    static bool remove(const std::string& target);
};

} // namespace gitload::auth
