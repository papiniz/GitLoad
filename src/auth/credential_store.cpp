#include "auth/credential_store.h"
#include "core/path_utils.h"

#include <windows.h>
#include <wincred.h>

#include <cstring>

namespace gitload::auth {

static constexpr const char* kGithubTokenTarget = "GitLoad:github_oauth_token";

bool CredentialStore::save(const std::string& target, const std::string& secret) {
    if (target.empty() || secret.empty()) return false;
    std::wstring wtarget = path_utils::utf8_to_wide(target);
    CREDENTIALW cred{};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(wtarget.c_str());
    cred.CredentialBlobSize = static_cast<DWORD>(secret.size());
    cred.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char*>(secret.data()));
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = const_cast<LPWSTR>(L"GitLoad");
    return CredWriteW(&cred, 0) == TRUE;
}

std::optional<std::string> CredentialStore::load(const std::string& target) {
    if (target.empty()) return std::nullopt;
    std::wstring wtarget = path_utils::utf8_to_wide(target);
    PCREDENTIALW pcred = nullptr;
    if (!CredReadW(wtarget.c_str(), CRED_TYPE_GENERIC, 0, &pcred) || !pcred) {
        return std::nullopt;
    }
    std::string secret;
    if (pcred->CredentialBlob && pcred->CredentialBlobSize > 0) {
        secret.assign(reinterpret_cast<const char*>(pcred->CredentialBlob), pcred->CredentialBlobSize);
    }
    CredFree(pcred);
    if (secret.empty()) return std::nullopt;
    return secret;
}

bool CredentialStore::remove(const std::string& target) {
    if (target.empty()) return false;
    std::wstring wtarget = path_utils::utf8_to_wide(target);
    if (CredDeleteW(wtarget.c_str(), CRED_TYPE_GENERIC, 0)) return true;
    return GetLastError() == ERROR_NOT_FOUND;
}

bool CredentialStore::save_github_token(const std::string& token) {
    return save(kGithubTokenTarget, token);
}

std::optional<std::string> CredentialStore::load_github_token() {
    return load(kGithubTokenTarget);
}

bool CredentialStore::delete_github_token() {
    return remove(kGithubTokenTarget);
}

bool CredentialStore::has_github_token() {
    return load_github_token().has_value();
}

} // namespace gitload::auth
