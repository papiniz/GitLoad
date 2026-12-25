#include "auth/github_auth.h"
#include "auth/credential_store.h"
#include "core/http_client.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"

#include <windows.h>

#include <chrono>
#include <sstream>
#include <thread>

namespace gitload::auth {

GitHubAuth::GitHubAuth(std::string api_base, bool allow_http_loopback)
    : api_base_(std::move(api_base)), allow_http_loopback_(allow_http_loopback) {
    while (!api_base_.empty() && api_base_.back() == '/') api_base_.pop_back();
}

void GitHubAuth::set_ephemeral_token_for_test(const std::string& token) {
    test_token_ = token;
}

std::optional<std::string> GitHubAuth::get_active_token() const {
    if (test_token_) return test_token_;
    return CredentialStore::load_github_token();
}

std::map<std::string, std::string> GitHubAuth::auth_headers(const std::string& token) const {
    return {
        {"Authorization", "Bearer " + token},
        {"Accept", "application/vnd.github+json"},
        {"X-GitHub-Api-Version", "2022-11-28"}
    };
}

static std::vector<std::string> split_scopes(const std::string& raw) {
    std::vector<std::string> out;
    std::istringstream iss(raw);
    std::string tok;
    while (std::getline(iss, tok, ',')) {
        auto t = path_utils::trim(tok);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

AccountInfo GitHubAuth::inspect_session() {
    AccountInfo info;
    auto tok = get_active_token();
    if (!tok || tok->empty()) {
        return info;
    }

    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = api_base_ + "/user";
    req.headers = auth_headers(*tok);
    req.allow_http_loopback = allow_http_loopback_;
    auto resp = core::HttpClient::request(req);
    info.rate_limit_remaining = resp.rate_limit_remaining;

    if (resp.status_code == 401) {
        info.expired = true;
        info.error = "GitHub session expired or token revoked.";
        diagnostics::Logger::instance().warn("auth", info.error);
        return info;
    }
    if (!resp.ok()) {
        info.error = resp.error.empty() ? ("GitHub API HTTP " + std::to_string(resp.status_code)) : resp.error;
        return info;
    }

    try {
        auto j = nlohmann::json::parse(resp.body);
        auto jstr = [&](const char* k) -> std::string {
            return (j.contains(k) && j[k].is_string()) ? j[k].get<std::string>() : "";
        };
        info.connected = true;
        info.login = jstr("login");
        std::string nm = jstr("name");
        info.name = nm.empty() ? info.login : nm;
        info.email = jstr("email");
        info.avatar_url = jstr("avatar_url");
        info.html_url = jstr("html_url");
    } catch (const std::exception& ex) {
        info.error = std::string("Failed to parse GitHub user response: ") + ex.what();
        return info;
    }

    if (auto it = resp.headers.find("x-oauth-scopes"); it != resp.headers.end()) {
        info.scopes = split_scopes(it->second);
    }

    // Best-effort org fetch
    core::HttpRequestOptions oreq;
    oreq.method = "GET";
    oreq.url = api_base_ + "/user/orgs?per_page=100";
    oreq.headers = auth_headers(*tok);
    oreq.allow_http_loopback = allow_http_loopback_;
    oreq.max_retries = 1;
    auto oresp = core::HttpClient::request(oreq);
    if (oresp.ok()) {
        try {
            auto arr = nlohmann::json::parse(oresp.body);
            if (arr.is_array()) {
                for (const auto& org : arr) {
                    if (org.contains("login") && org["login"].is_string()) {
                        info.organizations.push_back(org["login"].get<std::string>());
                    }
                }
            }
        } catch (...) {}
    }

    return info;
}

AuthResult GitHubAuth::connect_with_token(const std::string& raw_token) {
    AuthResult res;
    std::string token = path_utils::trim(raw_token);
    if (token.empty()) {
        res.error = "Token cannot be empty.";
        return res;
    }

    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = api_base_ + "/user";
    req.headers = auth_headers(token);
    req.allow_http_loopback = allow_http_loopback_;
    auto resp = core::HttpClient::request(req);
    if (resp.status_code == 401) {
        res.error = "Invalid or expired GitHub token.";
        return res;
    }
    if (!resp.ok()) {
        res.error = resp.error.empty() ? ("GitHub API HTTP " + std::to_string(resp.status_code)) : resp.error;
        return res;
    }

    if (test_token_) {
        test_token_ = token;
    } else if (!CredentialStore::save_github_token(token)) {
        res.error = "Failed to save token in Windows Credential Manager.";
        return res;
    }

    res.account = inspect_session();
    res.ok = res.account.connected;
    if (res.ok) {
        diagnostics::Logger::instance().info("auth", "Connected GitHub account: " + res.account.login);
    } else {
        res.error = res.account.error;
    }
    return res;
}

std::optional<std::string> GitHubAuth::read_token_from_git_credential_manager() {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE stdin_rd = nullptr, stdin_wr = nullptr;
    HANDLE stdout_rd = nullptr, stdout_wr = nullptr;
    if (!CreatePipe(&stdin_rd, &stdin_wr, &sa, 0)) return std::nullopt;
    if (!CreatePipe(&stdout_rd, &stdout_wr, &sa, 0)) {
        CloseHandle(stdin_rd); CloseHandle(stdin_wr);
        return std::nullopt;
    }
    SetHandleInformation(stdin_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stdout_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = stdin_rd;
    si.hStdOutput = stdout_wr;
    si.hStdError = stdout_wr;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"git credential fill";
    BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(stdin_rd);
    CloseHandle(stdout_wr);
    if (!ok) {
        CloseHandle(stdin_wr);
        CloseHandle(stdout_rd);
        return std::nullopt;
    }

    const std::string query = "protocol=https\nhost=github.com\n\n";
    DWORD written = 0;
    WriteFile(stdin_wr, query.data(), static_cast<DWORD>(query.size()), &written, nullptr);
    CloseHandle(stdin_wr);

    std::string output;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(stdout_rd, buf, sizeof(buf), &got, nullptr) && got > 0) {
        output.append(buf, got);
        if (output.size() > 16384) break;
    }
    CloseHandle(stdout_rd);
    WaitForSingleObject(pi.hProcess, 8000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("password=", 0) == 0) {
            std::string tok = path_utils::trim(line.substr(9));
            if (!tok.empty()) return tok;
        }
    }
    return std::nullopt;
}

AuthResult GitHubAuth::connect_from_git_credential_manager() {
    AuthResult res;
    auto tok = read_token_from_git_credential_manager();
    if (!tok) {
        res.error = "No GitHub credential found in local Git Credential Manager.";
        return res;
    }
    return connect_with_token(*tok);
}

bool GitHubAuth::disconnect() {
    if (test_token_) {
        test_token_.reset();
        return true;
    }
    bool ok = CredentialStore::delete_github_token();
    diagnostics::Logger::instance().info("auth", "Disconnected GitHub account.");
    return ok;
}

DeviceFlowStart GitHubAuth::start_device_flow(const std::string& client_id, const std::string& scope) {
    DeviceFlowStart out;
    if (path_utils::trim(client_id).empty()) {
        out.error = "GitHub OAuth App Client ID is required for Device Flow. Configure it in Settings or connect via Git Credential Manager / Token.";
        return out;
    }

    core::HttpRequestOptions req;
    req.method = "POST";
    req.url = "https://github.com/login/device/code";
    req.headers = {
        {"Accept", "application/json"},
        {"Content-Type", "application/x-www-form-urlencoded"}
    };
    req.body = "client_id=" + core::HttpClient::url_encode(client_id) +
               "&scope=" + core::HttpClient::url_encode(scope);
    auto resp = core::HttpClient::request(req);
    if (!resp.ok()) {
        out.error = resp.error.empty() ? ("Device flow init HTTP " + std::to_string(resp.status_code)) : resp.error;
        return out;
    }
    try {
        auto j = nlohmann::json::parse(resp.body);
        if (j.contains("error")) {
            out.error = j.value("error_description", j.value("error", "Device flow error"));
            return out;
        }
        out.device_code = j.value("device_code", "");
        out.user_code = j.value("user_code", "");
        out.verification_uri = j.value("verification_uri", "https://github.com/login/device");
        out.expires_in = j.value("expires_in", 900);
        out.interval = j.value("interval", 5);
        out.ok = !out.device_code.empty() && !out.user_code.empty();
        if (!out.ok) out.error = "Incomplete device code response.";
    } catch (...) {
        out.error = "Failed to parse device flow response.";
    }
    return out;
}

AuthResult GitHubAuth::poll_device_flow(const std::string& client_id,
                                        const DeviceFlowStart& flow,
                                        std::function<void(const std::string&)> on_status,
                                        std::atomic<bool>* cancel_flag) {
    AuthResult res;
    int interval = std::max(5, flow.interval);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(flow.expires_in > 0 ? flow.expires_in : 600);

    while (std::chrono::steady_clock::now() < deadline) {
        for (int i = 0; i < interval * 10; ++i) {
            if (cancel_flag && cancel_flag->load()) {
                res.error = "Device flow cancelled.";
                return res;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }

        core::HttpRequestOptions req;
        req.method = "POST";
        req.url = "https://github.com/login/oauth/access_token";
        req.headers = {
            {"Accept", "application/json"},
            {"Content-Type", "application/x-www-form-urlencoded"}
        };
        req.body = "client_id=" + core::HttpClient::url_encode(client_id) +
                   "&device_code=" + core::HttpClient::url_encode(flow.device_code) +
                   "&grant_type=urn:ietf:params:oauth:grant-type:device_code";
        auto resp = core::HttpClient::request(req);
        if (!resp.ok()) continue;

        try {
            auto j = nlohmann::json::parse(resp.body);
            if (j.contains("access_token") && j["access_token"].is_string()) {
                return connect_with_token(j["access_token"].get<std::string>());
            }
            std::string err = j.value("error", "");
            if (err == "authorization_pending") {
                if (on_status) on_status("authorization_pending");
            } else if (err == "slow_down") {
                interval += 5;
                if (on_status) on_status("slow_down");
            } else if (err == "expired_token" || err == "access_denied") {
                res.error = j.value("error_description", err);
                return res;
            } else if (!err.empty()) {
                res.error = j.value("error_description", err);
                return res;
            }
        } catch (...) {}
    }

    res.error = "Device authorization timed out.";
    return res;
}

nlohmann::json GitHubAuth::account_to_json(const AccountInfo& a) const {
    return {
        {"connected", a.connected},
        {"expired", a.expired},
        {"login", a.login},
        {"name", a.name},
        {"email", a.email},
        {"avatar_url", a.avatar_url},
        {"html_url", a.html_url},
        {"scopes", a.scopes},
        {"organizations", a.organizations},
        {"error", a.error},
        {"rate_limit_remaining", a.rate_limit_remaining}
    };
}

} // namespace gitload::auth
