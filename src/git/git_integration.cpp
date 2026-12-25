#include "git/git_integration.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"

#include <windows.h>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <vector>

namespace gitload::git {

static std::vector<wchar_t> build_env_block(const std::map<std::string, std::string>& extra_env) {
    if (extra_env.empty()) return {};
    LPWCH raw = GetEnvironmentStringsW();
    if (!raw) return {};
    std::map<std::string, std::pair<std::wstring, std::wstring>> env;
    for (LPWCH p = raw; *p; p += wcslen(p) + 1) {
        std::wstring entry(p);
        auto eq = entry.find(L'=');
        if (eq == std::wstring::npos || eq == 0) continue;
        std::wstring k = entry.substr(0, eq);
        std::wstring v = entry.substr(eq + 1);
        env[path_utils::to_lower_ascii(path_utils::wide_to_utf8(k))] = {k, v};
    }
    FreeEnvironmentStringsW(raw);
    for (const auto& [k, v] : extra_env) {
        env[path_utils::to_lower_ascii(k)] = {path_utils::utf8_to_wide(k), path_utils::utf8_to_wide(v)};
    }
    std::vector<wchar_t> block;
    for (const auto& [kl, kv] : env) {
        (void)kl;
        std::wstring line = kv.first + L"=" + kv.second;
        block.insert(block.end(), line.begin(), line.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

ProcessResult GitIntegration::run_command(const std::wstring& cmdline,
                                          const std::filesystem::path& cwd,
                                          const std::map<std::string, std::string>& extra_env,
                                          int timeout_ms) {
    ProcessResult res;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_rd = nullptr, out_wr = nullptr;
    HANDLE err_rd = nullptr, err_wr = nullptr;
    if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) return res;
    if (!CreatePipe(&err_rd, &err_wr, &sa, 0)) {
        CloseHandle(out_rd); CloseHandle(out_wr);
        return res;
    }
    SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = out_wr;
    si.hStdError = err_wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    auto env_block = build_env_block(extra_env);
    DWORD flags = CREATE_NO_WINDOW | (env_block.empty() ? 0 : CREATE_UNICODE_ENVIRONMENT);
    std::wstring mutable_cmd = cmdline;
    std::wstring wcwd = cwd.empty() ? L"" : cwd.wstring();

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, flags,
        env_block.empty() ? nullptr : env_block.data(),
        wcwd.empty() ? nullptr : wcwd.c_str(),
        &si, &pi);

    CloseHandle(out_wr);
    CloseHandle(err_wr);

    if (!ok) {
        CloseHandle(out_rd);
        CloseHandle(err_rd);
        res.stderr_text = "CreateProcessW failed (err=" + std::to_string(GetLastError()) + ")";
        return res;
    }

    auto read_pipe = [](HANDLE h) {
        std::string s;
        char buf[4096];
        DWORD got = 0;
        while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
            s.append(buf, got);
            if (s.size() > 1024 * 1024) break;
        }
        return s;
    };

    DWORD wait = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_ms));
    res.stdout_text = diagnostics::Logger::redact_secrets(read_pipe(out_rd));
    res.stderr_text = diagnostics::Logger::redact_secrets(read_pipe(err_rd));
    CloseHandle(out_rd);
    CloseHandle(err_rd);

    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        res.exit_code = 124;
        res.stderr_text += "\nCommand timed out.";
    } else {
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        res.exit_code = static_cast<int>(code);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return res;
}

bool GitIntegration::is_git_installed() {
    return run_command(L"git --version").ok();
}

bool GitIntegration::is_git_lfs_installed() {
    return run_command(L"git lfs version").ok();
}

std::string GitIntegration::git_version() {
    auto r = run_command(L"git --version");
    return r.ok() ? path_utils::trim(r.stdout_text) : "";
}

std::string GitIntegration::git_lfs_version() {
    auto r = run_command(L"git lfs version");
    return r.ok() ? path_utils::trim(r.stdout_text) : "";
}

static std::wstring quote_arg(const std::string& a) {
    std::wstring w = path_utils::utf8_to_wide(a);
    std::wstring out = L"\"";
    for (wchar_t c : w) {
        if (c == L'"') out += L"\\\"";
        else out.push_back(c);
    }
    out += L"\"";
    return out;
}

ProcessResult GitIntegration::push_directory_with_lfs(
    const std::string& remote_url,
    const std::string& branch,
    const std::string& commit_message,
    const std::filesystem::path& staging_dir,
    const std::vector<std::string>& relative_files,
    const std::vector<std::string>& lfs_patterns,
    const std::string& auth_token,
    const std::string& author_name,
    const std::string& author_email) {

    auto temp_repo = path_utils::get_app_data_dir() / L"tmp_git" / path_utils::utf8_to_wide(crypto::random_hex_id(8));
    std::error_code ec;
    std::filesystem::create_directories(temp_repo, ec);

    std::filesystem::path askpass_path;
    std::map<std::string, std::string> env = {
        {"GIT_TERMINAL_PROMPT", "0"},
        {"GIT_AUTHOR_NAME", author_name},
        {"GIT_AUTHOR_EMAIL", author_email},
        {"GIT_COMMITTER_NAME", author_name},
        {"GIT_COMMITTER_EMAIL", author_email}
    };

    if (!auth_token.empty()) {
        askpass_path = temp_repo.parent_path() / (L"askpass_" + path_utils::utf8_to_wide(crypto::random_hex_id(6)) + L".cmd");
        std::ofstream ap(askpass_path, std::ios::binary | std::ios::trunc);
        ap << "@echo off\r\n"
           << "echo %* | findstr /i \"username\" >nul && (echo x-access-token) || (echo %GITLOAD_ASKPASS_TOKEN%)\r\n";
        ap.close();
        env["GIT_ASKPASS"] = path_utils::wide_to_utf8(askpass_path.wstring());
        env["GITLOAD_ASKPASS_TOKEN"] = auth_token;
    }

    auto cleanup = [&]() {
        std::error_code cec;
        if (!askpass_path.empty()) std::filesystem::remove(askpass_path, cec);
        std::filesystem::remove_all(temp_repo, cec);
    };

    auto r = run_command(L"git init -b " + quote_arg(branch), temp_repo, env);
    if (!r.ok()) { cleanup(); return r; }

    run_command(L"git config user.name " + quote_arg(author_name), temp_repo, env);
    run_command(L"git config user.email " + quote_arg(author_email), temp_repo, env);
    run_command(L"git remote add origin " + quote_arg(remote_url), temp_repo, env);

    // Fetch existing branch if present (ignore error for empty repo)
    auto fr = run_command(L"git fetch --depth 1 origin " + quote_arg(branch), temp_repo, env);
    if (fr.ok()) {
        run_command(L"git checkout -B " + quote_arg(branch) + L" FETCH_HEAD", temp_repo, env);
    }

    if (!lfs_patterns.empty()) {
        run_command(L"git lfs install --local", temp_repo, env);
        for (const auto& pat : lfs_patterns) {
            run_command(L"git lfs track " + quote_arg(pat), temp_repo, env);
        }
    }

    // Copy staged files into temp repo
    for (const auto& rel : relative_files) {
        auto src = path_utils::safe_join_under(staging_dir, rel);
        auto dst = path_utils::safe_join_under(temp_repo, rel);
        if (!src || !dst) continue;
        if (dst->has_parent_path()) std::filesystem::create_directories(dst->parent_path(), ec);
        std::filesystem::copy_file(*src, *dst, std::filesystem::copy_options::overwrite_existing, ec);
    }

    r = run_command(L"git add -A", temp_repo, env);
    if (!r.ok()) { cleanup(); return r; }

    r = run_command(L"git commit -m " + quote_arg(commit_message), temp_repo, env);
    if (!r.ok() && r.stdout_text.find("nothing to commit") == std::string::npos) {
        cleanup();
        return r;
    }

    r = run_command(L"git push origin " + quote_arg(branch), temp_repo, env, 120000);
    cleanup();
    return r;
}

bool GitIntegration::repo_has_secret_in_history(const std::filesystem::path& repo_dir) {
    auto r = run_command(L"git log --all -n 10 --oneline", repo_dir);
    return r.ok() && !path_utils::trim(r.stdout_text).empty();
}

} // namespace gitload::git
