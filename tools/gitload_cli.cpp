#include "auth/github_auth.h"
#include "core/crypto_utils.h"
#include "core/http_client.h"
#include "core/path_utils.h"
#include "github/repo_manager.h"
#include "scanner/security_scanner.h"
#include "updater/update_manager.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

static std::string get_arg(int argc, char** argv, const std::string& key, const std::string& def = "") {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == key) return argv[i + 1];
    }
    return def;
}

static bool has_flag(int argc, char** argv, const std::string& key) {
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == key) return true;
    }
    return false;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "gitload_cli commands:\n"
                  << "  scan <dir>\n"
                  << "  create-repo --name <n> [--private] [--description <d>]\n"
                  << "  publish-release --owner <o> --repo <r> --tag <t> --name <n> --notes <file> --asset <file>...\n"
                  << "  verify-update --owner <o> --repo <r> --current-version <v>\n";
        return 1;
    }

    std::string cmd = argv[1];

    if (cmd == "scan" && argc >= 3) {
        std::string target = argv[2];
        gitload::scanner::SourceMapping m;
        m.local_path = target;
        m.is_directory = std::filesystem::is_directory(gitload::path_utils::utf8_to_wide(target));
        auto report = gitload::scanner::SecurityScanner::scan_paths({m});
        auto j = gitload::scanner::SecurityScanner::report_to_json(report);
        std::cout << j["counts"].dump(2) << "\n";
        std::cout << "Certificate summary: " << j["cert_summary"].dump() << "\n";
        for (const auto& f : report.findings) {
            if (f.severity == gitload::scanner::Severity::Critical ||
                f.severity == gitload::scanner::Severity::High) {
                std::cout << "[" << gitload::scanner::SecurityScanner::severity_to_string(f.severity) << "] "
                          << f.repo_path << ":" << f.line << " — " << f.rule_name
                          << " (" << f.description << ")\n";
            }
        }
        for (const auto& cf : report.cert_findings) {
            std::cout << "[CERT:" << gitload::scanner::CertFilter::category_to_string(cf.category) << "] "
                      << cf.repo_path << " priv=" << (cf.contains_private_key ? "YES" : "NO") << "\n";
        }
        return (report.critical_count > 0) ? 2 : 0;
    }

    if (cmd == "create-repo") {
        std::string name = get_arg(argc, argv, "--name");
        if (name.empty()) { std::cerr << "--name required\n"; return 1; }
        gitload::auth::GitHubAuth auth;
        auto tok = gitload::auth::GitHubAuth::read_token_from_git_credential_manager();
        if (!tok) { std::cerr << "No GitHub credential found in GCM.\n"; return 2; }
        auth.set_ephemeral_token_for_test(*tok);
        auto acct = auth.inspect_session();
        if (!acct.connected) { std::cerr << "Auth failed: " << acct.error << "\n"; return 2; }

        gitload::github::RepoManager rm(auth);
        int status = 0;
        if (auto existing = rm.get_repository(acct.login, name, &status)) {
            std::cout << "EXISTING: " << existing->html_url << " private=" << existing->is_private << "\n";
            return 0;
        }
        gitload::github::CreateRepoRequest creq;
        creq.name = name;
        creq.description = get_arg(argc, argv, "--description", "GitLoad");
        creq.is_private = !has_flag(argc, argv, "--public");
        auto res = rm.create_repository(creq);
        if (!res.ok) {
            std::cerr << "Create failed: " << res.error << " (HTTP " << res.status_code << ")\n";
            return 3;
        }
        std::cout << "CREATED: " << res.repo.html_url << " private=" << res.repo.is_private
                  << " default_branch=" << res.repo.default_branch << "\n";
        return 0;
    }

    if (cmd == "publish-release") {
        std::string owner = get_arg(argc, argv, "--owner");
        std::string repo = get_arg(argc, argv, "--repo");
        std::string tag = get_arg(argc, argv, "--tag");
        std::string name = get_arg(argc, argv, "--name", tag);
        std::string notes_file = get_arg(argc, argv, "--notes");
        std::vector<std::string> assets;
        for (int i = 1; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--asset") assets.push_back(argv[i + 1]);
        }
        if (owner.empty() || repo.empty() || tag.empty()) {
            std::cerr << "--owner, --repo, --tag required\n";
            return 1;
        }
        std::string notes;
        if (!notes_file.empty()) {
            std::ifstream ifs(gitload::path_utils::utf8_to_wide(notes_file));
            notes.assign(std::istreambuf_iterator<char>(ifs), {});
        }
        auto tok = gitload::auth::GitHubAuth::read_token_from_git_credential_manager();
        if (!tok) { std::cerr << "No GitHub credential found.\n"; return 2; }

        std::map<std::string, std::string> hdrs = {
            {"Authorization", "Bearer " + *tok},
            {"Accept", "application/vnd.github+json"},
            {"X-GitHub-Api-Version", "2022-11-28"}
        };

        gitload::core::HttpRequestOptions req;
        req.method = "POST";
        req.url = "https://api.github.com/repos/" + owner + "/" + repo + "/releases";
        req.headers = hdrs;
        req.body = nlohmann::json({
            {"tag_name", tag},
            {"name", name},
            {"body", notes},
            {"draft", false},
            {"prerelease", false}
        }).dump();
        auto resp = gitload::core::HttpClient::request(req);
        if (!resp.ok()) {
            std::cerr << "Create release failed HTTP " << resp.status_code << ": " << resp.body << "\n";
            return 3;
        }
        auto rj = nlohmann::json::parse(resp.body);
        std::string upload_url = rj.value("upload_url", "");
        auto brace = upload_url.find('{');
        if (brace != std::string::npos) upload_url = upload_url.substr(0, brace);
        std::string html_url = rj.value("html_url", "");
        std::cout << "RELEASE_CREATED: " << html_url << "\n";

        for (const auto& ap : assets) {
            std::filesystem::path p(gitload::path_utils::utf8_to_wide(ap));
            std::string fname = gitload::path_utils::wide_to_utf8(p.filename().wstring());
            std::ifstream ifs(p, std::ios::binary);
            std::string data((std::istreambuf_iterator<char>(ifs)), {});
            if (data.empty()) {
                std::cerr << "Asset empty/missing: " << ap << "\n";
                return 4;
            }
            gitload::core::HttpRequestOptions ureq;
            ureq.method = "POST";
            ureq.url = upload_url + "?name=" + gitload::core::HttpClient::url_encode(fname);
            ureq.headers = {
                {"Authorization", "Bearer " + *tok},
                {"Accept", "application/vnd.github+json"},
                {"Content-Type", "application/octet-stream"}
            };
            ureq.body = std::move(data);
            ureq.timeout_ms = 120000;
            auto uresp = gitload::core::HttpClient::request(ureq);
            if (!uresp.ok()) {
                std::cerr << "Asset upload failed for " << fname << " HTTP " << uresp.status_code << "\n";
                return 5;
            }
            std::cout << "UPLOADED_ASSET: " << fname << "\n";
        }
        return 0;
    }

    if (cmd == "verify-update") {
        std::string owner = get_arg(argc, argv, "--owner");
        std::string repo = get_arg(argc, argv, "--repo", "GitLoad");
        std::string cur_ver = get_arg(argc, argv, "--current-version", "0.9.0");
        auto tok = gitload::auth::GitHubAuth::read_token_from_git_credential_manager();

        gitload::updater::UpdateManager um(owner, repo, cur_ver);
        if (tok) um.set_auth_token(*tok);
        auto check = um.check_for_updates(false);
        std::cout << gitload::updater::UpdateManager::check_result_to_json(check).dump(2) << "\n";
        if (!check.ok || !check.update_available) {
            return check.ok ? 0 : 3;
        }
        auto tmp_dir = std::filesystem::temp_directory_path() / ("gl_verify_" + gitload::crypto::random_hex_id(4));
        auto dl = um.download_and_verify(check.latest, tmp_dir);
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
        std::cout << gitload::updater::UpdateManager::download_result_to_json(dl).dump(2) << "\n";
        return dl.ok ? 0 : 7;
    }

    std::cerr << "Unknown command.\n";
    return 1;
}
