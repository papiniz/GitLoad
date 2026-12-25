#include <doctest/doctest.h>

#include "auth/github_auth.h"
#include "core/crypto_utils.h"
#include "core/database.h"
#include "core/path_utils.h"
#include "git/git_integration.h"
#include "github/repo_manager.h"
#include "sanitizer/staging_manager.h"
#include "scanner/security_scanner.h"
#include "upload/upload_engine.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

#pragma comment(lib, "ws2_32.lib")

namespace fs = std::filesystem;

namespace {

// Minimal loopback mock GitHub REST + Git Data API server for safe isolated integration testing.
class MockGitHubServer {
public:
    std::string head_sha = "1111111111111111111111111111111111111111";
    std::string tree_sha = "2222222222222222222222222222222222222222";
    int last_rate_limit_hits = 0;
    std::atomic<bool> fail_once_429{false};
    std::atomic<bool> expire_auth{false};
    std::atomic<bool> repo_private{true};
    std::atomic<bool> repo_deleted{false};
    std::atomic<bool> grant_delete_scope{false};
    std::string last_tree_body;
    std::string last_commit_body;
    std::string last_repo_created;
    std::vector<std::pair<std::string, std::string>> remote_blobs = {
        {"keep.txt", "blob_keep"},
        {"src/old.txt", "blob_old"},
        {"docs/stale.md", "blob_stale"}
    };

    bool start() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        int len = sizeof(addr);
        getsockname(listen_sock_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        if (listen(listen_sock_, 16) != 0) return false;
        running_.store(true);
        thread_ = std::thread([this]() { serve(); });
        return true;
    }

    void stop() {
        running_.store(false);
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (thread_.joinable()) thread_.join();
    }

    std::string base_url() const { return "http://127.0.0.1:" + std::to_string(port_); }
    ~MockGitHubServer() { stop(); }

private:
    void serve() {
        while (running_.load()) {
            SOCKET client = accept(listen_sock_, nullptr, nullptr);
            if (client == INVALID_SOCKET) break;
            std::string req;
            char buf[4096];
            size_t content_len = 0;
            size_t header_end = std::string::npos;
            while (true) {
                int got = recv(client, buf, sizeof(buf), 0);
                if (got <= 0) break;
                req.append(buf, got);
                if (header_end == std::string::npos) {
                    header_end = req.find("\r\n\r\n");
                    if (header_end != std::string::npos) {
                        std::string hdrs = gitload::path_utils::to_lower_ascii(req.substr(0, header_end));
                        auto pos = hdrs.find("content-length:");
                        if (pos != std::string::npos) {
                            content_len = std::stoull(hdrs.substr(pos + 15));
                        }
                    }
                }
                if (header_end != std::string::npos && req.size() >= header_end + 4 + content_len) break;
            }
            std::istringstream iss(req);
            std::string method, path;
            iss >> method >> path;
            std::string body = (header_end != std::string::npos) ? req.substr(header_end + 4) : "";

            int status = 200;
            std::string resp_body = "{}";
            std::string extra_hdr;

            if (expire_auth.load()) {
                status = 401;
                resp_body = R"({"message":"Bad credentials"})";
            } else if (fail_once_429.exchange(false)) {
                status = 429;
                last_rate_limit_hits++;
                extra_hdr = "Retry-After: 1\r\n";
                resp_body = R"({"message":"rate limit"})";
            } else if (method == "GET" && path == "/user") {
                resp_body = R"({"login":"testuser","name":"Test User","html_url":"https://github.com/testuser"})";
                extra_hdr = grant_delete_scope.load()
                    ? "X-OAuth-Scopes: repo, gist, delete_repo\r\nX-RateLimit-Remaining: 4999\r\n"
                    : "X-OAuth-Scopes: repo, gist\r\nX-RateLimit-Remaining: 4999\r\n";
            } else if (method == "GET" && path.rfind("/user/orgs", 0) == 0) {
                resp_body = "[]";
            } else if (method == "GET" && path.rfind("/user/repos", 0) == 0) {
                resp_body = R"([{"name":"demo","full_name":"testuser/demo","owner":{"login":"testuser"},"private":true,"default_branch":"main","size":10}])";
            } else if (method == "GET" && path == "/repos/testuser/demo") {
                if (repo_deleted.load()) {
                    status = 404;
                    resp_body = R"({"message":"Not Found"})";
                } else {
                    std::string pv = repo_private.load() ? "true" : "false";
                    resp_body = R"({"name":"demo","full_name":"testuser/demo","owner":{"login":"testuser"},"private":)" + pv + R"(,"default_branch":"main","size":10,"permissions":{"admin":true,"push":true}})";
                }
            } else if (method == "PATCH" && path == "/repos/testuser/demo") {
                if (body.find("\"private\":false") != std::string::npos) repo_private.store(false);
                if (body.find("\"private\":true") != std::string::npos) repo_private.store(true);
                std::string pv = repo_private.load() ? "true" : "false";
                resp_body = R"({"name":"demo","full_name":"testuser/demo","owner":{"login":"testuser"},"private":)" + pv + R"(,"default_branch":"main","size":10})";
            } else if (method == "DELETE" && path == "/repos/testuser/demo") {
                if (!grant_delete_scope.load()) {
                    status = 403;
                    resp_body = R"({"message":"Must have admin rights"})";
                } else {
                    repo_deleted.store(true);
                    status = 204;
                    resp_body = "";
                }
            } else if (method == "GET" && path.find("/commits?") != std::string::npos) {
                resp_body = R"([{"sha":"1111111111111111111111111111111111111111","html_url":"https://github.com/testuser/demo/commit/1111111","commit":{"message":"Initial commit","author":{"name":"testuser","date":"2026-12-25T10:00:00Z"}}}])";
            } else if (method == "POST" && path == "/user/repos") {
                last_repo_created = body;
                status = 201;
                resp_body = R"({"name":"created-repo","full_name":"testuser/created-repo","owner":{"login":"testuser"},"private":true,"default_branch":"main","html_url":"https://github.com/testuser/created-repo","size":0})";
            } else if (method == "GET" && path.find("/branches") != std::string::npos) {
                resp_body = R"([{"name":"main","protected":false,"commit":{"sha":")" + head_sha + R"("}}])";
            } else if (method == "GET" && path.find("/git/ref/heads/") != std::string::npos) {
                resp_body = R"({"object":{"sha":")" + head_sha + R"("}})";
            } else if (method == "GET" && path.find("/git/commits/") != std::string::npos) {
                resp_body = R"({"tree":{"sha":")" + tree_sha + R"("}})";
            } else if (method == "GET" && path.find("/git/trees/") != std::string::npos) {
                nlohmann::json t = nlohmann::json::array();
                for (const auto& [bp, bsha] : remote_blobs) {
                    t.push_back({{"path", bp}, {"mode", "100644"}, {"type", "blob"}, {"sha", bsha}, {"size", 10}});
                }
                resp_body = nlohmann::json({{"truncated", false}, {"tree", t}}).dump();
            } else if (method == "POST" && path.find("/git/blobs") != std::string::npos) {
                status = 201;
                resp_body = R"({"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})";
            } else if (method == "POST" && path.find("/git/trees") != std::string::npos) {
                last_tree_body = body;
                status = 201;
                tree_sha = "3333333333333333333333333333333333333333";
                resp_body = R"({"sha":")" + tree_sha + R"("})";
            } else if (method == "POST" && path.find("/git/commits") != std::string::npos) {
                last_commit_body = body;
                status = 201;
                head_sha = "4444444444444444444444444444444444444444";
                resp_body = R"({"sha":")" + head_sha + R"("})";
            } else if (method == "PATCH" && path.find("/git/refs/heads/") != std::string::npos) {
                resp_body = R"({"object":{"sha":")" + head_sha + R"("}})";
            }

            std::ostringstream oss;
            oss << "HTTP/1.1 " << status << " OK\r\n"
                << "Content-Type: application/json\r\n"
                << extra_hdr
                << "Content-Length: " << resp_body.size() << "\r\n"
                << "Connection: close\r\n\r\n"
                << resp_body;
            std::string raw = oss.str();
            send(client, raw.data(), static_cast<int>(raw.size()), 0);
            closesocket(client);
        }
    }

    SOCKET listen_sock_ = INVALID_SOCKET;
    int port_ = 0;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

} // namespace

TEST_CASE("GitHub API auth, repos, 4 upload modes, conflict detection, and rate-limit retry") {
    MockGitHubServer srv;
    REQUIRE(srv.start());

    auto db_path = fs::temp_directory_path() / ("gitload_db_" + gitload::crypto::random_hex_id(4) + ".db");
    gitload::core::Database db;
    REQUIRE(db.open(gitload::path_utils::wide_to_utf8(db_path.wstring())));

    gitload::auth::GitHubAuth auth(srv.base_url(), true);
    auth.set_ephemeral_token_for_test("test_ephemeral_token");

    // Auth & rate-limit retry
    srv.fail_once_429.store(true);
    auto acct = auth.inspect_session();
    CHECK(acct.connected);
    CHECK(acct.login == "testuser");
    CHECK(srv.last_rate_limit_hits == 1);

    gitload::github::RepoManager rm(auth);
    auto repos = rm.list_repositories();
    CHECK(repos.size() == 1);

    auto created = rm.create_repository({"created-repo", "", "desc", true});
    CHECK(created.ok);
    CHECK(created.repo.is_private);

    auto branches = rm.list_branches("testuser", "demo");
    CHECK(branches.size() == 1);

    auto commits = rm.list_commits("testuser", "demo", "main", 10);
    REQUIRE(commits.size() == 1);
    CHECK(commits[0].message == "Initial commit");

    auto vis_res = rm.update_repository_visibility("testuser", "demo", false);
    CHECK(vis_res.ok);
    CHECK(vis_res.verified);
    CHECK_FALSE(vis_res.repo.is_private);

    auto bad_del = rm.delete_repository("testuser", "demo", "wrong-name");
    CHECK_FALSE(bad_del.ok);

    auto no_scope_del = rm.delete_repository("testuser", "demo", "testuser/demo");
    CHECK_FALSE(no_scope_del.ok);
    CHECK(no_scope_del.missing_permission);

    srv.grant_delete_scope.store(true);
    auto ok_del = rm.delete_repository("testuser", "demo", "testuser/demo");
    CHECK(ok_del.ok);
    CHECK(ok_del.verified_deleted);

    // Prepare staged files
    auto src_dir = fs::temp_directory_path() / ("gitload_up_" + gitload::crypto::random_hex_id(4));
    auto stg_dir = fs::temp_directory_path() / ("gitload_upstg_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(src_dir / "docs");
    { std::ofstream(src_dir / "keep.txt") << "new keep"; }
    { std::ofstream(src_dir / "docs/new.md") << "# doc"; }

    gitload::scanner::SourceMapping sm{gitload::path_utils::wide_to_utf8(src_dir.wstring()), "", true};
    auto scan = gitload::scanner::SecurityScanner::scan_paths({sm});
    gitload::sanitizer::StagingManager staging(stg_dir);
    REQUIRE(staging.create_session("u1"));
    REQUIRE(staging.populate_from_scan(scan));

    auto snap = rm.fetch_recursive_tree("testuser", "demo", "main");
    REQUIRE(snap.ok);

    using gitload::upload::UploadEngine;
    using gitload::upload::UploadMode;

    // 1. PreserveExisting: keep.txt is NOT modified or deleted
    auto p_pres = UploadEngine::build_plan("testuser", "demo", "main", UploadMode::PreserveExisting, "", snap, staging);
    CHECK(p_pres.files_to_add.size() == 1); // docs/new.md
    CHECK(p_pres.files_to_modify.empty());
    CHECK(p_pres.files_to_delete.empty());

    // 2. ReplaceMatching: keep.txt IS modified, no deletes
    auto p_rep = UploadEngine::build_plan("testuser", "demo", "main", UploadMode::ReplaceMatching, "", snap, staging);
    CHECK(p_rep.files_to_add.size() == 1);
    CHECK(p_rep.files_to_modify.size() == 1);
    CHECK(p_rep.files_to_delete.empty());

    // 3. SyncDirectory on "docs": docs/stale.md IS marked for deletion, src/old.txt is untouched
    auto p_sync = UploadEngine::build_plan("testuser", "demo", "main", UploadMode::SyncDirectory, "docs", snap, staging);
    REQUIRE(p_sync.files_to_delete.size() == 1);
    CHECK(p_sync.files_to_delete[0] == "docs/stale.md");

    // 4. ReplaceRepository: removes all remote files not in staged set
    auto p_all = UploadEngine::build_plan("testuser", "demo", "main", UploadMode::ReplaceRepository, "", snap, staging);
    CHECK(p_all.files_to_delete.size() == 2); // src/old.txt, docs/stale.md

    // Execute real publish against mock Git Data API + verify commit recorded in SQLite
    auto gate = UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    REQUIRE(gate.passed);

    UploadEngine engine(auth, rm, db);
    // ReplaceRepository without destructive confirmation MUST block
    auto blocked_res = engine.publish(p_all, staging, gate, "replace all", false, false);
    CHECK(blocked_res.gate_blocked);

    // ReplaceMatching succeeds and verifies remote commit
    auto ok_res = engine.publish(p_rep, staging, gate, "test publish");
    CHECK(ok_res.ok);
    CHECK(ok_res.remote_verified);
    CHECK(ok_res.commit_sha == "4444444444444444444444444444444444444444");
    CHECK(db.list_history().size() == 1);

    // Remote conflict detection: plan had old head_sha, server moved on
    auto conflict_res = engine.publish(p_rep, staging, gate, "stale push");
    CHECK_FALSE(conflict_res.ok);
    CHECK(conflict_res.conflict_detected);

    // Auth expiry handling
    srv.expire_auth.store(true);
    auto exp_acct = auth.inspect_session();
    CHECK(exp_acct.expired);
    CHECK_FALSE(exp_acct.connected);

    staging.destroy_session();
    db.close();
    fs::remove(db_path);
    fs::remove_all(src_dir);
    fs::remove_all(stg_dir);
}

TEST_CASE("Local bare Git push succeeds via GitIntegration without modifying original directory") {
    auto root = fs::temp_directory_path() / ("gitload_bare_" + gitload::crypto::random_hex_id(4));
    auto bare = root / "remote.git";
    auto stage = root / "stage";
    fs::create_directories(bare);
    fs::create_directories(stage);

    REQUIRE(gitload::git::GitIntegration::run_command(L"git init --bare -b main", bare).ok());
    { std::ofstream(stage / "hello.txt") << "gitload local push ok\n"; }

    auto res = gitload::git::GitIntegration::push_directory_with_lfs(
        gitload::path_utils::wide_to_utf8(bare.wstring()),
        "main", "initial local test commit", stage, {"hello.txt"}, {});
    CHECK(res.ok());

    auto log = gitload::git::GitIntegration::run_command(L"git log -1 --oneline", bare);
    CHECK(log.ok());
    CHECK(log.stdout_text.find("initial local test commit") != std::string::npos);

    fs::remove_all(root);
}
