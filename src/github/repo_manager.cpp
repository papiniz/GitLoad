#include "github/repo_manager.h"
#include "core/crypto_utils.h"
#include "core/http_client.h"
#include "core/path_utils.h"

#include <algorithm>

namespace gitload::github {

RepoManager::RepoManager(auth::GitHubAuth& auth) : auth_(auth) {}

std::map<std::string, std::string> RepoManager::headers() const {
    auto tok = auth_.get_active_token();
    std::map<std::string, std::string> h = {
        {"Accept", "application/vnd.github+json"},
        {"X-GitHub-Api-Version", "2022-11-28"}
    };
    if (tok && !tok->empty()) {
        h["Authorization"] = "Bearer " + *tok;
    }
    return h;
}

static std::string jstr(const nlohmann::json& j, const char* k, const std::string& def = "") {
    if (j.contains(k) && j[k].is_string()) return j[k].get<std::string>();
    return def;
}

static RepoInfo parse_repo(const nlohmann::json& j) {
    RepoInfo r;
    r.name = jstr(j, "name");
    r.full_name = jstr(j, "full_name");
    if (j.contains("owner") && j["owner"].is_object()) {
        r.owner = jstr(j["owner"], "login");
    }
    r.description = jstr(j, "description");
    r.is_private = j.contains("private") && j["private"].is_boolean() ? j["private"].get<bool>() : false;
    r.default_branch = jstr(j, "default_branch", "main");
    r.updated_at = jstr(j, "updated_at");
    r.html_url = jstr(j, "html_url");
    r.clone_url = jstr(j, "clone_url");
    r.language = jstr(j, "language");
    r.stargazers_count = j.contains("stargazers_count") && j["stargazers_count"].is_number() ? j["stargazers_count"].get<int>() : 0;
    r.size_kb = j.contains("size") && j["size"].is_number() ? j["size"].get<uint64_t>() : 0ULL;
    r.is_empty = (r.size_kb == 0);
    return r;
}

std::vector<RepoInfo> RepoManager::list_repositories(std::string* out_error, int max_pages) {
    std::vector<RepoInfo> all;
    auto tok = auth_.get_active_token();
    if (!tok) {
        if (out_error) *out_error = "Not authenticated with GitHub.";
        return all;
    }
    for (int page = 1; page <= max_pages; ++page) {
        core::HttpRequestOptions req;
        req.method = "GET";
        req.url = auth_.api_base() + "/user/repos?affiliation=owner,collaborator,organization_member&sort=updated&per_page=100&page=" + std::to_string(page);
        req.headers = headers();
        req.allow_http_loopback = auth_.allow_http_loopback();
        auto resp = core::HttpClient::request(req);
        if (!resp.ok()) {
            if (out_error) *out_error = resp.error.empty() ? ("HTTP " + std::to_string(resp.status_code)) : resp.error;
            break;
        }
        try {
            auto arr = nlohmann::json::parse(resp.body);
            if (!arr.is_array() || arr.empty()) break;
            for (const auto& j : arr) {
                all.push_back(parse_repo(j));
            }
            if (arr.size() < 100) break;
        } catch (...) {
            if (out_error) *out_error = "Failed to parse repositories response.";
            break;
        }
    }
    return all;
}

std::optional<RepoInfo> RepoManager::get_repository(const std::string& owner, const std::string& repo, int* out_status) {
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" + core::HttpClient::url_encode(repo);
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    auto resp = core::HttpClient::request(req);
    if (out_status) *out_status = resp.status_code;
    if (!resp.ok()) return std::nullopt;
    try {
        return parse_repo(nlohmann::json::parse(resp.body));
    } catch (...) {
        return std::nullopt;
    }
}

RepoResult RepoManager::create_repository(const CreateRepoRequest& creq) {
    RepoResult out;
    if (path_utils::trim(creq.name).empty()) {
        out.error = "Repository name is required.";
        return out;
    }
    nlohmann::json body = {
        {"name", path_utils::trim(creq.name)},
        {"description", creq.description},
        {"private", creq.is_private},
        {"auto_init", creq.auto_init}
    };
    if (!creq.gitignore_template.empty()) body["gitignore_template"] = creq.gitignore_template;
    if (!creq.license_template.empty()) body["license_template"] = creq.license_template;

    std::string url = creq.owner_org.empty()
        ? (auth_.api_base() + "/user/repos")
        : (auth_.api_base() + "/orgs/" + core::HttpClient::url_encode(creq.owner_org) + "/repos");

    core::HttpRequestOptions req;
    req.method = "POST";
    req.url = url;
    req.headers = headers();
    req.body = body.dump();
    req.allow_http_loopback = auth_.allow_http_loopback();
    auto resp = core::HttpClient::request(req);
    out.status_code = resp.status_code;
    if (!resp.ok()) {
        try {
            auto j = nlohmann::json::parse(resp.body);
            out.error = j.value("message", "HTTP " + std::to_string(resp.status_code));
        } catch (...) {
            out.error = resp.error.empty() ? ("HTTP " + std::to_string(resp.status_code)) : resp.error;
        }
        return out;
    }
    try {
        out.repo = parse_repo(nlohmann::json::parse(resp.body));
        out.ok = true;
    } catch (...) {
        out.error = "Failed to parse created repository response.";
    }
    return out;
}

std::vector<BranchInfo> RepoManager::list_branches(const std::string& owner, const std::string& repo, std::string* out_error) {
    std::vector<BranchInfo> out;
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" + core::HttpClient::url_encode(repo) + "/branches?per_page=100";
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    auto resp = core::HttpClient::request(req);
    if (!resp.ok()) {
        if (out_error) *out_error = resp.error.empty() ? ("HTTP " + std::to_string(resp.status_code)) : resp.error;
        return out;
    }
    try {
        auto arr = nlohmann::json::parse(resp.body);
        if (arr.is_array()) {
            for (const auto& j : arr) {
                BranchInfo b;
                b.name = j.value("name", "");
                if (j.contains("commit") && j["commit"].is_object()) {
                    b.commit_sha = j["commit"].value("sha", "");
                }
                b.is_protected = j.value("protected", false);
                out.push_back(std::move(b));
            }
        }
    } catch (...) {
        if (out_error) *out_error = "Failed to parse branches.";
    }
    return out;
}

std::optional<std::string> RepoManager::get_branch_head_sha(const std::string& owner, const std::string& repo,
                                                            const std::string& branch, int* out_status) {
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" +
              core::HttpClient::url_encode(repo) + "/git/ref/heads/" + core::HttpClient::url_encode(branch);
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    auto resp = core::HttpClient::request(req);
    if (out_status) *out_status = resp.status_code;
    if (!resp.ok()) return std::nullopt;
    try {
        auto j = nlohmann::json::parse(resp.body);
        if (j.contains("object") && j["object"].is_object()) {
            std::string sha = j["object"].value("sha", "");
            if (!sha.empty()) return sha;
        }
    } catch (...) {}
    return std::nullopt;
}

RemoteTreeSnapshot RepoManager::fetch_recursive_tree(const std::string& owner, const std::string& repo, const std::string& branch) {
    RemoteTreeSnapshot snap;
    int status = 0;
    auto head = get_branch_head_sha(owner, repo, branch, &status);
    if (!head) {
        if (status == 404 || status == 409) {
            snap.ok = true;
            snap.empty_repo = true;
            return snap;
        }
        snap.error = "Failed to resolve branch HEAD (HTTP " + std::to_string(status) + ").";
        return snap;
    }
    snap.head_sha = *head;

    // Resolve commit -> tree SHA
    core::HttpRequestOptions creq;
    creq.method = "GET";
    creq.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" +
               core::HttpClient::url_encode(repo) + "/git/commits/" + *head;
    creq.headers = headers();
    creq.allow_http_loopback = auth_.allow_http_loopback();
    auto cresp = core::HttpClient::request(creq);
    if (!cresp.ok()) {
        snap.error = "Failed to fetch commit metadata (HTTP " + std::to_string(cresp.status_code) + ").";
        return snap;
    }
    try {
        auto cj = nlohmann::json::parse(cresp.body);
        snap.tree_sha = cj.value("tree", nlohmann::json::object()).value("sha", "");
    } catch (...) {
        snap.error = "Invalid commit metadata response.";
        return snap;
    }
    if (snap.tree_sha.empty()) {
        snap.ok = true;
        snap.empty_repo = true;
        return snap;
    }

    core::HttpRequestOptions treq;
    treq.method = "GET";
    treq.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" +
               core::HttpClient::url_encode(repo) + "/git/trees/" + snap.tree_sha + "?recursive=1";
    treq.headers = headers();
    treq.allow_http_loopback = auth_.allow_http_loopback();
    auto tresp = core::HttpClient::request(treq);
    if (!tresp.ok()) {
        snap.error = "Failed to fetch remote tree (HTTP " + std::to_string(tresp.status_code) + ").";
        return snap;
    }
    try {
        auto tj = nlohmann::json::parse(tresp.body);
        snap.truncated = tj.value("truncated", false);
        if (tj.contains("tree") && tj["tree"].is_array()) {
            for (const auto& item : tj["tree"]) {
                TreeEntry e;
                e.path = item.value("path", "");
                e.mode = item.value("mode", "100644");
                e.type = item.value("type", "blob");
                e.sha = item.value("sha", "");
                e.size = item.value("size", 0ULL);
                snap.entries.push_back(std::move(e));
            }
        }
        snap.ok = true;
    } catch (...) {
        snap.error = "Failed to parse remote tree response.";
    }
    return snap;
}

std::optional<std::string> RepoManager::fetch_file_content(const std::string& owner, const std::string& repo,
                                                           const std::string& path, const std::string& ref) {
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/repos/" + core::HttpClient::url_encode(owner) + "/" +
              core::HttpClient::url_encode(repo) + "/contents/" + path +
              (ref.empty() ? "" : ("?ref=" + core::HttpClient::url_encode(ref)));
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    auto resp = core::HttpClient::request(req);
    if (!resp.ok()) return std::nullopt;
    try {
        auto j = nlohmann::json::parse(resp.body);
        if (j.value("encoding", "") == "base64" && j.contains("content")) {
            std::string b64 = j["content"].get<std::string>();
            b64.erase(std::remove_if(b64.begin(), b64.end(), [](char c) { return c == '\n' || c == '\r'; }), b64.end());
            auto decoded = crypto::base64_decode(b64);
            if (!decoded) return std::nullopt;
            return std::string(decoded->begin(), decoded->end());
        }
    } catch (...) {}
    return std::nullopt;
}

std::vector<std::string> RepoManager::list_gitignore_templates() {
    std::vector<std::string> out;
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/gitignore/templates";
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    req.max_retries = 1;
    auto resp = core::HttpClient::request(req);
    if (!resp.ok()) return out;
    try {
        auto arr = nlohmann::json::parse(resp.body);
        if (arr.is_array()) {
            for (const auto& v : arr) {
                if (v.is_string()) out.push_back(v.get<std::string>());
            }
        }
    } catch (...) {}
    return out;
}

std::vector<nlohmann::json> RepoManager::list_licenses() {
    std::vector<nlohmann::json> out;
    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = auth_.api_base() + "/licenses";
    req.headers = headers();
    req.allow_http_loopback = auth_.allow_http_loopback();
    req.max_retries = 1;
    auto resp = core::HttpClient::request(req);
    if (!resp.ok()) return out;
    try {
        auto arr = nlohmann::json::parse(resp.body);
        if (arr.is_array()) {
            for (const auto& v : arr) {
                out.push_back({{"key", v.value("key", "")}, {"name", v.value("name", "")}});
            }
        }
    } catch (...) {}
    return out;
}

nlohmann::json RepoManager::repo_to_json(const RepoInfo& r) {
    return {
        {"name", r.name},
        {"owner", r.owner},
        {"full_name", r.full_name},
        {"description", r.description},
        {"private", r.is_private},
        {"empty", r.is_empty},
        {"default_branch", r.default_branch},
        {"updated_at", r.updated_at},
        {"html_url", r.html_url},
        {"clone_url", r.clone_url},
        {"language", r.language},
        {"stargazers_count", r.stargazers_count},
        {"size_kb", r.size_kb}
    };
}

nlohmann::json RepoManager::branch_to_json(const BranchInfo& b) {
    return {
        {"name", b.name},
        {"commit_sha", b.commit_sha},
        {"protected", b.is_protected}
    };
}

nlohmann::json RepoManager::tree_entry_to_json(const TreeEntry& e) {
    return {
        {"path", e.path},
        {"mode", e.mode},
        {"type", e.type},
        {"sha", e.sha},
        {"size", e.size}
    };
}

} // namespace gitload::github
