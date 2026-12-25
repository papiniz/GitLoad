#include "updater/update_manager.h"
#include "core/crypto_utils.h"
#include "core/http_client.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"
#include "updater/release_pubkey.h"

#include <windows.h>
#include <shellapi.h>

#include <fstream>
#include <regex>
#include <sstream>

namespace gitload::updater {

SemVer SemVer::parse(const std::string& raw) {
    SemVer v;
    std::string s = path_utils::trim(raw);
    if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.erase(s.begin());
    static const std::regex kRx(R"(^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$)");
    std::smatch m;
    if (!std::regex_match(s, m, kRx)) return v;
    try {
        v.major = std::stoi(m[1].str());
        v.minor = std::stoi(m[2].str());
        v.patch = std::stoi(m[3].str());
        if (m[4].matched) v.prerelease = m[4].str();
        v.valid = true;
    } catch (...) {
        v.valid = false;
    }
    return v;
}

int SemVer::compare(const SemVer& other) const {
    if (major != other.major) return major < other.major ? -1 : 1;
    if (minor != other.minor) return minor < other.minor ? -1 : 1;
    if (patch != other.patch) return patch < other.patch ? -1 : 1;
    if (prerelease.empty() && other.prerelease.empty()) return 0;
    if (prerelease.empty()) return 1;       // stable > prerelease
    if (other.prerelease.empty()) return -1;
    if (prerelease == other.prerelease) return 0;
    return prerelease < other.prerelease ? -1 : 1;
}

std::string SemVer::to_string() const {
    std::string s = std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch);
    if (!prerelease.empty()) s += "-" + prerelease;
    return s;
}

UpdateManager::UpdateManager(std::string owner,
                             std::string repo,
                             std::string installed_version,
                             std::string api_base,
                             bool allow_http_loopback)
    : owner_(std::move(owner)),
      repo_(std::move(repo)),
      installed_version_(std::move(installed_version)),
      api_base_(std::move(api_base)),
      allow_http_loopback_(allow_http_loopback) {
    while (!api_base_.empty() && api_base_.back() == '/') api_base_.pop_back();
}

std::vector<uint8_t> UpdateManager::active_public_key() const {
    if (!pub_key_override_.empty()) return pub_key_override_;
    return std::vector<uint8_t>(kReleasePublicKeyBlob.begin(), kReleasePublicKeyBlob.end());
}

static std::string jstr_u(const nlohmann::json& j, const char* k) {
    if (j.contains(k) && j[k].is_string()) return j[k].get<std::string>();
    return "";
}

static ReleaseInfo parse_release_json(const nlohmann::json& j) {
    ReleaseInfo r;
    r.tag_name = jstr_u(j, "tag_name");
    r.version = r.tag_name;
    if (!r.version.empty() && (r.version[0] == 'v' || r.version[0] == 'V')) r.version.erase(r.version.begin());
    r.name = jstr_u(j, "name");
    if (r.name.empty()) r.name = r.tag_name;
    r.published_at = jstr_u(j, "published_at");
    r.body_notes = jstr_u(j, "body");
    r.html_url = jstr_u(j, "html_url");
    r.prerelease = j.contains("prerelease") && j["prerelease"].is_boolean() ? j["prerelease"].get<bool>() : false;
    r.draft = j.contains("draft") && j["draft"].is_boolean() ? j["draft"].get<bool>() : false;

    if (j.contains("assets") && j["assets"].is_array()) {
        for (const auto& a : j["assets"]) {
            std::string aname = a.value("name", "");
            std::string alower = path_utils::to_lower_ascii(aname);
            std::string durl = a.value("browser_download_url", "");
            std::string aurl = a.value("url", "");
            if (alower.find("setup.exe") != std::string::npos || alower.find("win64-setup") != std::string::npos) {
                r.installer_asset_name = aname;
                r.installer_download_url = durl;
                r.installer_api_url = aurl;
                r.installer_size = a.value("size", 0ULL);
            } else if (alower == "sha256sums.txt") {
                r.checksum_manifest_url = durl;
                r.checksum_api_url = aurl;
            } else if (alower == "sha256sums.txt.sig") {
                r.signature_url = durl;
                r.signature_api_url = aurl;
            }
        }
    }
    return r;
}

UpdateCheckResult UpdateManager::check_for_updates(bool include_prerelease) {
    UpdateCheckResult res;
    res.installed_version = installed_version_;

    if (owner_.empty()) {
        res.error = "Official release repository owner not configured yet.";
        return res;
    }

    core::HttpRequestOptions req;
    req.method = "GET";
    req.url = api_base_ + "/repos/" + core::HttpClient::url_encode(owner_) + "/" +
              core::HttpClient::url_encode(repo_) + "/releases?per_page=20";
    req.headers = {
        {"Accept", "application/vnd.github+json"},
        {"X-GitHub-Api-Version", "2022-11-28"}
    };
    if (!auth_token_.empty()) {
        req.headers["Authorization"] = "Bearer " + auth_token_;
    }
    req.allow_http_loopback = allow_http_loopback_;
    req.max_retries = 2;
    req.timeout_ms = 12000;

    auto resp = core::HttpClient::request(req);
    if (!resp.error.empty() && resp.status_code == 0) {
        res.offline = true;
        res.error = resp.error;
        diagnostics::Logger::instance().warn("updater", "GitHub Releases unreachable (offline startup OK): " + resp.error);
        return res;
    }
    if (resp.status_code == 404) {
        res.ok = true;
        res.update_available = false;
        res.error = "No releases published yet.";
        return res;
    }
    if (!resp.ok()) {
        res.error = "GitHub Releases API returned HTTP " + std::to_string(resp.status_code);
        return res;
    }

    try {
        auto arr = nlohmann::json::parse(resp.body);
        if (!arr.is_array()) {
            res.error = "Unexpected releases API response.";
            return res;
        }
        SemVer cur = SemVer::parse(installed_version_);
        SemVer best_ver;
        bool has_best = false;

        for (const auto& item : arr) {
            ReleaseInfo cand = parse_release_json(item);
            if (cand.draft) continue;
            SemVer sv = SemVer::parse(cand.tag_name);
            if (!sv.valid) continue;
            if (!include_prerelease && (cand.prerelease || !sv.prerelease.empty())) continue;
            if (!has_best || sv.compare(best_ver) > 0) {
                best_ver = sv;
                res.latest = std::move(cand);
                has_best = true;
            }
        }

        res.ok = true;
        if (has_best && cur.valid && best_ver.compare(cur) > 0) {
            res.update_available = true;
        }
    } catch (...) {
        res.error = "Failed to parse GitHub Releases JSON.";
    }
    return res;
}

std::optional<std::string> UpdateManager::parse_sha256_manifest(const std::string& manifest_text,
                                                                const std::string& asset_name) {
    std::string target_lower = path_utils::to_lower_ascii(asset_name);
    std::istringstream iss(manifest_text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = path_utils::trim(line);
        if (line.empty()) continue;
        // Format: "<64-hex-sha>  <filename>" or "<64-hex-sha> *<filename>"
        if (line.size() < 66) continue;
        std::string hash = path_utils::to_lower_ascii(line.substr(0, 64));
        std::string rest = path_utils::trim(line.substr(64));
        if (!rest.empty() && rest[0] == '*') rest.erase(rest.begin());
        if (path_utils::to_lower_ascii(rest) == target_lower) {
            return hash;
        }
    }
    return std::nullopt;
}

bool UpdateManager::verify_manifest_and_file(const std::string& manifest_text,
                                             const std::string& sig_b64_text,
                                             const std::string& asset_name,
                                             const std::filesystem::path& file_path,
                                             std::string* out_expected_sha,
                                             std::string* out_computed_sha,
                                             bool* out_sig_ok,
                                             bool* out_hash_ok) const {
    if (out_sig_ok) *out_sig_ok = false;
    if (out_hash_ok) *out_hash_ok = false;

    auto pub = active_public_key();
    if (pub.empty()) {
        diagnostics::Logger::instance().error("updater", "Release verification public key is missing.");
        return false;
    }
    auto sig_bytes = crypto::base64_decode(path_utils::trim(sig_b64_text));
    if (!sig_bytes) return false;

    bool sig_ok = crypto::ecdsa_p256_verify(
        pub,
        reinterpret_cast<const uint8_t*>(manifest_text.data()),
        manifest_text.size(),
        *sig_bytes);
    if (out_sig_ok) *out_sig_ok = sig_ok;
    if (!sig_ok) return false;

    auto expected = parse_sha256_manifest(manifest_text, asset_name);
    if (!expected) return false;
    if (out_expected_sha) *out_expected_sha = *expected;

    auto computed = crypto::sha256_file_hex(file_path);
    if (!computed) return false;
    if (out_computed_sha) *out_computed_sha = *computed;

    bool hash_ok = (path_utils::to_lower_ascii(*computed) == path_utils::to_lower_ascii(*expected));
    if (out_hash_ok) *out_hash_ok = hash_ok;
    return hash_ok;
}

UpdateDownloadResult UpdateManager::download_and_verify(
    const ReleaseInfo& release,
    const std::filesystem::path& dest_dir,
    std::function<void(uint64_t, uint64_t)> on_progress,
    std::atomic<bool>* cancel_flag) {

    UpdateDownloadResult res;
    if (release.installer_download_url.empty() ||
        release.checksum_manifest_url.empty() ||
        release.signature_url.empty()) {
        res.error = "Release is missing required installer, SHA256SUMS.txt, or SHA256SUMS.txt.sig assets.";
        return res;
    }

    std::error_code ec;
    std::filesystem::create_directories(dest_dir, ec);

    const bool use_api_auth = !auth_token_.empty();
    const std::string manifest_url = (use_api_auth && !release.checksum_api_url.empty())
        ? release.checksum_api_url : release.checksum_manifest_url;
    const std::string sig_url = (use_api_auth && !release.signature_api_url.empty())
        ? release.signature_api_url : release.signature_url;
    const std::string inst_url = (use_api_auth && !release.installer_api_url.empty())
        ? release.installer_api_url : release.installer_download_url;

    std::map<std::string, std::string> asset_hdrs = {{"Accept", "application/octet-stream"}};
    if (use_api_auth) asset_hdrs["Authorization"] = "Bearer " + auth_token_;

    auto download_text_asset = [&](const std::string& url, const std::string& tmp_name, std::string& out_text, std::string& out_err) -> bool {
        auto tmp = dest_dir / path_utils::utf8_to_wide(tmp_name);
        auto dr = core::HttpClient::download_file(url, tmp, asset_hdrs, nullptr, cancel_flag, allow_http_loopback_);
        if (!dr.ok) { out_err = dr.error; return false; }
        std::ifstream ifs(tmp, std::ios::binary);
        out_text.assign(std::istreambuf_iterator<char>(ifs), {});
        ifs.close();
        std::filesystem::remove(tmp, ec);
        return true;
    };

    // 1. Download SHA256SUMS.txt
    std::string manifest_body, dl_err;
    if (!download_text_asset(manifest_url, "SHA256SUMS.txt.tmp", manifest_body, dl_err)) {
        res.error = "Failed to download SHA256SUMS.txt: " + dl_err;
        return res;
    }

    // 2. Download SHA256SUMS.txt.sig
    std::string sig_body;
    if (!download_text_asset(sig_url, "SHA256SUMS.txt.sig.tmp", sig_body, dl_err)) {
        res.error = "Failed to download SHA256SUMS.txt.sig: " + dl_err;
        return res;
    }

    // 3. Verify cryptographic signature BEFORE downloading/trusting installer hash
    auto pub = active_public_key();
    auto sig_bytes = crypto::base64_decode(path_utils::trim(sig_body));
    if (pub.empty() || !sig_bytes ||
        !crypto::ecdsa_p256_verify(pub, reinterpret_cast<const uint8_t*>(manifest_body.data()), manifest_body.size(), *sig_bytes)) {
        res.signature_valid = false;
        res.error = "SECURITY ERROR: Release manifest ECDSA P-256 signature verification FAILED.";
        diagnostics::Logger::instance().error("updater", res.error);
        return res;
    }
    res.signature_valid = true;

    auto expected_sha = parse_sha256_manifest(manifest_body, release.installer_asset_name);
    if (!expected_sha) {
        res.error = "Release manifest does not contain an entry for " + release.installer_asset_name;
        return res;
    }
    res.expected_sha256 = *expected_sha;

    // 4. Stream installer download to temp dir
    auto installer_path = dest_dir / path_utils::utf8_to_wide(release.installer_asset_name);
    auto dr = core::HttpClient::download_file(
        inst_url,
        installer_path,
        asset_hdrs,
        on_progress,
        cancel_flag,
        allow_http_loopback_);
    if (!dr.ok) {
        res.error = "Installer download failed: " + dr.error;
        return res;
    }

    res.computed_sha256 = dr.sha256_hex;
    if (path_utils::to_lower_ascii(dr.sha256_hex) != path_utils::to_lower_ascii(*expected_sha)) {
        std::filesystem::remove(installer_path, ec);
        res.checksum_valid = false;
        res.error = "SECURITY ERROR: Downloaded installer SHA-256 mismatch.";
        diagnostics::Logger::instance().error("updater", res.error);
        return res;
    }

    res.checksum_valid = true;
    res.installer_path = path_utils::wide_to_utf8(installer_path.wstring());
    res.ok = true;
    return res;
}

bool UpdateManager::launch_atomic_update(const std::filesystem::path& installer_path,
                                         const std::filesystem::path& target_dir,
                                         uint32_t current_pid,
                                         bool relaunch,
                                         std::string* out_error) {
    std::wstring args = L"--update --target \"" + target_dir.wstring() +
                        L"\" --wait-pid " + std::to_wstring(current_pid);
    if (relaunch) args += L" --relaunch";

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOASYNC;
    sei.lpVerb = L"open";
    std::wstring exe = installer_path.wstring();
    sei.lpFile = exe.c_str();
    sei.lpParameters = args.c_str();
    sei.nShow = SW_SHOW;
    if (!ShellExecuteExW(&sei)) {
        if (out_error) *out_error = "Failed to launch updater installer (err=" + std::to_string(GetLastError()) + ").";
        return false;
    }
    return true;
}

nlohmann::json UpdateManager::check_result_to_json(const UpdateCheckResult& r) {
    return {
        {"ok", r.ok},
        {"offline", r.offline},
        {"update_available", r.update_available},
        {"installed_version", r.installed_version},
        {"error", r.error},
        {"latest", {
            {"tag_name", r.latest.tag_name},
            {"version", r.latest.version},
            {"name", r.latest.name},
            {"published_at", r.latest.published_at},
            {"body_notes", r.latest.body_notes},
            {"html_url", r.latest.html_url},
            {"prerelease", r.latest.prerelease},
            {"installer_asset_name", r.latest.installer_asset_name},
            {"installer_size", r.latest.installer_size}
        }}
    };
}

nlohmann::json UpdateManager::download_result_to_json(const UpdateDownloadResult& r) {
    return {
        {"ok", r.ok},
        {"checksum_valid", r.checksum_valid},
        {"signature_valid", r.signature_valid},
        {"installer_path", r.installer_path},
        {"computed_sha256", r.computed_sha256},
        {"expected_sha256", r.expected_sha256},
        {"error", r.error}
    };
}

} // namespace gitload::updater
