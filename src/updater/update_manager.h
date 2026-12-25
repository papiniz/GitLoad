#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace gitload::updater {

struct SemVer {
    int major = 0;
    int minor = 0;
    int patch = 0;
    std::string prerelease;
    bool valid = false;

    static SemVer parse(const std::string& raw);
    int compare(const SemVer& other) const;
    std::string to_string() const;
};

struct ReleaseInfo {
    std::string tag_name;
    std::string version;
    std::string name;
    std::string published_at;
    std::string body_notes;
    std::string html_url;
    bool prerelease = false;
    bool draft = false;
    std::string installer_asset_name;
    std::string installer_download_url;
    std::string installer_api_url;
    uint64_t installer_size = 0;
    std::string checksum_manifest_url;
    std::string checksum_api_url;
    std::string signature_url;
    std::string signature_api_url;
};

struct UpdateCheckResult {
    bool ok = false;
    bool offline = false;
    bool update_available = false;
    std::string installed_version;
    ReleaseInfo latest;
    std::string error;
};

struct UpdateDownloadResult {
    bool ok = false;
    bool checksum_valid = false;
    bool signature_valid = false;
    std::string installer_path;
    std::string computed_sha256;
    std::string expected_sha256;
    std::string error;
};

class UpdateManager {
public:
    UpdateManager(std::string owner,
                  std::string repo = "GitLoad",
                  std::string installed_version = "1.0.0",
                  std::string api_base = "https://api.github.com",
                  bool allow_http_loopback = false);

    void set_owner(const std::string& owner) { owner_ = owner; }
    void set_auth_token(const std::string& token) { auth_token_ = token; }
    void set_public_key_override(const std::vector<uint8_t>& pub_blob) { pub_key_override_ = pub_blob; }
    std::vector<uint8_t> active_public_key() const;

    UpdateCheckResult check_for_updates(bool include_prerelease = false);

    // Parses SHA256SUMS.txt content and extracts the expected hash for asset_name.
    static std::optional<std::string> parse_sha256_manifest(const std::string& manifest_text,
                                                            const std::string& asset_name);

    // Downloads manifest, detached ECDSA P-256 signature, and installer over HTTPS,
    // verifying BOTH cryptographic signature of the manifest AND SHA-256 of the installer.
    UpdateDownloadResult download_and_verify(
        const ReleaseInfo& release,
        const std::filesystem::path& dest_dir,
        std::function<void(uint64_t downloaded, uint64_t total)> on_progress = nullptr,
        std::atomic<bool>* cancel_flag = nullptr);

    // Verify manifest signature + file SHA-256 locally (used both in prod and unit tests).
    bool verify_manifest_and_file(const std::string& manifest_text,
                                  const std::string& sig_b64_text,
                                  const std::string& asset_name,
                                  const std::filesystem::path& file_path,
                                  std::string* out_expected_sha,
                                  std::string* out_computed_sha,
                                  bool* out_sig_ok,
                                  bool* out_hash_ok) const;

    // Launch GitLoadSetup.exe --update --target <dir> --wait-pid <pid> --relaunch
    static bool launch_atomic_update(const std::filesystem::path& installer_path,
                                     const std::filesystem::path& target_dir,
                                     uint32_t current_pid,
                                     bool relaunch = true,
                                     std::string* out_error = nullptr);

    static nlohmann::json check_result_to_json(const UpdateCheckResult& r);
    static nlohmann::json download_result_to_json(const UpdateDownloadResult& r);

private:
    std::string owner_;
    std::string repo_;
    std::string installed_version_;
    std::string api_base_;
    bool allow_http_loopback_ = false;
    std::string auth_token_;
    std::vector<uint8_t> pub_key_override_;
};

} // namespace gitload::updater
