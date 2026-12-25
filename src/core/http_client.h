#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <string>

namespace gitload::core {

struct HttpResponse {
    int status_code = 0;
    std::string body;
    std::map<std::string, std::string> headers; // lowercase keys
    std::string error;
    int rate_limit_remaining = -1;
    int64_t rate_limit_reset = 0;
    int retry_after_seconds = 0;
    bool ok() const { return error.empty() && status_code >= 200 && status_code < 300; }
};

struct HttpRequestOptions {
    std::string method = "GET";
    std::string url;
    std::string body;
    std::map<std::string, std::string> headers;
    int timeout_ms = 30000;
    int max_retries = 3;
    bool allow_http_loopback = false; // strictly for isolated local unit tests
    std::atomic<bool>* cancel_flag = nullptr;
};

struct DownloadResult {
    bool ok = false;
    int status_code = 0;
    uint64_t bytes_written = 0;
    std::string sha256_hex;
    std::string error;
};

class HttpClient {
public:
    static HttpResponse request(const HttpRequestOptions& opts);

    static DownloadResult download_file(
        const std::string& url,
        const std::filesystem::path& dest_path,
        const std::map<std::string, std::string>& headers,
        std::function<void(uint64_t downloaded, uint64_t total)> on_progress = nullptr,
        std::atomic<bool>* cancel_flag = nullptr,
        bool allow_http_loopback = false,
        int timeout_ms = 60000);

    static std::string url_encode(const std::string& value);
};

} // namespace gitload::core
