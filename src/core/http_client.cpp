#include "core/http_client.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <sstream>
#include <thread>
#include <vector>

namespace gitload::core {

#ifndef GITLOAD_VERSION
#define GITLOAD_VERSION "1.0.0"
#endif

struct ParsedUrl {
    bool is_https = false;
    std::wstring host;
    INTERNET_PORT port = 0;
    std::wstring path_and_query;
    bool is_loopback = false;
};

static bool parse_url(const std::string& url_str, ParsedUrl& out) {
    std::wstring wurl = path_utils::utf8_to_wide(url_str);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host_buf[512]{};
    wchar_t path_buf[4096]{};
    wchar_t extra_buf[4096]{};
    uc.lpszHostName = host_buf;
    uc.dwHostNameLength = 512;
    uc.lpszUrlPath = path_buf;
    uc.dwUrlPathLength = 4096;
    uc.lpszExtraInfo = extra_buf;
    uc.dwExtraInfoLength = 4096;
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        return false;
    }
    if (uc.nScheme == INTERNET_SCHEME_HTTPS) out.is_https = true;
    else if (uc.nScheme == INTERNET_SCHEME_HTTP) out.is_https = false;
    else return false;

    out.host = host_buf;
    out.port = uc.nPort;
    out.path_and_query = std::wstring(path_buf) + std::wstring(extra_buf);
    if (out.path_and_query.empty()) out.path_and_query = L"/";

    std::string host_lower = path_utils::to_lower_ascii(path_utils::wide_to_utf8(out.host));
    out.is_loopback = (host_lower == "127.0.0.1" || host_lower == "localhost");
    return true;
}

static std::map<std::string, std::string> parse_raw_headers(HINTERNET hreq) {
    std::map<std::string, std::string> map;
    DWORD size = 0;
    WinHttpQueryHeaders(hreq, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) return map;
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (!WinHttpQueryHeaders(hreq, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, buf.data(), &size, WINHTTP_NO_HEADER_INDEX)) {
        return map;
    }
    std::string utf8 = path_utils::wide_to_utf8(buf.c_str());
    std::istringstream iss(utf8);
    std::string line;
    bool first = true;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first) { first = false; continue; }
        auto colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = path_utils::to_lower_ascii(path_utils::trim(line.substr(0, colon)));
            std::string v = path_utils::trim(line.substr(colon + 1));
            map[k] = v;
        }
    }
    return map;
}

static HttpResponse request_once(const HttpRequestOptions& opts) {
    HttpResponse resp;
    if (opts.cancel_flag && opts.cancel_flag->load()) {
        resp.error = "Request cancelled";
        return resp;
    }
    ParsedUrl pu;
    if (!parse_url(opts.url, pu)) {
        resp.error = "Invalid URL";
        return resp;
    }
    if (!pu.is_https && !(opts.allow_http_loopback && pu.is_loopback)) {
        resp.error = "Only HTTPS requests are permitted";
        return resp;
    }

    std::wstring ua = L"GitLoad/" + path_utils::utf8_to_wide(GITLOAD_VERSION);
    HINTERNET hSession = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        resp.error = "WinHttpOpen failed";
        return resp;
    }
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    WinHttpSetTimeouts(hSession, opts.timeout_ms, opts.timeout_ms, opts.timeout_ms, opts.timeout_ms);

    HINTERNET hConnect = WinHttpConnect(hSession, pu.host.c_str(), pu.port, 0);
    if (!hConnect) {
        resp.error = "WinHttpConnect failed";
        WinHttpCloseHandle(hSession);
        return resp;
    }

    DWORD flags = pu.is_https ? WINHTTP_FLAG_SECURE : 0;
    std::wstring wmethod = path_utils::utf8_to_wide(opts.method);
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, wmethod.c_str(), pu.path_and_query.c_str(),
                                            nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        resp.error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    // Build headers
    std::wstring header_block;
    bool has_accept = false;
    bool has_ct = false;
    for (const auto& [k, v] : opts.headers) {
        std::string kl = path_utils::to_lower_ascii(k);
        if (kl == "accept") has_accept = true;
        if (kl == "content-type") has_ct = true;
        header_block += path_utils::utf8_to_wide(k + ": " + v + "\r\n");
    }
    if (!has_accept) header_block += L"Accept: application/vnd.github+json\r\n";
    if (!has_ct && !opts.body.empty()) header_block += L"Content-Type: application/json\r\n";

    BOOL sent = WinHttpSendRequest(
        hRequest,
        header_block.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : header_block.c_str(),
        static_cast<DWORD>(header_block.size()),
        opts.body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(opts.body.data()),
        static_cast<DWORD>(opts.body.size()),
        static_cast<DWORD>(opts.body.size()),
        0);

    if (!sent) {
        DWORD err = GetLastError();
        resp.error = "WinHttpSendRequest failed (err=" + std::to_string(err) + ")";
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    if (!WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD err = GetLastError();
        resp.error = "WinHttpReceiveResponse failed (err=" + std::to_string(err) + ")";
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    DWORD status = 0, status_sz = sizeof(status);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX);
    resp.status_code = static_cast<int>(status);
    resp.headers = parse_raw_headers(hRequest);

    if (auto it = resp.headers.find("x-ratelimit-remaining"); it != resp.headers.end()) {
        try { resp.rate_limit_remaining = std::stoi(it->second); } catch (...) {}
    }
    if (auto it = resp.headers.find("x-ratelimit-reset"); it != resp.headers.end()) {
        try { resp.rate_limit_reset = std::stoll(it->second); } catch (...) {}
    }
    if (auto it = resp.headers.find("retry-after"); it != resp.headers.end()) {
        try { resp.retry_after_seconds = std::stoi(it->second); } catch (...) {}
    }

    std::string body;
    for (;;) {
        if (opts.cancel_flag && opts.cancel_flag->load()) {
            resp.error = "Request cancelled";
            break;
        }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
        std::vector<char> buf(avail);
        DWORD read = 0;
        if (!WinHttpReadData(hRequest, buf.data(), avail, &read) || read == 0) break;
        body.append(buf.data(), read);
        if (body.size() > 64ULL * 1024ULL * 1024ULL) {
            resp.error = "Response exceeded 64 MB safety cap";
            break;
        }
    }
    resp.body = std::move(body);

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
}

HttpResponse HttpClient::request(const HttpRequestOptions& opts) {
    int attempts = std::max(1, opts.max_retries);
    HttpResponse resp;
    for (int i = 0; i < attempts; ++i) {
        resp = request_once(opts);
        if (opts.cancel_flag && opts.cancel_flag->load()) return resp;
        bool transient = (!resp.error.empty() && resp.status_code == 0) ||
                         resp.status_code == 429 ||
                         (resp.status_code >= 502 && resp.status_code <= 504);
        if (!transient || i + 1 >= attempts) {
            return resp;
        }
        int delay_ms = 500 * (1 << i);
        if (resp.retry_after_seconds > 0) {
            delay_ms = std::min(resp.retry_after_seconds * 1000, 10000);
        }
        diagnostics::Logger::instance().warn("http", "Retrying request after status=" + std::to_string(resp.status_code) +
                                             " delay_ms=" + std::to_string(delay_ms));
        for (int waited = 0; waited < delay_ms; waited += 100) {
            if (opts.cancel_flag && opts.cancel_flag->load()) {
                resp.error = "Request cancelled";
                return resp;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    return resp;
}

DownloadResult HttpClient::download_file(
    const std::string& url,
    const std::filesystem::path& dest_path,
    const std::map<std::string, std::string>& headers,
    std::function<void(uint64_t, uint64_t)> on_progress,
    std::atomic<bool>* cancel_flag,
    bool allow_http_loopback,
    int timeout_ms) {

    DownloadResult dr;
    std::string current_url = url;
    std::map<std::string, std::string> active_headers = headers;
    std::wstring initial_host;

    for (int redirects = 0; redirects < 6; ++redirects) {
        if (cancel_flag && cancel_flag->load()) {
            dr.error = "Download cancelled";
            return dr;
        }
        ParsedUrl pu;
        if (!parse_url(current_url, pu)) {
            dr.error = "Invalid download URL";
            return dr;
        }
        if (redirects == 0) {
            initial_host = pu.host;
        } else if (path_utils::to_lower_ascii(path_utils::wide_to_utf8(pu.host)) !=
                   path_utils::to_lower_ascii(path_utils::wide_to_utf8(initial_host))) {
            // Strip Authorization header on cross-host redirects (e.g. GitHub API -> signed blob storage)
            for (auto it = active_headers.begin(); it != active_headers.end(); ) {
                if (path_utils::to_lower_ascii(it->first) == "authorization") {
                    it = active_headers.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (!pu.is_https && !(allow_http_loopback && pu.is_loopback)) {
            dr.error = "Only HTTPS downloads are permitted";
            return dr;
        }

        std::wstring ua = L"GitLoad/" + path_utils::utf8_to_wide(GITLOAD_VERSION);
        HINTERNET hSession = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) { dr.error = "WinHttpOpen failed"; return dr; }
        DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
        protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
        WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
        WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        HINTERNET hConnect = WinHttpConnect(hSession, pu.host.c_str(), pu.port, 0);
        if (!hConnect) {
            WinHttpCloseHandle(hSession);
            dr.error = "WinHttpConnect failed";
            return dr;
        }
        DWORD flags = pu.is_https ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", pu.path_and_query.c_str(),
                                                nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            dr.error = "WinHttpOpenRequest failed";
            return dr;
        }

        // Disable auto-redirect so we can enforce HTTPS on redirect targets
        DWORD redir_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redir_policy, sizeof(redir_policy));

        std::wstring header_block;
        for (const auto& [k, v] : active_headers) {
            header_block += path_utils::utf8_to_wide(k + ": " + v + "\r\n");
        }
        if (!WinHttpSendRequest(hRequest,
                                header_block.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : header_block.c_str(),
                                static_cast<DWORD>(header_block.size()),
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
            !WinHttpReceiveResponse(hRequest, nullptr)) {
            dr.error = "Download request failed (err=" + std::to_string(GetLastError()) + ")";
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return dr;
        }

        DWORD status = 0, status_sz = sizeof(status);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX);
        dr.status_code = static_cast<int>(status);

        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            auto hdrs = parse_raw_headers(hRequest);
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            auto loc = hdrs.find("location");
            if (loc == hdrs.end() || loc->second.empty()) {
                dr.error = "Redirect without Location header";
                return dr;
            }
            current_url = loc->second;
            continue;
        }

        if (status < 200 || status >= 300) {
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            dr.error = "HTTP " + std::to_string(status);
            return dr;
        }

        uint64_t total_len = 0;
        auto hdrs = parse_raw_headers(hRequest);
        if (auto cl = hdrs.find("content-length"); cl != hdrs.end()) {
            try { total_len = std::stoull(cl->second); } catch (...) {}
        }

        std::error_code ec;
        if (dest_path.has_parent_path()) std::filesystem::create_directories(dest_path.parent_path(), ec);
        std::ofstream ofs(dest_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            dr.error = "Failed to open destination file";
            return dr;
        }

        crypto::Sha256Stream hasher;
        uint64_t written = 0;
        bool failed = false;
        std::vector<uint8_t> buf(64 * 1024);
        for (;;) {
            if (cancel_flag && cancel_flag->load()) {
                dr.error = "Download cancelled";
                failed = true;
                break;
            }
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
                dr.error = "Connection interrupted during download";
                failed = true;
                break;
            }
            if (avail == 0) break;
            DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
            DWORD got = 0;
            if (!WinHttpReadData(hRequest, buf.data(), to_read, &got)) {
                dr.error = "Read error during download";
                failed = true;
                break;
            }
            if (got == 0) break;
            ofs.write(reinterpret_cast<const char*>(buf.data()), got);
            if (!ofs) {
                dr.error = "Disk write error";
                failed = true;
                break;
            }
            hasher.update(buf.data(), got);
            written += got;
            if (on_progress) on_progress(written, total_len);
        }

        ofs.close();
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);

        if (failed) {
            std::filesystem::remove(dest_path, ec);
            return dr;
        }
        if (total_len > 0 && written != total_len) {
            std::filesystem::remove(dest_path, ec);
            dr.error = "Interrupted download (incomplete content length)";
            return dr;
        }
        auto digest = hasher.finalize_hex();
        if (!digest) {
            dr.error = "SHA-256 finalization failed";
            return dr;
        }
        dr.ok = true;
        dr.bytes_written = written;
        dr.sha256_hex = *digest;
        return dr;
    }

    dr.error = "Too many redirects";
    return dr;
}

std::string HttpClient::url_encode(const std::string& value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size());
    for (unsigned char c : value) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

} // namespace gitload::core
