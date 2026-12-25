#pragma once

#include "auth/github_auth.h"
#include "core/database.h"
#include "github/repo_manager.h"
#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/security_scanner.h"
#include "settings/settings_manager.h"
#include "upload/upload_engine.h"
#include "updater/update_manager.h"

#include <windows.h>
#include <wrl.h>
#include <WebView2.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <queue>
#include <string>
#include <unordered_map>

namespace gitload::core {

class App {
public:
    App();
    ~App();

    bool initialize(HINSTANCE hInstance, int nCmdShow);
    int run_message_loop();

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT handle_message(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

    void init_webview2();
    void handle_rpc_message(const std::string& raw_json, const std::vector<std::string>& dropped_paths);
    void dispatch_rpc(const std::string& id, const std::string& method, const nlohmann::json& params);
    void send_json_to_ui(const nlohmann::json& payload);
    void enqueue_ui_message(const nlohmann::json& payload);
    void emit_event(const std::string& event_name, const nlohmann::json& data);
    void reply_ok(const std::string& id, const nlohmann::json& result);
    void reply_error(const std::string& id, const std::string& error);

    std::vector<std::string> open_native_picker(bool pick_folders);
    void cleanup_extract_dirs();
    void run_startup_update_check();

    HWND hwnd_ = nullptr;
    HINSTANCE hinst_ = nullptr;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> webview_controller_;
    Microsoft::WRL::ComPtr<ICoreWebView2> webview_;

    std::mutex ui_queue_mu_;
    std::queue<std::string> ui_queue_;

    // Backend services
    Database db_;
    std::unique_ptr<settings::SettingsManager> settings_;
    auth::GitHubAuth auth_;
    std::unique_ptr<github::RepoManager> repos_;
    std::unique_ptr<upload::UploadEngine> uploader_;
    std::unique_ptr<updater::UpdateManager> updater_;

    // Active upload session state (mutex-guarded)
    std::mutex session_mu_;
    std::vector<scanner::SourceMapping> mappings_;
    std::vector<std::string> active_extract_dirs_;
    scanner::ScanReport last_scan_;
    sanitizer::StagingManager staging_;
    scanner::CertFilterMode cert_mode_ = scanner::CertFilterMode::ManualReview;
    std::unordered_map<std::string, scanner::CertDecision> cert_overrides_;
    github::RemoteTreeSnapshot preview_tree_;
    upload::PublishPlan current_plan_;
    upload::FinalGateReport last_gate_;
    bool has_scan_ = false;
    bool has_gate_ = false;
    std::string target_owner_;
    std::string target_repo_;
    std::string target_branch_ = "main";
    upload::UploadMode upload_mode_ = upload::UploadMode::PreserveExisting;
    std::string sync_remote_dir_;
    updater::ReleaseInfo last_release_;
    std::atomic<bool> cancel_upload_{false};
    std::atomic<bool> cancel_device_flow_{false};
    std::atomic<bool> shutting_down_{false};
};

} // namespace gitload::core
