#include "core/app.h"
#include "core/path_utils.h"
#include "diagnostics/logger.h"
#include "diff/diff_engine.h"
#include "git/git_integration.h"
#include "git/lfs_manager.h"
#include "i18n/localization.h"
#include "readme/readme_engine.h"
#include "sanitizer/sanitizer_engine.h"

#include <dwmapi.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <WebView2EnvironmentOptions.h>

#include <filesystem>
#include <fstream>
#include <thread>

#ifndef GITLOAD_VERSION
#define GITLOAD_VERSION "1.0.0"
#endif

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

#define WM_GITLOAD_UI_DISPATCH (WM_APP + 101)
#define IDI_GITLOAD_ICON 101

namespace gitload::core {

App::App() = default;

App::~App() {
    shutting_down_.store(true);
    cancel_upload_.store(true);
    cancel_device_flow_.store(true);
    std::lock_guard<std::mutex> lock(session_mu_);
    cleanup_extract_dirs();
}

void App::cleanup_extract_dirs() {
    for (const auto& d : active_extract_dirs_) {
        std::error_code ec;
        std::filesystem::remove_all(path_utils::utf8_to_wide(d), ec);
    }
    active_extract_dirs_.clear();
}

static nlohmann::json build_picked_item_json(const std::string& p) {
    std::string trimmed = p;
    while (trimmed.size() > 3 && (trimmed.back() == '\\' || trimmed.back() == '/')) {
        trimmed.pop_back();
    }
    std::filesystem::path fp(path_utils::utf8_to_wide(trimmed));
    std::error_code ec;
    bool is_dir = std::filesystem::is_directory(fp, ec);
    if (is_dir) {
        std::string raw_name = path_utils::wide_to_utf8(fp.filename().wstring());
        auto norm = path_utils::normalize_repo_path(raw_name);
        std::string folder_name = norm.value_or("");
        return {
            {"local_path", trimmed},
            {"is_directory", true},
            {"is_zip", false},
            {"extract_zip", false},
            {"dest_prefix", folder_name},
            {"default_folder_name", folder_name}
        };
    }
    std::string ext = path_utils::lower_extension(trimmed);
    bool is_zip = (ext == ".zip");
    if (is_zip) {
        std::string raw_stem = path_utils::wide_to_utf8(fp.stem().wstring());
        auto norm = path_utils::normalize_repo_path(raw_stem);
        std::string zip_folder = norm.value_or("");
        return {
            {"local_path", trimmed},
            {"is_directory", false},
            {"is_zip", true},
            {"extract_zip", true},
            {"dest_prefix", zip_folder},
            {"default_folder_name", zip_folder}
        };
    }
    return {
        {"local_path", trimmed},
        {"is_directory", false},
        {"is_zip", false},
        {"extract_zip", false},
        {"dest_prefix", ""},
        {"default_folder_name", ""}
    };
}

bool App::initialize(HINSTANCE hInstance, int nCmdShow) {
    hinst_ = hInstance;

    auto db_path = path_utils::get_app_data_dir() / L"gitload.db";
    if (!db_.open(path_utils::wide_to_utf8(db_path.wstring()))) {
        diagnostics::Logger::instance().error("app", "Failed to open SQLite DB at " + path_utils::wide_to_utf8(db_path.wstring()));
        MessageBoxW(nullptr, L"Failed to open local SQLite database.", L"GitLoad", MB_OK | MB_ICONERROR);
        return false;
    }

    settings_ = std::make_unique<settings::SettingsManager>(db_);
    i18n::Localization::set_language(settings_->get_language());
    cert_mode_ = scanner::CertFilter::mode_from_string(settings_->get_default_cert_mode());
    repos_ = std::make_unique<github::RepoManager>(auth_);
    uploader_ = std::make_unique<upload::UploadEngine>(auth_, *repos_, db_);
    updater_ = std::make_unique<updater::UpdateManager>(
        settings_->get_official_repo_owner(),
        settings_->get_official_repo_name(),
        GITLOAD_VERSION);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = App::WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"GitLoadMainWindowClass";
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_GITLOAD_ICON));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_GITLOAD_ICON));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(13, 17, 23));
    if (!RegisterClassExW(&wc)) {
        DWORD e = GetLastError();
        if (e != ERROR_CLASS_ALREADY_EXISTS) {
            diagnostics::Logger::instance().error("app", "RegisterClassExW failed err=" + std::to_string(e));
            return false;
        }
    }

    std::wstring title = path_utils::utf8_to_wide(i18n::Localization::tr("window_title"));
    hwnd_ = CreateWindowExW(
        0, wc.lpszClassName, title.c_str(),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1360, 860,
        nullptr, nullptr, hInstance, this);
    if (!hwnd_) {
        diagnostics::Logger::instance().error("app", "CreateWindowExW failed err=" + std::to_string(GetLastError()));
        return false;
    }

    SendMessageW(hwnd_, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(wc.hIcon));
    SendMessageW(hwnd_, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(wc.hIconSm));

    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd_, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

    ShowWindow(hwnd_, nCmdShow);
    UpdateWindow(hwnd_);

    init_webview2();
    run_startup_update_check();
    return true;
}

int App::run_message_loop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK App::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    App* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<App*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->handle_message(hwnd, msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT App::handle_message(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_SIZE:
            if (webview_controller_) {
                RECT bounds{};
                GetClientRect(hwnd, &bounds);
                webview_controller_->put_Bounds(bounds);
            }
            return 0;
        case WM_GETMINMAXINFO: {
            auto mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = 960;
            mmi->ptMinTrackSize.y = 640;
            return 0;
        }
        case WM_GITLOAD_UI_DISPATCH: {
            std::queue<std::string> local;
            {
                std::lock_guard<std::mutex> lock(ui_queue_mu_);
                std::swap(local, ui_queue_);
            }
            while (!local.empty()) {
                if (webview_) {
                    std::wstring w = path_utils::utf8_to_wide(local.front());
                    webview_->PostWebMessageAsJson(w.c_str());
                }
                local.pop();
            }
            return 0;
        }
        case WM_DESTROY:
            shutting_down_.store(true);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void App::init_webview2() {
    auto user_data = path_utils::get_app_data_dir() / L"WebView2Data";
    std::error_code ec;
    std::filesystem::create_directories(user_data, ec);

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(
        nullptr, user_data.wstring().c_str(), nullptr,
        Microsoft::WRL::Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [this](HRESULT result, ICoreWebView2Environment* env) -> HRESULT {
                if (FAILED(result) || !env) {
                    MessageBoxW(hwnd_, path_utils::utf8_to_wide(i18n::Localization::tr("webview_missing")).c_str(),
                                L"GitLoad", MB_OK | MB_ICONERROR);
                    return result;
                }
                env->CreateCoreWebView2Controller(
                    hwnd_,
                    Microsoft::WRL::Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [this](HRESULT ctrl_res, ICoreWebView2Controller* controller) -> HRESULT {
                            if (FAILED(ctrl_res) || !controller) return ctrl_res;
                            webview_controller_ = controller;
                            webview_controller_->get_CoreWebView2(&webview_);

                            RECT bounds{};
                            GetClientRect(hwnd_, &bounds);
                            webview_controller_->put_Bounds(bounds);

                            Microsoft::WRL::ComPtr<ICoreWebView2Controller2> ctrl2;
                            if (SUCCEEDED(controller->QueryInterface(IID_PPV_ARGS(&ctrl2)))) {
                                COREWEBVIEW2_COLOR bg{255, 9, 11, 15};
                                ctrl2->put_DefaultBackgroundColor(bg);
                            }

                            Microsoft::WRL::ComPtr<ICoreWebView2Settings> settings;
                            if (SUCCEEDED(webview_->get_Settings(&settings))) {
                                settings->put_IsStatusBarEnabled(FALSE);
                                settings->put_AreDefaultContextMenusEnabled(FALSE);
                                settings->put_AreDevToolsEnabled(FALSE);
                                settings->put_IsZoomControlEnabled(FALSE);
                                settings->put_IsBuiltInErrorPageEnabled(FALSE);
                                settings->put_IsScriptEnabled(TRUE);
                                settings->put_IsWebMessageEnabled(TRUE);
#ifdef __ICoreWebView2Settings3_INTERFACE_DEFINED__
                                Microsoft::WRL::ComPtr<ICoreWebView2Settings3> s3;
                                if (SUCCEEDED(settings.As(&s3))) s3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
#endif
#ifdef __ICoreWebView2Settings4_INTERFACE_DEFINED__
                                Microsoft::WRL::ComPtr<ICoreWebView2Settings4> s4;
                                if (SUCCEEDED(settings.As(&s4))) {
                                    s4->put_IsGeneralAutofillEnabled(FALSE);
                                    s4->put_IsPasswordAutosaveEnabled(FALSE);
                                }
#endif
#ifdef __ICoreWebView2Settings5_INTERFACE_DEFINED__
                                Microsoft::WRL::ComPtr<ICoreWebView2Settings5> s5;
                                if (SUCCEEDED(settings.As(&s5))) s5->put_IsPinchZoomEnabled(FALSE);
#endif
#ifdef __ICoreWebView2Settings6_INTERFACE_DEFINED__
                                Microsoft::WRL::ComPtr<ICoreWebView2Settings6> s6;
                                if (SUCCEEDED(settings.As(&s6))) s6->put_IsSwipeNavigationEnabled(FALSE);
#endif
                            }

                            webview_->add_NavigationStarting(
                                Microsoft::WRL::Callback<ICoreWebView2NavigationStartingEventHandler>(
                                    [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
                                        LPWSTR uri = nullptr;
                                        if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
                                            std::wstring u(uri);
                                            bool allowed = (u.rfind(L"https://gitload.local/", 0) == 0) ||
                                                           (u.rfind(L"data:", 0) == 0) ||
                                                           (u.rfind(L"about:blank", 0) == 0);
                                            if (!allowed) args->put_Cancel(TRUE);
                                            CoTaskMemFree(uri);
                                        }
                                        return S_OK;
                                    }).Get(),
                                nullptr);

                            // Handle messages + drag-and-drop AdditionalObjects
                            webview_->add_WebMessageReceived(
                                Microsoft::WRL::Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                                    [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                                        LPWSTR raw_msg = nullptr;
                                        if (FAILED(args->get_WebMessageAsJson(&raw_msg)) || !raw_msg) return S_OK;
                                        std::string json_str = path_utils::wide_to_utf8(raw_msg);
                                        CoTaskMemFree(raw_msg);

                                        std::vector<std::string> dropped;
                                        Microsoft::WRL::ComPtr<ICoreWebView2WebMessageReceivedEventArgs2> args2;
                                        if (SUCCEEDED(args->QueryInterface(IID_PPV_ARGS(&args2)))) {
                                            Microsoft::WRL::ComPtr<ICoreWebView2ObjectCollectionView> objs;
                                            if (SUCCEEDED(args2->get_AdditionalObjects(&objs)) && objs) {
                                                UINT32 count = 0;
                                                objs->get_Count(&count);
                                                for (UINT32 i = 0; i < count; ++i) {
                                                    Microsoft::WRL::ComPtr<IUnknown> unk;
                                                    if (SUCCEEDED(objs->GetValueAtIndex(i, &unk)) && unk) {
                                                        Microsoft::WRL::ComPtr<ICoreWebView2File> f;
                                                        if (SUCCEEDED(unk.As(&f)) && f) {
                                                            LPWSTR fp = nullptr;
                                                            if (SUCCEEDED(f->get_Path(&fp)) && fp) {
                                                                dropped.push_back(path_utils::wide_to_utf8(fp));
                                                                CoTaskMemFree(fp);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        handle_rpc_message(json_str, dropped);
                                        return S_OK;
                                    }).Get(),
                                nullptr);

                            // Open external links in default browser
                            webview_->add_NewWindowRequested(
                                Microsoft::WRL::Callback<ICoreWebView2NewWindowRequestedEventHandler>(
                                    [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT {
                                        LPWSTR uri = nullptr;
                                        if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
                                            std::wstring u(uri);
                                            if (u.rfind(L"https://", 0) == 0) {
                                                ShellExecuteW(nullptr, L"open", u.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                                            }
                                            CoTaskMemFree(uri);
                                        }
                                        args->put_Handled(TRUE);
                                        return S_OK;
                                    }).Get(),
                                nullptr);

                            // Map local UI folder to https://gitload.local/
                            auto ui_dir = path_utils::get_exe_dir() / L"ui";
                            Microsoft::WRL::ComPtr<ICoreWebView2_3> wv3;
                            if (SUCCEEDED(webview_.As(&wv3)) && std::filesystem::exists(ui_dir)) {
                                wv3->SetVirtualHostNameToFolderMapping(
                                    L"gitload.local",
                                    ui_dir.wstring().c_str(),
                                    COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW);
                                webview_->Navigate(L"https://gitload.local/index.html");
                            } else {
                                webview_->NavigateToString(
                                    L"<html><body style='background:#0d1117;color:#e6edf3;font-family:Segoe UI;padding:32px'>"
                                    L"<h2>GitLoad UI bundle not found</h2>"
                                    L"<p>Expected frontend assets in <code>ui/index.html</code> beside GitLoad.exe.</p>"
                                    L"</body></html>");
                            }
                            return S_OK;
                        }).Get());
                return S_OK;
            }).Get());

    if (FAILED(hr)) {
        diagnostics::Logger::instance().error("webview2", "CreateCoreWebView2EnvironmentWithOptions failed");
    }
}

void App::enqueue_ui_message(const nlohmann::json& payload) {
    if (shutting_down_.load() || !hwnd_) return;
    {
        std::lock_guard<std::mutex> lock(ui_queue_mu_);
        ui_queue_.push(payload.dump());
    }
    PostMessageW(hwnd_, WM_GITLOAD_UI_DISPATCH, 0, 0);
}

void App::emit_event(const std::string& event_name, const nlohmann::json& data) {
    enqueue_ui_message({{"type", "event"}, {"event", event_name}, {"data", data}});
}

void App::reply_ok(const std::string& id, const nlohmann::json& result) {
    enqueue_ui_message({{"type", "response"}, {"id", id}, {"ok", true}, {"result", result}});
}

void App::reply_error(const std::string& id, const std::string& error) {
    enqueue_ui_message({{"type", "response"}, {"id", id}, {"ok", false}, {"error", diagnostics::Logger::redact_secrets(error)}});
}

std::vector<std::string> App::open_native_picker(bool pick_folders) {
    std::vector<std::string> results;
    Microsoft::WRL::ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        return results;
    }
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    opts |= FOS_ALLOWMULTISELECT | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
    if (pick_folders) opts |= FOS_PICKFOLDERS;
    dlg->SetOptions(opts);
    std::wstring title = path_utils::utf8_to_wide(
        i18n::Localization::tr(pick_folders ? "dialog_select_folders" : "dialog_select_files"));
    dlg->SetTitle(title.c_str());

    if (SUCCEEDED(dlg->Show(hwnd_))) {
        Microsoft::WRL::ComPtr<IShellItemArray> items;
        if (SUCCEEDED(dlg->GetResults(&items)) && items) {
            DWORD count = 0;
            items->GetCount(&count);
            for (DWORD i = 0; i < count; ++i) {
                Microsoft::WRL::ComPtr<IShellItem> item;
                if (SUCCEEDED(items->GetItemAt(i, &item)) && item) {
                    PWSTR fp = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &fp)) && fp) {
                        results.push_back(path_utils::wide_to_utf8(fp));
                        CoTaskMemFree(fp);
                    }
                }
            }
        }
    }
    return results;
}

void App::run_startup_update_check() {
    std::thread([this]() {
        // Resolve official owner automatically from authenticated account if not yet set
        auto acct = auth_.inspect_session();
        if (acct.connected && settings_->get_official_repo_owner().empty()) {
            settings_->set_official_repo_owner(acct.login);
            updater_->set_owner(acct.login);
        }
        updater_->set_auth_token(auth_.get_active_token().value_or(""));
        bool pre = (settings_->get_update_channel() == "prerelease");
        auto res = updater_->check_for_updates(pre);
        if (res.ok && res.update_available) {
            std::lock_guard<std::mutex> lock(session_mu_);
            last_release_ = res.latest;
        }
        emit_event("update_check", updater::UpdateManager::check_result_to_json(res));
    }).detach();
}

void App::handle_rpc_message(const std::string& raw_json, const std::vector<std::string>& dropped_paths) {
    try {
        auto j = nlohmann::json::parse(raw_json);
        if (j.value("type", "") == "dropped_files") {
            if (!dropped_paths.empty()) {
                nlohmann::json items = nlohmann::json::array();
                for (const auto& p : dropped_paths) {
                    items.push_back(build_picked_item_json(p));
                }
                emit_event("files_dropped", items);
            }
            return;
        }
        std::string id = j.value("id", "");
        std::string method = j.value("method", "");
        nlohmann::json params = j.contains("params") ? j["params"] : nlohmann::json::object();
        if (!id.empty() && !method.empty()) {
            dispatch_rpc(id, method, params);
        }
    } catch (...) {}
}

void App::dispatch_rpc(const std::string& id, const std::string& method, const nlohmann::json& params) {
    // Synchronous UI-thread methods (native dialogs)
    if (method == "files.pick") {
        bool folders = params.value("folders", false);
        auto picked = open_native_picker(folders);
        nlohmann::json items = nlohmann::json::array();
        for (const auto& p : picked) {
            items.push_back(build_picked_item_json(p));
        }
        reply_ok(id, items);
        return;
    }

    if (method == "shell.open_url") {
        std::string url = params.value("url", "");
        if (url.rfind("https://", 0) == 0) {
            ShellExecuteW(nullptr, L"open", path_utils::utf8_to_wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            reply_ok(id, {{"opened", true}});
        } else {
            reply_error(id, "Only HTTPS URLs may be opened.");
        }
        return;
    }

    if (method == "clipboard.write") {
        std::wstring text = path_utils::utf8_to_wide(params.value("text", ""));
        if (OpenClipboard(hwnd_)) {
            EmptyClipboard();
            size_t bytes = (text.size() + 1) * sizeof(wchar_t);
            HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (hmem) {
                void* ptr = GlobalLock(hmem);
                if (ptr) {
                    memcpy(ptr, text.c_str(), bytes);
                    GlobalUnlock(hmem);
                    SetClipboardData(CF_UNICODETEXT, hmem);
                }
            }
            CloseClipboard();
            reply_ok(id, {{"ok", true}});
        } else {
            reply_error(id, "Unable to open clipboard.");
        }
        return;
    }

    std::thread([this, id, method, params]() {
        try {
            if (method == "app.info") {
                reply_ok(id, {
                    {"version", GITLOAD_VERSION},
                    {"developer", "papiniz"},
                    {"attribution", "developed by papiniz"},
                    {"git_installed", git::GitIntegration::is_git_installed()},
                    {"git_version", git::GitIntegration::git_version()},
                    {"git_lfs_installed", git::GitIntegration::is_git_lfs_installed()},
                    {"git_lfs_version", git::GitIntegration::git_lfs_version()},
                    {"settings", settings_->get_all_json()}
                });
                return;
            }

            if (method == "settings.get") {
                reply_ok(id, settings_->get_all_json());
                return;
            }
            if (method == "settings.update") {
                if (params.contains("language")) {
                    std::string lang = params["language"].get<std::string>();
                    settings_->set_language(lang);
                    i18n::Localization::set_language(lang);
                }
                if (params.contains("update_channel")) settings_->set_update_channel(params["update_channel"].get<std::string>());
                if (params.contains("default_cert_mode")) {
                    std::string cm = params["default_cert_mode"].get<std::string>();
                    settings_->set_default_cert_mode(cm);
                    std::lock_guard<std::mutex> lock(session_mu_);
                    cert_mode_ = scanner::CertFilter::mode_from_string(cm);
                }
                if (params.contains("oauth_client_id")) settings_->set_oauth_client_id(params["oauth_client_id"].get<std::string>());
                if (params.contains("official_repo_owner")) {
                    std::string own = params["official_repo_owner"].get<std::string>();
                    settings_->set_official_repo_owner(own);
                    updater_->set_owner(own);
                }
                if (params.contains("skipped_update_version")) settings_->set_skipped_update_version(params["skipped_update_version"].get<std::string>());
                reply_ok(id, settings_->get_all_json());
                return;
            }

            // Auth
            if (method == "auth.status") {
                auto a = auth_.inspect_session();
                if (a.connected && settings_->get_official_repo_owner().empty()) {
                    settings_->set_official_repo_owner(a.login);
                    updater_->set_owner(a.login);
                }
                reply_ok(id, auth_.account_to_json(a));
                return;
            }
            if (method == "auth.connect_gcm") {
                auto res = auth_.connect_from_git_credential_manager();
                if (!res.ok) { reply_error(id, res.error); return; }
                if (settings_->get_official_repo_owner().empty()) {
                    settings_->set_official_repo_owner(res.account.login);
                    updater_->set_owner(res.account.login);
                }
                reply_ok(id, auth_.account_to_json(res.account));
                return;
            }
            if (method == "auth.connect_token") {
                std::string tok = params.value("token", "");
                auto res = auth_.connect_with_token(tok);
                if (!res.ok) { reply_error(id, res.error); return; }
                if (settings_->get_official_repo_owner().empty()) {
                    settings_->set_official_repo_owner(res.account.login);
                    updater_->set_owner(res.account.login);
                }
                reply_ok(id, auth_.account_to_json(res.account));
                return;
            }
            if (method == "auth.device_start") {
                std::string cid = params.value("client_id", settings_->get_oauth_client_id());
                auto flow = auth_.start_device_flow(cid);
                if (!flow.ok) { reply_error(id, flow.error); return; }
                cancel_device_flow_.store(false);
                reply_ok(id, {
                    {"user_code", flow.user_code},
                    {"verification_uri", flow.verification_uri},
                    {"expires_in", flow.expires_in},
                    {"interval", flow.interval}
                });
                std::thread([this, cid, flow]() {
                    auto res = auth_.poll_device_flow(cid, flow, [this](const std::string& st) {
                        emit_event("device_flow_status", {{"status", st}});
                    }, &cancel_device_flow_);
                    if (res.ok) {
                        emit_event("device_flow_complete", {{"ok", true}, {"account", auth_.account_to_json(res.account)}});
                    } else {
                        emit_event("device_flow_complete", {{"ok", false}, {"error", res.error}});
                    }
                }).detach();
                return;
            }
            if (method == "auth.disconnect") {
                cancel_device_flow_.store(true);
                auth_.disconnect();
                reply_ok(id, {{"connected", false}});
                return;
            }

            // Repositories
            if (method == "repos.list") {
                std::string err;
                auto list = repos_->list_repositories(&err);
                if (!err.empty() && list.empty()) { reply_error(id, err); return; }
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& r : list) arr.push_back(github::RepoManager::repo_to_json(r));
                reply_ok(id, arr);
                return;
            }
            if (method == "repos.recent") {
                reply_ok(id, db_.list_recent_repos(15));
                return;
            }
            if (method == "repos.create") {
                github::CreateRepoRequest creq;
                creq.name = params.value("name", "");
                creq.owner_org = params.value("owner_org", "");
                creq.description = params.value("description", "");
                creq.is_private = params.value("private", true);
                creq.auto_init = params.value("auto_init", false);
                creq.gitignore_template = params.value("gitignore_template", "");
                creq.license_template = params.value("license_template", "");
                creq.default_branch = params.value("default_branch", "main");
                auto res = repos_->create_repository(creq);
                if (!res.ok) { reply_error(id, res.error); return; }
                auto rj = github::RepoManager::repo_to_json(res.repo);
                db_.upsert_recent_repo(res.repo.full_name, rj.dump());
                reply_ok(id, rj);
                return;
            }
            if (method == "repos.branches") {
                std::string err;
                auto brs = repos_->list_branches(params.value("owner", ""), params.value("repo", ""), &err);
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& b : brs) arr.push_back(github::RepoManager::branch_to_json(b));
                reply_ok(id, arr);
                return;
            }
            if (method == "repos.tree") {
                std::string owner = params.value("owner", "");
                std::string repo = params.value("repo", "");
                std::string branch = params.value("branch", "main");
                auto snap = repos_->fetch_recursive_tree(owner, repo, branch);
                if (!snap.ok) { reply_error(id, snap.error); return; }
                db_.upsert_recent_repo(owner + "/" + repo, nlohmann::json({{"owner", owner}, {"repo", repo}, {"branch", branch}}).dump());
                nlohmann::json entries = nlohmann::json::array();
                for (const auto& e : snap.entries) entries.push_back(github::RepoManager::tree_entry_to_json(e));
                reply_ok(id, {
                    {"empty_repo", snap.empty_repo},
                    {"head_sha", snap.head_sha},
                    {"tree_sha", snap.tree_sha},
                    {"truncated", snap.truncated},
                    {"entries", entries}
                });
                return;
            }
            if (method == "repos.file_content") {
                auto content = repos_->fetch_file_content(
                    params.value("owner", ""), params.value("repo", ""),
                    params.value("path", ""), params.value("ref", ""));
                if (!content) { reply_error(id, "Could not load remote file content."); return; }
                reply_ok(id, {{"content", *content}});
                return;
            }
            if (method == "repos.templates") {
                reply_ok(id, {
                    {"gitignores", repos_->list_gitignore_templates()},
                    {"licenses", repos_->list_licenses()}
                });
                return;
            }
            if (method == "repos.commits") {
                std::string err;
                auto list = repos_->list_commits(
                    params.value("owner", ""), params.value("repo", ""),
                    params.value("branch", "main"), params.value("per_page", 25), &err);
                if (!err.empty() && list.empty()) { reply_error(id, err); return; }
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& c : list) arr.push_back(github::RepoManager::commit_to_json(c));
                reply_ok(id, arr);
                return;
            }
            if (method == "repos.set_visibility") {
                auto res = repos_->update_repository_visibility(
                    params.value("owner", ""), params.value("repo", ""),
                    params.value("private", true));
                if (!res.ok) { reply_error(id, res.error); return; }
                reply_ok(id, {
                    {"ok", true},
                    {"verified", res.verified},
                    {"repo", github::RepoManager::repo_to_json(res.repo)}
                });
                return;
            }
            if (method == "repos.update_settings") {
                auto res = repos_->update_repository_settings(
                    params.value("owner", ""), params.value("repo", ""),
                    params.value("description", ""), params.value("default_branch", ""));
                if (!res.ok) { reply_error(id, res.error); return; }
                reply_ok(id, {
                    {"ok", true},
                    {"verified", res.verified},
                    {"repo", github::RepoManager::repo_to_json(res.repo)}
                });
                return;
            }
            if (method == "repos.delete") {
                auto res = repos_->delete_repository(
                    params.value("owner", ""), params.value("repo", ""),
                    params.value("confirmation", ""));
                if (!res.ok) {
                    reply_error(id, res.error);
                    return;
                }
                reply_ok(id, {
                    {"ok", true},
                    {"verified_deleted", res.verified_deleted}
                });
                return;
            }

            // Upload / Scanner / Sanitizer / Diff / Gate pipeline
            if (method == "scan.run") {
                std::vector<scanner::SourceMapping> maps;
                if (params.contains("mappings") && params["mappings"].is_array()) {
                    for (const auto& m : params["mappings"]) {
                        scanner::SourceMapping sm;
                        sm.local_path = m.value("local_path", "");
                        sm.dest_prefix = m.value("dest_prefix", "");
                        sm.is_directory = m.value("is_directory", false);
                        sm.extract_zip = m.value("extract_zip", false);
                        if (!sm.local_path.empty()) maps.push_back(std::move(sm));
                    }
                }
                if (maps.empty()) { reply_error(id, "No files or folders selected."); return; }

                auto custom_rules = db_.list_custom_rules();
                auto ignore_rules = db_.list_ignore_rules();
                auto cmode = scanner::CertFilter::mode_from_string(
                    params.value("cert_mode", settings_->get_default_cert_mode()));

                emit_event("scan_progress", {{"stage", "Scanning selected files..."}, {"percent", 30}});
                auto report = scanner::SecurityScanner::scan_paths(maps, custom_rules, ignore_rules, cmode, {});

                std::lock_guard<std::mutex> lock(session_mu_);
                cleanup_extract_dirs();
                active_extract_dirs_ = report.temp_extract_dirs;
                mappings_ = maps;
                last_scan_ = report;
                cert_mode_ = cmode;
                cert_overrides_.clear();
                target_owner_ = params.value("owner", "");
                target_repo_ = params.value("repo", "");
                target_branch_ = params.value("branch", "main");
                upload_mode_ = upload::UploadEngine::mode_from_string(params.value("mode", "preserve_existing"));
                sync_remote_dir_ = params.value("sync_remote_dir", "");

                if (params.value("create_staging", true)) {
                    staging_.create_session();
                    staging_.populate_from_scan(last_scan_);
                }
                has_scan_ = true;
                has_gate_ = false;

                // Fetch remote tree preview if target repo specified
                if (!target_owner_.empty() && !target_repo_.empty()) {
                    preview_tree_ = repos_->fetch_recursive_tree(target_owner_, target_repo_, target_branch_);
                } else {
                    preview_tree_ = {};
                    preview_tree_.ok = true;
                    preview_tree_.empty_repo = true;
                }

                // Large file assessments
                nlohmann::json lfs_items = nlohmann::json::array();
                for (const auto& fm : report.files) {
                    if (fm.size_bytes > git::LfsManager::kGithubWarnBytes) {
                        lfs_items.push_back(git::LfsManager::to_json(git::LfsManager::assess(fm.repo_path, fm.size_bytes)));
                    }
                }

                auto out = scanner::SecurityScanner::report_to_json(report);
                out["large_files"] = lfs_items;
                out["remote_head_sha"] = preview_tree_.head_sha;
                out["stats"] = staging_.get_staging_stats(last_scan_).to_json();
                reply_ok(id, out);
                return;
            }

            if (method == "sanitizer.bulk_action") {
                std::string action = params.value("action", "");
                bool include_dist = params.value("include_distributables", false);
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                sanitizer::BulkCleanReport rep;
                if (action == "full_clean") {
                    rep = sanitizer::SanitizerEngine::run_full_auto_clean(staging_, last_scan_, include_dist);
                } else if (action == "sanitize_secrets") {
                    rep = sanitizer::SanitizerEngine::sanitize_all_secrets(staging_, last_scan_);
                } else if (action == "clean_junk") {
                    rep = sanitizer::SanitizerEngine::clean_junk_and_build_artifacts(staging_, last_scan_, include_dist);
                } else if (action == "anonymize_paths") {
                    rep = sanitizer::SanitizerEngine::anonymize_all_local_paths(staging_, last_scan_);
                } else if (action == "deduplicate") {
                    rep = sanitizer::SanitizerEngine::deduplicate_staged_files(staging_, last_scan_);
                } else if (action == "generate_gitignore") {
                    rep = sanitizer::SanitizerEngine::generate_smart_gitignore(staging_, last_scan_);
                } else if (action == "reset_all") {
                    staging_.reset_all(last_scan_);
                    for (auto& f : last_scan_.findings) f.upload_status = "pending";
                    for (auto& cf : last_scan_.cert_findings) cf.decision = scanner::CertDecision::PendingReview;
                    last_scan_.cert_summary = scanner::CertFilter::summarize(last_scan_.cert_findings);
                    rep.actions.push_back("Reset staging to original scan snapshot.");
                } else {
                    reply_error(id, "Unknown bulk action: " + action);
                    return;
                }
                nlohmann::json cert_arr = nlohmann::json::array();
                for (const auto& cf : last_scan_.cert_findings) cert_arr.push_back(scanner::CertFilter::finding_to_json(cf));
                reply_ok(id, {
                    {"report", rep.to_json()},
                    {"stats", staging_.get_staging_stats(last_scan_).to_json()},
                    {"cert_findings", cert_arr},
                    {"cert_summary", scanner::CertFilter::summary_to_json(last_scan_.cert_summary)}
                });
                return;
            }

            if (method == "staging.stats") {
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                reply_ok(id, staging_.get_staging_stats(last_scan_).to_json());
                return;
            }

            if (method == "sanitizer.apply_policy") {
                std::string pol = params.value("policy", "recommended");
                sanitizer::CleaningPolicy cp = sanitizer::CleaningPolicy::RecommendedCleanup;
                if (pol == "safe") cp = sanitizer::CleaningPolicy::AutomaticSafeExclusions;
                else if (pol == "manual") cp = sanitizer::CleaningPolicy::ManualCleanup;

                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                auto res = sanitizer::SanitizerEngine::apply_policy(staging_, last_scan_, cp);
                reply_ok(id, {
                    {"files_excluded", res.files_excluded},
                    {"secrets_sanitized", res.secrets_sanitized},
                    {"warnings_flagged", res.warnings_flagged},
                    {"git_history_revocation_warning", res.git_history_revocation_warning},
                    {"notes", res.notes},
                    {"stats", staging_.get_staging_stats(last_scan_).to_json()}
                });
                return;
            }

            if (method == "sanitizer.apply_cert_filter") {
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                if (params.contains("mode")) {
                    cert_mode_ = scanner::CertFilter::mode_from_string(params["mode"].get<std::string>());
                }
                if (params.contains("overrides") && params["overrides"].is_object()) {
                    for (auto it = params["overrides"].begin(); it != params["overrides"].end(); ++it) {
                        cert_overrides_[it.key()] = scanner::CertFilter::decision_from_string(it.value().get<std::string>());
                    }
                }
                int excluded = sanitizer::SanitizerEngine::apply_cert_filter(staging_, last_scan_.cert_findings, cert_mode_, cert_overrides_);
                last_scan_.cert_summary = scanner::CertFilter::summarize(last_scan_.cert_findings);
                nlohmann::json cert_arr = nlohmann::json::array();
                for (const auto& cf : last_scan_.cert_findings) cert_arr.push_back(scanner::CertFilter::finding_to_json(cf));
                reply_ok(id, {
                    {"excluded_count", excluded},
                    {"cert_findings", cert_arr},
                    {"cert_summary", scanner::CertFilter::summary_to_json(last_scan_.cert_summary)},
                    {"stats", staging_.get_staging_stats(last_scan_).to_json()}
                });
                return;
            }

            if (method == "sanitizer.apply_build_filter") {
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                bool include_dist = params.value("include_distributables", false);
                auto res = sanitizer::SanitizerEngine::apply_build_filter(staging_, last_scan_, include_dist);
                reply_ok(id, {
                    {"included_distributables", res.included_distributables},
                    {"excluded_artifacts", res.excluded_artifacts},
                    {"logs_kept_excluded", res.logs_kept_excluded},
                    {"stats", staging_.get_staging_stats(last_scan_).to_json()}
                });
                return;
            }

            if (method == "sanitizer.mark_finding") {
                std::string fid = params.value("id", "");
                std::string status = params.value("status", "reviewed");
                std::lock_guard<std::mutex> lock(session_mu_);
                bool ok = false;
                for (auto& f : last_scan_.findings) {
                    if (f.id == fid) {
                        f.upload_status = status;
                        if (status == "false_positive" || status == "reviewed") {
                            staging_.keep_despite_warning(f.repo_path, "Marked as " + status + " by user.");
                        }
                        ok = true;
                        break;
                    }
                }
                reply_ok(id, {
                    {"ok", ok},
                    {"stats", has_scan_ ? staging_.get_staging_stats(last_scan_).to_json() : nlohmann::json(nullptr)}
                });
                return;
            }

            if (method == "sanitizer.file_action") {
                std::string action = params.value("action", "");
                std::string rp = params.value("repo_path", "");
                std::string fref = params.value("finding_id", "");
                std::lock_guard<std::mutex> lock(session_mu_);
                bool ok = false;
                if (action == "exclude") ok = staging_.exclude_file(rp, params.value("reason", "Manually excluded by user."), fref);
                else if (action == "exclude_dir") ok = staging_.exclude_directory(rp, params.value("reason", "Directory excluded by user."));
                else if (action == "restore") ok = staging_.restore_file(rp);
                else if (action == "keep") ok = staging_.keep_despite_warning(rp, params.value("reason", "Manually approved despite warning."));
                else if (action == "replace_secret") ok = staging_.replace_secret_on_line(rp, params.value("line", 0), params.value("placeholder", "YOUR_API_KEY_HERE"), params.value("reason", "Secret replaced with placeholder."), fref);
                else if (action == "remove_line") ok = staging_.remove_line(rp, params.value("line", 0), params.value("reason", "Sensitive line removed."), fref);
                else if (action == "anonymize_paths") ok = staging_.anonymize_local_paths_in_file(rp) > 0;
                else if (action == "undo") ok = staging_.undo_file(rp);
                else if (action == "set_lfs") ok = staging_.set_lfs_tracked(rp, params.value("enabled", true));
                else if (action == "add_ignore") {
                    db_.add_ignore_rule(params.value("pattern", rp), params.value("rule_type", "filename"));
                    ok = true;
                }
                reply_ok(id, {
                    {"ok", ok},
                    {"stats", has_scan_ ? staging_.get_staging_stats(last_scan_).to_json() : nlohmann::json(nullptr)}
                });
                return;
            }

            if (method == "staging.list") {
                std::lock_guard<std::mutex> lock(session_mu_);
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& [rp, sf] : staging_.files()) {
                    arr.push_back({
                        {"repo_path", rp},
                        {"original_local_path", sf.original_local_path},
                        {"op", sanitizer::StagingManager::op_to_string(sf.op)},
                        {"original_size", sf.original_size},
                        {"final_size", sf.final_size},
                        {"is_binary", sf.is_binary},
                        {"lfs_tracked", sf.lfs_tracked},
                        {"reason", sf.reason}
                    });
                }
                reply_ok(id, arr);
                return;
            }
            if (method == "staging.read") {
                std::lock_guard<std::mutex> lock(session_mu_);
                std::string rp = params.value("repo_path", "");
                // Refuse exposing private key contents in editor preview
                for (const auto& cf : last_scan_.cert_findings) {
                    if (cf.repo_path == rp && cf.contains_private_key) {
                        reply_error(id, "Private key contents cannot be displayed in previews.");
                        return;
                    }
                }
                auto staged = staging_.read_staged_text(rp);
                auto orig = staging_.read_original_text(rp);
                reply_ok(id, {
                    {"staged", staged.value_or("")},
                    {"original", orig.value_or("")},
                    {"available", staged.has_value()}
                });
                return;
            }
            if (method == "staging.write") {
                std::lock_guard<std::mutex> lock(session_mu_);
                std::string rp = params.value("repo_path", "");
                std::string content = params.value("content", "");
                // If file doesn't exist in staging yet (e.g., new README.md from README Builder), create it
                if (!staging_.is_active()) staging_.create_session();
                if (staging_.files().count(rp) == 0) {
                    sanitizer::StagedFile sf;
                    sf.repo_path = rp;
                    sf.original_local_path = "";
                    sf.op = sanitizer::StagedOp::Modified;
                    sf.reason = "Created in GitLoad editor";
                    staging_.files_mut()[rp] = sf;
                }
                bool ok = staging_.write_staged_content(rp, content, params.value("reason", "Edited in GitLoad editor"));
                reply_ok(id, {{"ok", ok}});
                return;
            }

            if (method == "diff.generate") {
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }
                target_owner_ = params.value("owner", target_owner_);
                target_repo_ = params.value("repo", target_repo_);
                target_branch_ = params.value("branch", target_branch_);
                if (params.contains("mode")) upload_mode_ = upload::UploadEngine::mode_from_string(params["mode"].get<std::string>());
                if (params.contains("sync_remote_dir")) sync_remote_dir_ = params["sync_remote_dir"].get<std::string>();

                current_plan_ = upload::UploadEngine::build_plan(
                    target_owner_, target_repo_, target_branch_,
                    upload_mode_, sync_remote_dir_, preview_tree_, staging_);
                auto diff_rep = diff::DiffEngine::build_report(staging_, last_scan_, current_plan_.files_to_delete);
                auto j = diff::DiffEngine::report_to_json(diff_rep);
                j["plan"] = upload::UploadEngine::plan_to_json(current_plan_);
                reply_ok(id, j);
                return;
            }

            if (method == "gate.run") {
                auto custom_rules = db_.list_custom_rules();
                auto ignore_rules = db_.list_ignore_rules();
                std::lock_guard<std::mutex> lock(session_mu_);
                if (!has_scan_) { reply_error(id, "Run scan first."); return; }

                std::string next_owner = params.value("owner", target_owner_);
                std::string next_repo = params.value("repo", target_repo_);
                std::string next_branch = params.value("branch", target_branch_);
                if (params.contains("mode")) {
                    upload_mode_ = upload::UploadEngine::mode_from_string(params["mode"].get<std::string>());
                }
                if (params.contains("sync_remote_dir")) {
                    sync_remote_dir_ = params["sync_remote_dir"].get<std::string>();
                }

                bool target_changed = (next_owner != target_owner_ || next_repo != target_repo_ || next_branch != target_branch_);
                target_owner_ = next_owner;
                target_repo_ = next_repo;
                target_branch_ = next_branch.empty() ? "main" : next_branch;

                if (target_changed) {
                    if (!target_owner_.empty() && !target_repo_.empty()) {
                        preview_tree_ = repos_->fetch_recursive_tree(target_owner_, target_repo_, target_branch_);
                    } else {
                        preview_tree_ = {};
                        preview_tree_.ok = true;
                        preview_tree_.empty_repo = true;
                    }
                }

                bool remote_changed = false;
                if (!target_changed && !preview_tree_.empty_repo && !preview_tree_.head_sha.empty() && !target_owner_.empty() && !target_repo_.empty()) {
                    auto cur = repos_->get_branch_head_sha(target_owner_, target_repo_, target_branch_);
                    if (cur && *cur != preview_tree_.head_sha) remote_changed = true;
                }

                current_plan_ = upload::UploadEngine::build_plan(
                    target_owner_, target_repo_, target_branch_,
                    upload_mode_, sync_remote_dir_, preview_tree_, staging_);

                last_gate_ = upload::UploadEngine::run_final_security_gate(
                    staging_, custom_rules, ignore_rules, cert_mode_, cert_overrides_, remote_changed);
                has_gate_ = true;

                auto j = upload::UploadEngine::gate_to_json(last_gate_);
                j["plan"] = upload::UploadEngine::plan_to_json(current_plan_);
                reply_ok(id, j);
                return;
            }

            if (method == "upload.publish") {
                cancel_upload_.store(false);
                upload::PublishPlan plan;
                upload::FinalGateReport gate;
                {
                    std::lock_guard<std::mutex> lock(session_mu_);
                    if (!has_gate_) { reply_error(id, "Mandatory Final Security Gate has not been executed yet."); return; }
                    plan = current_plan_;
                    gate = last_gate_;
                }
                std::string msg = params.value("commit_message", "Publish via GitLoad");
                bool override_crit = params.value("override_criticals", false);
                bool confirm_destr = params.value("confirm_destructive", false);

                auto res = uploader_->publish(
                    plan, staging_, gate, msg, override_crit, confirm_destr,
                    [this](int pct, const std::string& st) {
                        emit_event("upload_progress", {{"percent", pct}, {"stage", st}});
                    },
                    &cancel_upload_);
                if (!res.ok) {
                    reply_error(id, res.error);
                    return;
                }
                reply_ok(id, {
                    {"ok", true},
                    {"remote_verified", res.remote_verified},
                    {"commit_sha", res.commit_sha},
                    {"commit_url", res.commit_url},
                    {"history_id", res.history_id}
                });
                return;
            }
            if (method == "upload.cancel") {
                cancel_upload_.store(true);
                reply_ok(id, {{"cancelled", true}});
                return;
            }

            // README Builder
            if (method == "readme.catalog") {
                nlohmann::json custom = nlohmann::json::array();
                for (const auto& t : db_.list_readme_templates()) {
                    custom.push_back({
                        {"id", "custom_" + std::to_string(t.id)},
                        {"db_id", t.id},
                        {"name", t.name},
                        {"description", t.description},
                        {"markdown", t.markdown},
                        {"custom", true}
                    });
                }
                reply_ok(id, {
                    {"badges", readme::ReadmeEngine::catalog_to_json(params.value("query", ""))},
                    {"templates", readme::ReadmeEngine::templates_to_json()},
                    {"custom_templates", custom}
                });
                return;
            }
            if (method == "readme.save_template") {
                auto tid = db_.add_readme_template(
                    params.value("name", "Custom Template"),
                    params.value("description", ""),
                    params.value("markdown", ""));
                reply_ok(id, {{"id", tid}});
                return;
            }
            if (method == "readme.delete_template") {
                reply_ok(id, {{"ok", db_.delete_readme_template(params.value("db_id", int64_t(0)))}});
                return;
            }
            if (method == "readme.build_badge") {
                std::string md = readme::ReadmeEngine::build_badge_markdown(
                    params.value("label", ""),
                    params.value("message", ""),
                    params.value("color", "2F81F7"),
                    params.value("logo", ""),
                    params.value("style", "flat-square"),
                    params.value("link_url", ""));
                reply_ok(id, {{"markdown", md}});
                return;
            }

            // Rules & History
            if (method == "rules.list") {
                nlohmann::json ign = nlohmann::json::array();
                for (const auto& r : db_.list_ignore_rules()) {
                    ign.push_back({{"id", r.id}, {"pattern", r.pattern}, {"rule_type", r.rule_type}, {"created_at", r.created_at}});
                }
                nlohmann::json cust = nlohmann::json::array();
                for (const auto& c : db_.list_custom_rules()) {
                    cust.push_back({{"id", c.id}, {"name", c.name}, {"pattern", c.pattern}, {"severity", c.severity}, {"placeholder", c.placeholder}, {"enabled", c.enabled}});
                }
                reply_ok(id, {{"ignore_rules", ign}, {"custom_rules", cust}});
                return;
            }
            if (method == "rules.add_ignore") {
                auto rid = db_.add_ignore_rule(params.value("pattern", ""), params.value("rule_type", "filename"));
                reply_ok(id, {{"id", rid}});
                return;
            }
            if (method == "rules.delete_ignore") {
                reply_ok(id, {{"ok", db_.delete_ignore_rule(params.value("id", int64_t(0)))}});
                return;
            }
            if (method == "rules.add_custom") {
                core::CustomSecretRule r;
                r.name = params.value("name", "");
                r.pattern = params.value("pattern", "");
                r.severity = params.value("severity", "high");
                r.placeholder = params.value("placeholder", "YOUR_SECRET_HERE");
                r.enabled = params.value("enabled", true);
                reply_ok(id, {{"id", db_.add_custom_rule(r)}});
                return;
            }
            if (method == "rules.delete_custom") {
                reply_ok(id, {{"ok", db_.delete_custom_rule(params.value("id", int64_t(0)))}});
                return;
            }

            if (method == "history.list") {
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& h : db_.list_history(params.value("limit", size_t(100)))) {
                    arr.push_back({
                        {"id", h.id},
                        {"owner", h.owner},
                        {"repo", h.repo},
                        {"branch", h.branch},
                        {"commit_sha", h.commit_sha},
                        {"commit_url", h.commit_url},
                        {"commit_message", h.commit_message},
                        {"upload_mode", h.upload_mode},
                        {"timestamp", h.timestamp},
                        {"files_added", h.files_added},
                        {"files_modified", h.files_modified},
                        {"files_removed", h.files_removed},
                        {"files_excluded", h.files_excluded},
                        {"security_changes", h.security_changes},
                        {"final_size", h.final_size},
                        {"status", h.status},
                        {"details_json", h.details_json}
                    });
                }
                reply_ok(id, arr);
                return;
            }

            // Updater
            if (method == "updater.check") {
                bool pre = params.value("include_prerelease", settings_->get_update_channel() == "prerelease");
                updater_->set_auth_token(auth_.get_active_token().value_or(""));
                auto res = updater_->check_for_updates(pre);
                if (res.ok && res.update_available) {
                    std::lock_guard<std::mutex> lock(session_mu_);
                    last_release_ = res.latest;
                }
                reply_ok(id, updater::UpdateManager::check_result_to_json(res));
                return;
            }
            if (method == "updater.install") {
                updater::ReleaseInfo rel;
                {
                    std::lock_guard<std::mutex> lock(session_mu_);
                    rel = last_release_;
                }
                if (rel.installer_download_url.empty()) {
                    reply_error(id, "No verified update available to install.");
                    return;
                }
                updater_->set_auth_token(auth_.get_active_token().value_or(""));
                auto dl = updater_->download_and_verify(
                    rel, path_utils::get_downloads_dir(),
                    [this](uint64_t got, uint64_t total) {
                        emit_event("update_progress", {{"downloaded", got}, {"total", total}});
                    });
                if (!dl.ok) { reply_error(id, dl.error); return; }
                std::string launch_err;
                if (!updater::UpdateManager::launch_atomic_update(
                        path_utils::utf8_to_wide(dl.installer_path),
                        path_utils::get_exe_dir(),
                        GetCurrentProcessId(),
                        true,
                        &launch_err)) {
                    reply_error(id, launch_err);
                    return;
                }
                reply_ok(id, updater::UpdateManager::download_result_to_json(dl));
                PostMessageW(hwnd_, WM_CLOSE, 0, 0);
                return;
            }

            if (method == "diagnostics.logs") {
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& e : diagnostics::Logger::instance().recent_entries(200)) {
                    arr.push_back({
                        {"timestamp", e.timestamp},
                        {"level", diagnostics::Logger::level_to_string(e.level)},
                        {"category", e.category},
                        {"message", e.message}
                    });
                }
                reply_ok(id, arr);
                return;
            }

            reply_error(id, "Unknown RPC method: " + method);
        } catch (const std::exception& ex) {
            reply_error(id, std::string("Backend error: ") + ex.what());
        }
    }).detach();
}

} // namespace gitload::core
