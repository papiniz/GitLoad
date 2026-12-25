#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <objbase.h>
#include <shobjidl.h>
#include <commctrl.h>
#include <dwmapi.h>

#include <miniz.h>

#include "core/path_utils.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#define IDI_GITLOAD_ICON 101
#define IDR_PAYLOAD_ZIP 201

namespace fs = std::filesystem;

static bool extract_payload_zip(const fs::path& dest_dir, bool simulate_failure, std::string* out_err) {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_PAYLOAD_ZIP), RT_RCDATA);
    if (!hRes) { if (out_err) *out_err = "Embedded payload resource missing."; return false; }
    HGLOBAL hMem = LoadResource(nullptr, hRes);
    if (!hMem) { if (out_err) *out_err = "Failed to load payload resource."; return false; }
    DWORD sz = SizeofResource(nullptr, hRes);
    const void* data = LockResource(hMem);
    if (!data || sz == 0) { if (out_err) *out_err = "Empty payload resource."; return false; }

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_mem(&zip, data, sz, 0)) {
        if (out_err) *out_err = "Failed to open embedded payload ZIP.";
        return false;
    }

    std::error_code ec;
    fs::create_directories(dest_dir, ec);
    mz_uint count = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < count; ++i) {
        if (simulate_failure && i >= 1) {
            mz_zip_reader_end(&zip);
            if (out_err) *out_err = "Simulated installation failure (rollback test).";
            return false;
        }
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) continue;
        std::string entry = st.m_filename;
        if (entry.empty()) continue;
        auto target = gitload::path_utils::safe_join_under(dest_dir, entry);
        if (!target) {
            mz_zip_reader_end(&zip);
            if (out_err) *out_err = "Unsafe path inside payload ZIP.";
            return false;
        }
        if (st.m_is_directory || entry.back() == '/' || entry.back() == '\\') {
            fs::create_directories(*target, ec);
            continue;
        }
        if (target->has_parent_path()) fs::create_directories(target->parent_path(), ec);
        if (!mz_zip_reader_extract_to_file(&zip, i, gitload::path_utils::wide_to_utf8(target->wstring()).c_str(), 0)) {
            mz_zip_reader_end(&zip);
            if (out_err) *out_err = "Failed extracting " + entry;
            return false;
        }
    }
    mz_zip_reader_end(&zip);
    return true;
}

static void create_shortcut(const fs::path& exe_path, const fs::path& lnk_path, const wchar_t* desc) {
    IShellLinkW* psl = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl)))) {
        psl->SetPath(exe_path.wstring().c_str());
        psl->SetWorkingDirectory(exe_path.parent_path().wstring().c_str());
        psl->SetDescription(desc);
        psl->SetIconLocation(exe_path.wstring().c_str(), 0);
        IPersistFile* ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf)))) {
            ppf->Save(lnk_path.wstring().c_str(), TRUE);
            ppf->Release();
        }
        psl->Release();
    }
}

static fs::path default_install_dir() {
    PWSTR raw = nullptr;
    fs::path p;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) && raw) {
        p = fs::path(raw) / L"Programs" / L"GitLoad";
        CoTaskMemFree(raw);
    } else {
        p = fs::temp_directory_path() / L"GitLoad";
    }
    return p;
}

static void register_uninstall_entry(const fs::path& install_dir) {
    HKEY hkey = nullptr;
    const wchar_t* sub = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\GitLoad";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, nullptr, 0, KEY_WRITE, nullptr, &hkey, nullptr) == ERROR_SUCCESS) {
        auto set_str = [&](const wchar_t* name, const std::wstring& val) {
            RegSetValueExW(hkey, name, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(val.c_str()),
                           static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
        };
        set_str(L"DisplayName", L"GitLoad");
        set_str(L"DisplayVersion", L"" GITLOAD_VERSION);
        set_str(L"Publisher", L"papiniz");
        set_str(L"InstallLocation", install_dir.wstring());
        set_str(L"DisplayIcon", (install_dir / L"GitLoad.exe").wstring());
        set_str(L"UninstallString", L"\"" + (install_dir / L"GitLoadUninstall.exe").wstring() + L"\" --uninstall");
        RegCloseKey(hkey);
    }
}

static int perform_atomic_update(const fs::path& target_dir, DWORD wait_pid, bool relaunch, bool simulate_failure) {
    if (wait_pid > 0) {
        HANDLE hp = OpenProcess(SYNCHRONIZE, FALSE, wait_pid);
        if (hp) {
            WaitForSingleObject(hp, 20000);
            CloseHandle(hp);
        }
    }

    std::error_code ec;
    fs::path rollback_dir = target_dir;
    rollback_dir += L".rollback";
    fs::remove_all(rollback_dir, ec);

    bool had_existing = fs::exists(target_dir, ec);
    if (had_existing) {
        fs::rename(target_dir, rollback_dir, ec);
        if (ec) {
            // Copy fallback if locked temporarily
            fs::copy(target_dir, rollback_dir, fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
        }
    }

    std::string err;
    if (!extract_payload_zip(target_dir, simulate_failure, &err)) {
        // Automatic rollback!
        fs::remove_all(target_dir, ec);
        if (had_existing && fs::exists(rollback_dir, ec)) {
            fs::rename(rollback_dir, target_dir, ec);
        }
        return 10;
    }

    fs::remove_all(rollback_dir, ec);
    register_uninstall_entry(target_dir);
    if (relaunch) {
        fs::path exe = target_dir / L"GitLoad.exe";
        ShellExecuteW(nullptr, L"open", exe.wstring().c_str(), nullptr, target_dir.wstring().c_str(), SW_SHOW);
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool silent = false;
    bool uninstall = false;
    bool update_mode = false;
    bool relaunch = false;
    bool simulate_failure = false;
    DWORD wait_pid = 0;
    fs::path target_dir = default_install_dir();

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--silent") silent = true;
        else if (a == L"--uninstall") uninstall = true;
        else if (a == L"--update") update_mode = true;
        else if (a == L"--relaunch") relaunch = true;
        else if (a == L"--simulate-failure-for-test") simulate_failure = true;
        else if (a == L"--target" && i + 1 < argc) target_dir = argv[++i];
        else if (a == L"--wait-pid" && i + 1 < argc) wait_pid = static_cast<DWORD>(_wtoi(argv[++i]));
    }
    if (argv) LocalFree(argv);

    if (uninstall) {
        std::error_code ec;
        fs::remove_all(target_dir, ec);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\GitLoad");
        if (!silent) MessageBoxW(nullptr, L"GitLoad has been uninstalled.", L"GitLoad Setup", MB_OK | MB_ICONINFORMATION);
        CoUninitialize();
        return 0;
    }

    if (update_mode) {
        int rc = perform_atomic_update(target_dir, wait_pid, relaunch, simulate_failure);
        CoUninitialize();
        return rc;
    }

    if (!silent) {
        std::wstring prompt = L"Install GitLoad v" GITLOAD_VERSION L" to:\n" + target_dir.wstring() + L"?";
        if (MessageBoxW(nullptr, prompt.c_str(), L"GitLoad Setup — papiniz", MB_OKCANCEL | MB_ICONINFORMATION) != IDOK) {
            CoUninitialize();
            return 0;
        }
    }

    std::string err;
    if (!extract_payload_zip(target_dir, false, &err)) {
        if (!silent) {
            MessageBoxW(nullptr, gitload::path_utils::utf8_to_wide("Installation failed: " + err).c_str(),
                        L"GitLoad Setup", MB_OK | MB_ICONERROR);
        }
        CoUninitialize();
        return 1;
    }

    // Copy installer as uninstaller
    wchar_t self_path[MAX_PATH * 4]{};
    GetModuleFileNameW(hInst, self_path, MAX_PATH * 4);
    std::error_code ec;
    fs::copy_file(self_path, target_dir / L"GitLoadUninstall.exe", fs::copy_options::overwrite_existing, ec);

    // Shortcuts
    PWSTR raw_start = nullptr, raw_desk = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &raw_start)) && raw_start) {
        create_shortcut(target_dir / L"GitLoad.exe", fs::path(raw_start) / L"GitLoad.lnk", L"GitLoad");
        CoTaskMemFree(raw_start);
    }
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &raw_desk)) && raw_desk) {
        create_shortcut(target_dir / L"GitLoad.exe", fs::path(raw_desk) / L"GitLoad.lnk", L"GitLoad");
        CoTaskMemFree(raw_desk);
    }
    register_uninstall_entry(target_dir);

    if (!silent) {
        int launch = MessageBoxW(nullptr, L"GitLoad installed successfully. Launch now?",
                                 L"GitLoad Setup", MB_YESNO | MB_ICONINFORMATION);
        if (launch == IDYES) {
            fs::path exe = target_dir / L"GitLoad.exe";
            ShellExecuteW(nullptr, L"open", exe.wstring().c_str(), nullptr, target_dir.wstring().c_str(), SW_SHOW);
        }
    }
    CoUninitialize();
    return 0;
}
