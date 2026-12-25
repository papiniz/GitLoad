#include "i18n/localization.h"

#include <mutex>
#include <unordered_map>

namespace gitload::i18n {

namespace {
std::mutex g_mu;
std::string g_lang = "en";

const std::unordered_map<std::string, std::unordered_map<std::string, std::string>>& dict() {
    static const std::unordered_map<std::string, std::unordered_map<std::string, std::string>> kDict = {
        {"en", {
            {"dialog_select_files", "Select files to upload"},
            {"dialog_select_folders", "Select folders to upload"},
            {"webview_missing", "Microsoft Edge WebView2 Runtime is required to run GitLoad."},
            {"window_title", "GitLoad — GitHub Publishing & Release Management"}
        }},
        {"tr", {
            {"dialog_select_files", "Yüklenecek dosyaları seçin"},
            {"dialog_select_folders", "Yüklenecek klasörleri seçin"},
            {"webview_missing", "GitLoad çalıştırmak için Microsoft Edge WebView2 Runtime gereklidir."},
            {"window_title", "GitLoad — GitHub Yayınlama ve Sürüm Yönetimi"}
        }},
        {"de", {
            {"dialog_select_files", "Dateien zum Hochladen auswählen"},
            {"dialog_select_folders", "Ordner zum Hochladen auswählen"},
            {"webview_missing", "Für GitLoad wird die Microsoft Edge WebView2-Laufzeit benötigt."},
            {"window_title", "GitLoad — GitHub-Veröffentlichung & Release-Verwaltung"}
        }}
    };
    return kDict;
}
} // namespace

void Localization::set_language(const std::string& lang) {
    std::lock_guard<std::mutex> lock(g_mu);
    if (lang == "en" || lang == "tr" || lang == "de") g_lang = lang;
}

std::string Localization::language() {
    std::lock_guard<std::mutex> lock(g_mu);
    return g_lang;
}

std::string Localization::tr(const std::string& key) {
    std::lock_guard<std::mutex> lock(g_mu);
    const auto& d = dict();
    if (auto lt = d.find(g_lang); lt != d.end()) {
        if (auto kt = lt->second.find(key); kt != lt->second.end()) return kt->second;
    }
    if (auto kt = d.at("en").find(key); kt != d.at("en").end()) return kt->second;
    return key;
}

} // namespace gitload::i18n
