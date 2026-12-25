#include "scanner/security_scanner.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"

#include <miniz.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace gitload::scanner {

struct BuiltinRule {
    const char* name;
    const char* pattern;
    Severity severity;
    const char* confidence;
    const char* placeholder;
    const char* description;
    bool case_insensitive;
};

static const std::vector<BuiltinRule>& builtin_secret_rules() {
    static const std::vector<BuiltinRule> kRules = {
        {"GitHub Classic PAT", R"(ghp_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub personal access token detected.", false},
        {"GitHub Fine-Grained PAT", R"(github_pat_[A-Za-z0-9_]{30,})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub fine-grained access token detected.", false},
        {"GitHub OAuth Token", R"(gho_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub OAuth token detected.", false},
        {"GitHub App/Refresh Token", R"(gh[usr]_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub server/user/refresh token detected.", false},
        {"GitLab PAT", R"(glpat-[A-Za-z0-9_\-]{20,})", Severity::Critical, "high", "YOUR_GITLAB_TOKEN_HERE", "GitLab personal access token detected.", false},
        {"Bitbucket App Password", R"(ATBB[A-Za-z0-9_\-]{24,})", Severity::Critical, "high", "YOUR_BITBUCKET_TOKEN_HERE", "Bitbucket credential detected.", false},
        {"Discord Bot Token", R"([MN][A-Za-z\d]{23,27}\.[A-Za-z\d\-_]{6}\.[A-Za-z\d\-_]{27,})", Severity::Critical, "high", "YOUR_DISCORD_BOT_TOKEN_HERE", "Discord bot token detected.", false},
        {"Discord Webhook URL", R"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+)", Severity::High, "high", "YOUR_DISCORD_WEBHOOK_URL_HERE", "Discord webhook URL detected.", false},
        {"Slack Token", R"(xox[baprs]-[0-9A-Za-z\-]{10,})", Severity::Critical, "high", "YOUR_SLACK_TOKEN_HERE", "Slack API token detected.", false},
        {"Slack Webhook URL", R"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)", Severity::High, "high", "YOUR_SLACK_WEBHOOK_URL_HERE", "Slack webhook URL detected.", false},
        {"Telegram Bot Token", R"(\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b)", Severity::Critical, "high", "YOUR_TELEGRAM_BOT_TOKEN_HERE", "Telegram bot token detected.", false},
        {"AWS Access Key ID", R"(\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b)", Severity::Critical, "high", "YOUR_AWS_ACCESS_KEY_ID_HERE", "AWS access key ID detected.", false},
        {"AWS Secret Access Key", R"(aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?)", Severity::Critical, "high", "YOUR_AWS_SECRET_KEY_HERE", "AWS secret access key detected.", true},
        {"Google Cloud / Firebase API Key", R"(AIza[0-9A-Za-z_\-]{35})", Severity::High, "high", "YOUR_GOOGLE_API_KEY_HERE", "Google Cloud / Firebase API key detected.", false},
        {"Azure Storage Account Key", R"(AccountKey=([A-Za-z0-9+/=]{60,}))", Severity::Critical, "high", "YOUR_AZURE_STORAGE_KEY_HERE", "Azure storage account key detected.", true},
        {"OpenAI API Key", R"(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})", Severity::Critical, "high", "YOUR_OPENAI_API_KEY_HERE", "OpenAI API key detected.", false},
        {"Anthropic API Key", R"(sk-ant-[A-Za-z0-9_\-]{24,})", Severity::Critical, "high", "YOUR_ANTHROPIC_API_KEY_HERE", "Anthropic API key detected.", false},
        {"Stripe Live Secret Key", R"(sk_live_[0-9a-zA-Z]{24,})", Severity::Critical, "high", "YOUR_STRIPE_SECRET_KEY_HERE", "Stripe live secret key detected.", false},
        {"Stripe Restricted Key", R"(rk_live_[0-9a-zA-Z]{24,})", Severity::Critical, "high", "YOUR_STRIPE_SECRET_KEY_HERE", "Stripe live restricted key detected.", false},
        {"Stripe Webhook Secret", R"(whsec_[0-9a-zA-Z]{24,})", Severity::High, "high", "YOUR_WEBHOOK_SECRET_HERE", "Stripe webhook signing secret detected.", false},
        {"SendGrid API Key", R"(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", Severity::Critical, "high", "YOUR_SENDGRID_API_KEY_HERE", "SendGrid API key detected.", false},
        {"Twilio API Key", R"(\bSK[0-9a-fA-F]{32}\b)", Severity::High, "medium", "YOUR_TWILIO_API_KEY_HERE", "Twilio API key detected.", false},
        {"Database Connection String", R"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql|amqp)://[^:\s/]+:[^@\s]+@[^\s'"`]+)", Severity::Critical, "high", "YOUR_DATABASE_URL_HERE", "Database/service URL with embedded credentials detected.", false},
        {"Private Service URL Credentials", R"(https?://[^:\s/]+:[^@\s]{4,}@(?!example\.com|localhost|127\.0\.0\.1)[^\s'"`/]+)", Severity::High, "medium", "https://USER:PASSWORD@HOST", "URL with embedded basic authentication credentials.", false},
        {"SSH/RSA/EC Private Key Header", R"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)", Severity::Critical, "high", "[PRIVATE_KEY_REMOVED]", "Private key material detected inside file.", false},
        {"PGP Private Key Header", R"(-----BEGIN PGP PRIVATE KEY BLOCK-----)", Severity::Critical, "high", "[PGP_PRIVATE_KEY_REMOVED]", "PGP private key block detected.", false},
        {"Bearer Authorization Token", R"(\bBearer\s+[A-Za-z0-9\-._~+/]{24,}=*)", Severity::High, "medium", "Bearer YOUR_TOKEN_HERE", "Hardcoded Bearer token detected.", true},
        {"Basic Auth Header", R"(\bAuthorization\s*[:=]\s*['"]?Basic\s+[A-Za-z0-9+/=]{12,})", Severity::High, "high", "Authorization: Basic YOUR_CREDENTIALS", "Hardcoded Basic authentication header detected.", true},
        {"Cookie Session Header", R"(\bCookie\s*[:=]\s*['"]?[^'";\r\n]*(?:session|sid|token|auth)[^=\r\n]*=[^;\s'"]{12,})", Severity::High, "medium", "Cookie: YOUR_SESSION_COOKIE", "Authentication cookie value detected.", true},
        {"SMTP Password", R"(\b(?:smtp_password|smtp_pass|mail_password)\s*[:=]\s*['"]([^'"]{4,})['"])", Severity::High, "high", "YOUR_SMTP_PASSWORD_HERE", "Hardcoded SMTP password detected.", true},
        {"FTP Credentials", R"(\b(?:ftp_password|ftp_pass)\s*[:=]\s*['"]([^'"]{4,})['"])", Severity::High, "high", "YOUR_FTP_PASSWORD_HERE", "Hardcoded FTP password detected.", true},
        {"JWT Signing Secret", R"(\b(?:jwt_secret|jwt_signing_key|session_secret|signing_secret)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "high", "YOUR_JWT_SECRET_HERE", "JWT/session signing secret detected.", true},
        {"Encryption / Master Key", R"(\b(?:master_key|encryption_key|app_secret|client_secret)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "high", "YOUR_SECRET_KEY_HERE", "Encryption or client secret detected.", true},
        {"Hardcoded Password Assignment", R"(\b(?:password|passwd|db_password|db_pass|secret_key|api_key|api_secret|access_token)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "medium", "YOUR_API_KEY_HERE", "Hardcoded password or API key assignment detected.", true},
        {"Firebase Service Account Key", R"("type"\s*:\s*"service_account"[\s\S]{0,400}"private_key")", Severity::Critical, "high", "[SERVICE_ACCOUNT_REMOVED]", "Cloud service account JSON containing private key.", false},
        {"Generic JWT Token", R"(\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b)", Severity::Medium, "medium", "YOUR_JWT_TOKEN_HERE", "Hardcoded JWT token detected.", false},
        {"Cloudflare API Token", R"(\b(?:CF_API_TOKEN|CLOUDFLARE_API_TOKEN)\s*[:=]\s*['"]?([A-Za-z0-9_\-]{36,})['"]?)", Severity::Critical, "high", "YOUR_CLOUDFLARE_TOKEN_HERE", "Cloudflare API token detected.", true},
        {"Cloudflare Global API Key", R"(\b(?:CF_API_KEY|CLOUDFLARE_API_KEY)\s*[:=]\s*['"]?([a-f0-9]{37})['"]?)", Severity::Critical, "high", "YOUR_CLOUDFLARE_API_KEY_HERE", "Cloudflare global API key detected.", true},
        {"DigitalOcean PAT", R"(\bdop_v1_[a-f0-9]{64}\b)", Severity::Critical, "high", "YOUR_DO_TOKEN_HERE", "DigitalOcean personal access token detected.", false},
        {"DigitalOcean OAuth Token", R"(\bdoo_v1_[a-f0-9]{64}\b)", Severity::Critical, "high", "YOUR_DO_OAUTH_TOKEN_HERE", "DigitalOcean OAuth token detected.", false},
        {"NPM Access Token", R"(\bnpm_[A-Za-z0-9]{36}\b)", Severity::Critical, "high", "YOUR_NPM_TOKEN_HERE", "NPM registry access token detected.", false},
        {"PyPI API Token", R"(\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{40,}\b)", Severity::Critical, "high", "YOUR_PYPI_TOKEN_HERE", "PyPI API token detected.", false},
        {"Docker Hub PAT", R"(\bdckr_pat_[A-Za-z0-9_\-]{20,}\b)", Severity::Critical, "high", "YOUR_DOCKER_PAT_HERE", "Docker Hub personal access token detected.", false},
        {"HashiCorp Vault Token", R"(\bhvs\.[A-Za-z0-9_\-]{24,}\b)", Severity::Critical, "high", "YOUR_VAULT_TOKEN_HERE", "HashiCorp Vault service token detected.", false},
        {"Mailgun API Key", R"(\bkey-[0-9a-zA-Z]{32}\b)", Severity::High, "medium", "YOUR_MAILGUN_KEY_HERE", "Potential Mailgun API key detected.", false},
        {"Linear API Key", R"(\blin_api_[A-Za-z0-9]{40}\b)", Severity::Critical, "high", "YOUR_LINEAR_API_KEY_HERE", "Linear API key detected.", false},
        {"Notion Integration Token", R"(\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b)", Severity::Critical, "high", "YOUR_NOTION_TOKEN_HERE", "Notion integration token detected.", false},
        {"HuggingFace Token", R"(\bhf_[A-Za-z0-9]{34,}\b)", Severity::Critical, "high", "YOUR_HF_TOKEN_HERE", "HuggingFace access token detected.", false},
        {"Replicate API Token", R"(\br8_[A-Za-z0-9]{37,}\b)", Severity::Critical, "high", "YOUR_REPLICATE_TOKEN_HERE", "Replicate API token detected.", false},
        {"Groq API Key", R"(\bgsk_[A-Za-z0-9]{40,}\b)", Severity::Critical, "high", "YOUR_GROQ_API_KEY_HERE", "Groq API key detected.", false},
        {"xAI API Key", R"(\bxai-[A-Za-z0-9_\-]{40,}\b)", Severity::Critical, "high", "YOUR_XAI_API_KEY_HERE", "xAI API key detected.", false},
        {"Perplexity API Key", R"(\bpplx-[A-Za-z0-9]{40,}\b)", Severity::Critical, "high", "YOUR_PERPLEXITY_API_KEY_HERE", "Perplexity API key detected.", false},
        {"Clerk Live Secret Key", R"(\bCLERK_SECRET_KEY\s*[:=]\s*['"]?(sk_(?:live|test)_[A-Za-z0-9_\-]{16,})['"]?)", Severity::Critical, "high", "YOUR_CLERK_SECRET_KEY_HERE", "Clerk secret key detected.", true},
        {"Microsoft Teams Webhook", R"(https://[a-z0-9.\-]+\.(?:webhook\.office\.com|logic\.azure\.com)/webhookb2/[^\s'"`]+)", Severity::High, "high", "YOUR_TEAMS_WEBHOOK_URL_HERE", "Microsoft Teams webhook URL detected.", false},
        {"Google OAuth Client Secret", R"(\bGOCSPX-[A-Za-z0-9_\-]{28}\b)", Severity::Critical, "high", "YOUR_GOOGLE_CLIENT_SECRET_HERE", "Google OAuth client secret detected.", false},
        {"Databricks PAT", R"(\bdapi[a-f0-9]{32}\b)", Severity::Critical, "high", "YOUR_DATABRICKS_TOKEN_HERE", "Databricks personal access token detected.", false},
        {"Shopify Admin Token", R"(\bshpat_[a-fA-F0-9]{32}\b)", Severity::Critical, "high", "YOUR_SHOPIFY_TOKEN_HERE", "Shopify Admin API access token detected.", false},
        {"Square Access Token", R"(\bsq0atp-[0-9A-Za-z\-_]{22}\b)", Severity::Critical, "high", "YOUR_SQUARE_TOKEN_HERE", "Square access token detected.", false},
        {"Braintree / PayPal Token", R"(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})", Severity::Critical, "high", "YOUR_PAYPAL_TOKEN_HERE", "Production PayPal/Braintree access token detected.", false},
        {"SignTool Certificate Password", R"(signtool[^\r\n]*\/p\s+['"]?([^\s'"`]+)['"]?)", Severity::Critical, "high", "YOUR_SIGNTOOL_PASSWORD_HERE", "Hardcoded SignTool certificate password detected.", true},
        {"PFX / Signing Password", R"((?:-Password\b|\bPFX_PASSWORD\b|\bCERT_PASSWORD\b|\bSIGN_PASSWORD\b)\s*[:=\s]\s*['"]?([^\s'"`]{4,})['"]?)", Severity::High, "high", "YOUR_PFX_PASSWORD_HERE", "Hardcoded PFX or code-signing password detected.", true},
        {"Hardcoded HWID / License Salt", R"(\b(?:hwid_salt|license_secret|license_key_secret|signing_salt)\s*[:=]\s*['"]?([^'"\s]{6,})['"]?)", Severity::High, "high", "YOUR_SALT_HERE", "Hardcoded license or HWID salt detected.", true},
        {"Hardcoded Webhook / Bot Token", R"(\b(?:webhook_url|bot_token|telegram_token|discord_token)\s*[:=]\s*['"]([^'"]{12,})['"])", Severity::High, "high", "YOUR_WEBHOOK_OR_BOT_TOKEN_HERE", "Hardcoded webhook URL or bot token assignment detected.", true}
    };
    return kRules;
}

std::string SecurityScanner::category_to_string(FindingCategory c) {
    switch (c) {
        case FindingCategory::Secret: return "secret";
        case FindingCategory::SensitiveFile: return "sensitive_file";
        case FindingCategory::Privacy: return "privacy";
        case FindingCategory::NetworkInfra: return "network_infra";
        case FindingCategory::DangerousConfig: return "dangerous_config";
        case FindingCategory::BuildArtifact: return "build_artifact";
        case FindingCategory::UnnecessaryFile: return "unnecessary_file";
        case FindingCategory::Archive: return "archive";
        case FindingCategory::Binary: return "binary";
        case FindingCategory::CustomRule: return "custom_rule";
        case FindingCategory::Symlink: return "symlink";
        case FindingCategory::Oversized: return "oversized";
    }
    return "secret";
}

std::string SecurityScanner::severity_to_string(Severity s) {
    switch (s) {
        case Severity::Critical: return "critical";
        case Severity::High: return "high";
        case Severity::Medium: return "medium";
        case Severity::Low: return "low";
        case Severity::Info: return "info";
    }
    return "info";
}

std::string SecurityScanner::purpose_to_string(FilePurpose p) {
    switch (p) {
        case FilePurpose::RequiredSource: return "required_source";
        case FilePurpose::RequiredRuntime: return "required_runtime";
        case FilePurpose::BuildArtifact: return "build_artifact";
        case FilePurpose::Temporary: return "temporary";
        case FilePurpose::DevelopmentOnly: return "development_only";
        case FilePurpose::Sensitive: return "sensitive";
        case FilePurpose::UnnecessaryDuplicate: return "unnecessary_duplicate";
        case FilePurpose::Unknown: return "unknown";
    }
    return "unknown";
}

std::string SecurityScanner::build_kind_to_string(BuildArtifactKind k) {
    switch (k) {
        case BuildArtifactKind::None: return "none";
        case BuildArtifactKind::DistributableBinary: return "distributable_binary";
        case BuildArtifactKind::Installer: return "installer";
        case BuildArtifactKind::RuntimeDependency: return "runtime_dependency";
        case BuildArtifactKind::BuildLog: return "build_log";
        case BuildArtifactKind::DebugSymbol: return "debug_symbol";
        case BuildArtifactKind::CompilerIntermediate: return "compiler_intermediate";
        case BuildArtifactKind::TempFile: return "temp_file";
        case BuildArtifactKind::BuildCache: return "build_cache";
    }
    return "none";
}

static std::string basename_of(const std::string& p) {
    auto sl = p.find_last_of("/\\");
    return (sl == std::string::npos) ? p : p.substr(sl + 1);
}

static std::string confidence_label_for(const std::string& conf, Severity sev) {
    if (conf == "high" && sev == Severity::Critical) return "Confirmed pattern match";
    if (conf == "high") return "High-confidence detection";
    if (conf == "medium") return "Potential finding";
    if (sev == Severity::Info) return "Informational observation";
    return "Manual review required";
}

static std::string recommended_text_for(const std::string& action, const std::string& placeholder) {
    if (action == "replace_secret") {
        return placeholder.empty()
            ? "Replace the value with an environment variable placeholder."
            : ("Replace with placeholder: " + placeholder);
    }
    if (action == "exclude") return "Exclude this file from upload staging while preserving the local copy.";
    if (action == "use_lfs") return "Track this file with Git LFS or publish it as a Release asset.";
    if (action == "remove_line") return "Remove the sensitive line from the staged copy.";
    return "Inspect this file manually before approving publication.";
}

std::string SecurityScanner::redact_value(const std::string& val) {
    if (val.empty()) return "[REDACTED]";
    if (val.size() <= 8) return "****";
    return val.substr(0, 4) + std::string(std::min<size_t>(val.size() - 6, 12), '*') + val.substr(val.size() - 2);
}

static bool is_placeholder_value(const std::string& v) {
    std::string l = path_utils::to_lower_ascii(v);
    static const std::array<const char*, 18> kPlaceholders = {
        "your_", "replace_", "example", "changeme", "placeholder", "dummy",
        "test_key", "fake_", "xxxx", "<your", "${", "{{", "process.env", "os.environ",
        "todo", "insert_", "redacted", "none"
    };
    for (const char* p : kPlaceholders) {
        if (l.find(p) != std::string::npos) return true;
    }
    return false;
}

static bool is_probably_hex_hash_or_uuid(const std::string& v) {
    if (v.size() == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-') return true;
    if (v.size() == 32 || v.size() == 40 || v.size() == 64) {
        return std::all_of(v.begin(), v.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        });
    }
    return false;
}

static bool matches_ignore_rule(const std::string& repo_path, const core::IgnoreRule& rule) {
    std::string p = path_utils::to_lower_ascii(repo_path);
    std::string pat = path_utils::to_lower_ascii(rule.pattern);
    if (pat.empty()) return false;
    if (rule.rule_type == "prefix") return p.rfind(pat, 0) == 0;
    if (rule.rule_type == "filename") return basename_of(p) == pat;
    if (rule.rule_type == "dir") return p.rfind(pat + "/", 0) == 0 || p.find("/" + pat + "/") != std::string::npos;
    std::string rx;
    for (char c : pat) {
        if (c == '*') rx += ".*";
        else if (c == '?') rx += ".";
        else if (std::string(".+^$()[]{}|\\").find(c) != std::string::npos) { rx.push_back('\\'); rx.push_back(c); }
        else rx.push_back(c);
    }
    try {
        return std::regex_match(p, std::regex(rx, std::regex::icase));
    } catch (...) {
        return p.find(pat) != std::string::npos;
    }
}

struct PurposeInfo {
    FilePurpose purpose;
    BuildArtifactKind build_kind;
    std::string reason;
};

static PurposeInfo classify_file_purpose(const std::string& repo_path,
                                         const std::string& ext,
                                         const std::string& project_type) {
    std::string lower = path_utils::to_lower_ascii(repo_path);
    std::replace(lower.begin(), lower.end(), '\\', '/');
    std::vector<std::string> segs;
    std::stringstream ss(lower);
    std::string s;
    while (std::getline(ss, s, '/')) segs.push_back(s);
    std::string base = segs.empty() ? lower : segs.back();

    static const std::unordered_set<std::string> kDepDirs = {
        "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
        ".ruff_cache", ".next", ".nuxt", ".turbo", ".cache", "coverage", ".gradle"
    };
    static const std::unordered_set<std::string> kIdeDirs = {".idea", ".vs", ".vscode"};
    static const std::unordered_set<std::string> kBuildDirs = {
        "dist", "build", "out", "target", "release", "debug", "x64", "x86", "cmakefiles"
    };

    if (ext == ".log" || base == "cmakeerror.log" || base == "cmakeoutput.log" ||
        base.find("npm-debug.log") == 0 || ext == ".lastbuildstate") {
        return {FilePurpose::Temporary, BuildArtifactKind::BuildLog, "Build or debug log file."};
    }
    if (ext == ".pdb" || ext == ".ilk" || ext == ".map" || ext == ".exp" || ext == ".idb") {
        return {FilePurpose::BuildArtifact, BuildArtifactKind::DebugSymbol, "Debug symbol or linker map artifact."};
    }
    if (ext == ".obj" || ext == ".o" || ext == ".pch" || ext == ".res" || ext == ".pyc" ||
        ext == ".pyo" || ext == ".tlog" || ext == ".sbr" || ext == ".bsc" || ext == ".ipch" ||
        ext == ".aps" || ext == ".ncb" || base == "cmakecache.txt") {
        return {FilePurpose::BuildArtifact, BuildArtifactKind::CompilerIntermediate, "Compiler or build-system intermediate artifact."};
    }
    if (base.size() > 13 && base.rfind(".vcxproj.user") == base.size() - 13) {
        return {FilePurpose::DevelopmentOnly, BuildArtifactKind::TempFile, "Visual Studio per-user project settings file."};
    }
    if (ext == ".suo" || ext == ".user") {
        return {FilePurpose::DevelopmentOnly, BuildArtifactKind::TempFile, "Visual Studio local user state file."};
    }
    if (ext == ".msi" || ext == ".msix" || ext == ".appx" || (ext == ".exe" && base.find("setup") != std::string::npos)) {
        return {FilePurpose::BuildArtifact, BuildArtifactKind::Installer, "Packaged application installer."};
    }
    if (ext == ".sys" || ext == ".drv" || ext == ".cat") {
        return {FilePurpose::BuildArtifact, BuildArtifactKind::DistributableBinary, "Compiled Windows driver/catalog output artifact."};
    }
    if (base == "thumbs.db" || base == ".ds_store" || base == "desktop.ini" ||
        ext == ".tmp" || ext == ".temp" || ext == ".bak" || ext == ".swp" || ext == ".swo" ||
        ext == ".dmp" || ext == ".mdmp" || (!base.empty() && base.back() == '~')) {
        return {FilePurpose::Temporary, BuildArtifactKind::TempFile, "Temporary, backup, crash dump, or OS metadata file."};
    }

    bool in_build_dir = false;
    for (size_t i = 0; i + 1 < segs.size(); ++i) {
        if (kDepDirs.count(segs[i])) {
            return {FilePurpose::DevelopmentOnly, BuildArtifactKind::BuildCache, "Dependency/cache directory (" + segs[i] + ")."};
        }
        if (kIdeDirs.count(segs[i])) {
            return {FilePurpose::DevelopmentOnly, BuildArtifactKind::TempFile, "IDE configuration directory (" + segs[i] + ")."};
        }
        if (kBuildDirs.count(segs[i])) {
            in_build_dir = true;
            if (ext == ".exe" || ext == ".dll" || ext == ".so" || ext == ".dylib") {
                if (segs[i] == "dist" || segs[i] == "release") {
                    return {FilePurpose::BuildArtifact, BuildArtifactKind::DistributableBinary, "Distributable binary inside " + segs[i] + "/."};
                }
            }
            if (project_type == "general" && segs[i] == "dist") {
                return {FilePurpose::Unknown, BuildArtifactKind::RuntimeDependency, "Directory 'dist/' may be intentional deployment output — review manually."};
            }
        }
    }
    if (in_build_dir) {
        return {FilePurpose::BuildArtifact, BuildArtifactKind::BuildCache, "Generated build output directory."};
    }
    return {FilePurpose::RequiredSource, BuildArtifactKind::None, "Project source/asset file."};
}

static void populate_finding_metadata(SecurityFinding& sf, const std::string& method, const std::string& reason = "") {
    sf.file_name = basename_of(sf.repo_path);
    sf.detection_method = method;
    sf.confidence_label = confidence_label_for(sf.confidence, sf.severity);
    sf.classification_reason = reason.empty() ? sf.description : reason;
    sf.recommended_action_text = recommended_text_for(sf.suggested_action, sf.suggested_placeholder);
}

static void check_sensitive_filename(const FileScanMeta& meta,
                                     const std::string& content_text,
                                     std::vector<SecurityFinding>& findings) {
    std::string lower = path_utils::to_lower_ascii(meta.repo_path);
    std::string base = basename_of(lower);

    auto push = [&](FindingCategory cat, Severity sev, const std::string& rule, const std::string& desc, const std::string& action) {
        SecurityFinding sf;
        sf.id = "sf_" + crypto::sha256_hex(meta.repo_path + rule).substr(0, 12);
        sf.local_path = meta.local_path;
        sf.repo_path = meta.repo_path;
        sf.category = cat;
        sf.severity = sev;
        sf.confidence = "high";
        sf.rule_name = rule;
        sf.description = desc;
        sf.suggested_action = action;
        populate_finding_metadata(sf, "Filename and content policy inspection", desc);
        findings.push_back(std::move(sf));
    };

    if (base == ".env.example" || base == ".env.sample" || base == ".env.template") return;
    if (base == ".env" || base.rfind(".env.", 0) == 0) {
        push(FindingCategory::DangerousConfig, Severity::Critical, "Environment File",
             "Environment configuration file may contain runtime secrets and API keys.", "exclude");
    } else if (base == ".npmrc" || base == ".pypirc") {
        if (content_text.find("authToken") != std::string::npos ||
            content_text.find("password") != std::string::npos ||
            content_text.find("_auth") != std::string::npos) {
            push(FindingCategory::DangerousConfig, Severity::Critical, "Package Registry Credentials",
                 "Package manager configuration contains authentication credentials.", "exclude");
        } else {
            push(FindingCategory::DangerousConfig, Severity::Medium, "Package Registry Config",
                 "Review package manager configuration before publishing.", "review");
        }
    } else if (base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" || (base == "config" && lower.find(".ssh/") != std::string::npos)) {
        push(FindingCategory::Secret, Severity::Critical, "SSH Configuration / Key",
             "SSH private key or configuration file detected.", "exclude");
    } else if (base == "credentials" && lower.find(".aws/") != std::string::npos) {
        push(FindingCategory::Secret, Severity::Critical, "AWS Credentials File", "AWS credentials file detected.", "exclude");
    } else if (base.find("cookies") != std::string::npos && (meta.extension == ".sqlite" || meta.extension == ".db" || meta.extension == ".json" || meta.extension == ".txt")) {
        push(FindingCategory::SensitiveFile, Severity::High, "Potential Cookie Export", "Possible browser cookie/session export file.", "exclude");
    } else if ((base.find("backup") != std::string::npos || base.find("dump") != std::string::npos) &&
               (meta.extension == ".sql" || meta.extension == ".db" || meta.extension == ".sqlite" || meta.extension == ".bak")) {
        push(FindingCategory::SensitiveFile, Severity::High, "Database Backup/Dump", "Database backup or dump file may contain sensitive data.", "exclude");
    } else if (base == "passwords.csv" || base == "passwords.txt" || base == "secrets.json" || base == "secrets.yaml") {
        push(FindingCategory::SensitiveFile, Severity::Critical, "Credential Export File", "File name indicates exported passwords or secrets.", "exclude");
    } else if (base == "terraform.tfstate" || base.rfind("terraform.tfstate.", 0) == 0) {
        push(FindingCategory::DangerousConfig, Severity::Critical, "Terraform State File",
             "Terraform state files often store plaintext cloud credentials and infrastructure secrets.", "exclude");
    } else if (meta.extension == ".tfvars") {
        push(FindingCategory::DangerousConfig, Severity::High, "Terraform Variables File",
             "Terraform variable files frequently contain sensitive deployment credentials.", "review");
    }
}

static void scan_text_content(const FileScanMeta& meta,
                              const std::string& content,
                              const std::vector<core::CustomSecretRule>& custom_rules,
                              bool suppress_private_key_duplicate,
                              std::vector<SecurityFinding>& findings) {
    static const std::vector<std::regex> kCompiled = []() {
        std::vector<std::regex> v;
        for (const auto& r : builtin_secret_rules()) {
            v.emplace_back(r.pattern, r.case_insensitive ? std::regex::icase : std::regex::ECMAScript);
        }
        return v;
    }();

    const auto& br = builtin_secret_rules();
    for (size_t ri = 0; ri < br.size(); ++ri) {
        if (std::string(br[ri].name) == "Firebase Service Account Key") {
            std::smatch m;
            if (std::regex_search(content, m, kCompiled[ri])) {
                SecurityFinding sf;
                sf.id = "sec_" + crypto::sha256_hex(meta.repo_path + br[ri].name).substr(0, 12);
                sf.local_path = meta.local_path;
                sf.repo_path = meta.repo_path;
                sf.category = FindingCategory::Secret;
                sf.severity = br[ri].severity;
                sf.confidence = br[ri].confidence;
                sf.rule_name = br[ri].name;
                sf.description = br[ri].description;
                sf.redacted_snippet = "[SERVICE_ACCOUNT_CREDENTIALS_REDACTED]";
                sf.suggested_action = "exclude";
                sf.suggested_placeholder = br[ri].placeholder;
                populate_finding_metadata(sf, "Structured JSON credential signature");
                findings.push_back(std::move(sf));
            }
        }
    }

    std::vector<std::pair<const core::CustomSecretRule*, std::regex>> custom_rx;
    for (const auto& cr : custom_rules) {
        if (!cr.enabled || cr.pattern.empty()) continue;
        try { custom_rx.emplace_back(&cr, std::regex(cr.pattern)); } catch (...) {}
    }

    static const std::regex kEntropyAssign(R"(\b([A-Za-z0-9_]*(?:key|token|secret|pass|auth|cred|salt)[A-Za-z0-9_]*)\s*[:=]\s*['"]?([A-Za-z0-9+/=_\-!@#$%^&*]{20,})['"]?)", std::regex::icase);
    static const std::regex kEmail(R"(\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b)");
    static const std::regex kPrivateIp(R"(\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)");
    static const std::regex kInternalHost(R"(\b[A-Za-z0-9\-]+\.(?:internal|corp|lan|intranet)\b)", std::regex::icase);
    static const std::regex kUncPath(R"(\\\\[A-Za-z0-9_.\-]{2,}\\[A-Za-z0-9_.\-$]+)");
    static const std::regex kHomePath(R"((?:[A-Za-z]:\\Users\\[^\\\s"'`]+|/home/[A-Za-z0-9._\-]+))");
    static const std::regex kPhone(R"(\+\d{1,3}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{4}\b)");
    static const std::regex kDangerousCfg(R"((?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*|DEBUG\s*=\s*True|ServerCertificateValidationCallback|DisableCertificateValidation|chmod\s+777|eval\s*\(\s*base64|\b(?:host|bind|listen)\s*[:=]\s*['"]0\.0\.0\.0['"]))", std::regex::icase);

    std::istringstream iss(content);
    std::string line_str;
    int line_no = 0;
    int pii_email_count = 0, net_ip_count = 0, pii_home_count = 0, cfg_count = 0;

    while (std::getline(iss, line_str)) {
        ++line_no;
        if (line_str.size() > 8192) continue;
        if (!line_str.empty() && line_str.back() == '\r') line_str.pop_back();

        bool matched_secret_on_line = false;

        for (size_t ri = 0; ri < br.size(); ++ri) {
            if (std::string(br[ri].name) == "Firebase Service Account Key") continue;
            if (suppress_private_key_duplicate &&
                std::string(br[ri].name).find("Private Key Header") != std::string::npos) {
                continue;
            }
            std::smatch m;
            if (std::regex_search(line_str, m, kCompiled[ri])) {
                std::string matched_val = (m.size() > 1 && m[1].matched) ? m[1].str() : m[0].str();
                if (is_placeholder_value(matched_val)) continue;
                SecurityFinding sf;
                sf.id = "sec_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no) + ":" + br[ri].name).substr(0, 12);
                sf.local_path = meta.local_path;
                sf.repo_path = meta.repo_path;
                sf.category = FindingCategory::Secret;
                sf.severity = br[ri].severity;
                sf.confidence = br[ri].confidence;
                sf.rule_name = br[ri].name;
                sf.description = br[ri].description;
                sf.line = line_no;
                sf.column = static_cast<int>(m.position(0)) + 1;
                std::string redacted = line_str;
                redacted.replace(static_cast<size_t>(m.position(0)), static_cast<size_t>(m.length(0)), SecurityScanner::redact_value(m[0].str()));
                sf.redacted_snippet = redacted.size() > 200 ? redacted.substr(0, 200) : redacted;
                sf.suggested_action = "replace_secret";
                sf.suggested_placeholder = br[ri].placeholder;
                sf.raw_match_sha256 = crypto::sha256_hex(matched_val);
                populate_finding_metadata(sf, "Context-aware secret pattern", "Matched known credential signature on line " + std::to_string(line_no) + ".");
                findings.push_back(std::move(sf));
                matched_secret_on_line = true;
                break;
            }
        }

        if (!matched_secret_on_line) {
            for (const auto& [cr, rx] : custom_rx) {
                std::smatch m;
                if (std::regex_search(line_str, m, rx)) {
                    SecurityFinding sf;
                    sf.id = "cust_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no) + ":" + cr->name).substr(0, 12);
                    sf.local_path = meta.local_path;
                    sf.repo_path = meta.repo_path;
                    sf.category = FindingCategory::CustomRule;
                    sf.severity = (cr->severity == "critical") ? Severity::Critical :
                                  (cr->severity == "high") ? Severity::High :
                                  (cr->severity == "low") ? Severity::Low : Severity::Medium;
                    sf.confidence = "high";
                    sf.rule_name = "Custom: " + cr->name;
                    sf.description = "Matched user-defined secret detection rule.";
                    sf.line = line_no;
                    sf.column = static_cast<int>(m.position(0)) + 1;
                    sf.redacted_snippet = SecurityScanner::redact_value(m[0].str());
                    sf.suggested_action = "replace_secret";
                    sf.suggested_placeholder = cr->placeholder.empty() ? "YOUR_SECRET_HERE" : cr->placeholder;
                    sf.raw_match_sha256 = crypto::sha256_hex(m[0].str());
                    populate_finding_metadata(sf, "Custom detection rule");
                    findings.push_back(std::move(sf));
                    matched_secret_on_line = true;
                    break;
                }
            }
        }

        if (!matched_secret_on_line) {
            std::smatch m;
            if (std::regex_search(line_str, m, kEntropyAssign) && m.size() >= 3) {
                std::string val = m[2].str();
                if (!is_placeholder_value(val) && !is_probably_hex_hash_or_uuid(val)) {
                    double h = crypto::shannon_entropy(val);
                    if (h >= 3.85 && val.size() >= 20) {
                        SecurityFinding sf;
                        sf.id = "ent_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 12);
                        sf.local_path = meta.local_path;
                        sf.repo_path = meta.repo_path;
                        sf.category = FindingCategory::Secret;
                        sf.severity = (h >= 4.3) ? Severity::High : Severity::Medium;
                        sf.confidence = (h >= 4.3) ? "high" : "medium";
                        sf.rule_name = "High-Entropy Credential";
                        sf.description = "Unknown high-entropy value assigned to a credential-like key (entropy=" +
                                         std::to_string(h).substr(0, 4) + " bits/char).";
                        sf.line = line_no;
                        sf.column = static_cast<int>(m.position(2)) + 1;
                        std::string redacted = line_str;
                        redacted.replace(static_cast<size_t>(m.position(2)), static_cast<size_t>(m.length(2)), SecurityScanner::redact_value(val));
                        sf.redacted_snippet = redacted.size() > 200 ? redacted.substr(0, 200) : redacted;
                        sf.suggested_action = "replace_secret";
                        sf.suggested_placeholder = "YOUR_CREDENTIAL_HERE";
                        sf.raw_match_sha256 = crypto::sha256_hex(val);
                        populate_finding_metadata(sf, "Shannon entropy + assignment context");
                        findings.push_back(std::move(sf));
                    }
                }
            }
        }

        std::smatch pm;
        if (cfg_count < 3 && std::regex_search(line_str, pm, kDangerousCfg)) {
            ++cfg_count;
            SecurityFinding sf;
            sf.id = "cfg_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::DangerousConfig;
            sf.severity = Severity::Medium;
            sf.confidence = "medium";
            sf.rule_name = "Insecure Configuration Setting";
            sf.description = "Potentially unsafe runtime setting (disabled TLS check, wildcard CORS, or DEBUG mode).";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Configuration risk pattern");
            findings.push_back(std::move(sf));
        }

        if (pii_email_count < 3 && std::regex_search(line_str, pm, kEmail)) {
            std::string em = path_utils::to_lower_ascii(pm[0].str());
            if (em.find("@example.") == std::string::npos &&
                em.find("noreply") == std::string::npos &&
                em.find("@users.noreply.github.com") == std::string::npos &&
                em.find("@test.") == std::string::npos) {
                ++pii_email_count;
                SecurityFinding sf;
                sf.id = "pii_em_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
                sf.local_path = meta.local_path;
                sf.repo_path = meta.repo_path;
                sf.category = FindingCategory::Privacy;
                sf.severity = Severity::Low;
                sf.confidence = "low";
                sf.rule_name = "Email Address";
                sf.description = "Possible personal email address — verify public sharing is intentional.";
                sf.line = line_no;
                sf.column = static_cast<int>(pm.position(0)) + 1;
                sf.redacted_snippet = SecurityScanner::redact_value(pm[0].str());
                sf.suggested_action = "review";
                populate_finding_metadata(sf, "PII email pattern");
                findings.push_back(std::move(sf));
            }
        }
        if (net_ip_count < 3 && std::regex_search(line_str, pm, kPrivateIp)) {
            ++net_ip_count;
            SecurityFinding sf;
            sf.id = "net_ip_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::NetworkInfra;
            sf.severity = Severity::Info;
            sf.confidence = "medium";
            sf.rule_name = "Private IP Address";
            sf.description = "Internal RFC1918 IP address detected (" + pm[0].str() + ").";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Network address inspection");
            findings.push_back(std::move(sf));
        } else if (net_ip_count < 3 && std::regex_search(line_str, pm, kInternalHost)) {
            ++net_ip_count;
            SecurityFinding sf;
            sf.id = "net_hn_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::NetworkInfra;
            sf.severity = Severity::Low;
            sf.confidence = "medium";
            sf.rule_name = "Internal Hostname";
            sf.description = "Internal network hostname detected (" + pm[0].str() + ").";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Infrastructure hostname inspection");
            findings.push_back(std::move(sf));
        } else if (net_ip_count < 3 && std::regex_search(line_str, pm, kUncPath)) {
            ++net_ip_count;
            SecurityFinding sf;
            sf.id = "net_unc_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::NetworkInfra;
            sf.severity = Severity::Low;
            sf.confidence = "medium";
            sf.rule_name = "Internal UNC Network Path";
            sf.description = "Windows network share path detected.";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "UNC path inspection");
            findings.push_back(std::move(sf));
        }
        if (pii_home_count < 3 && std::regex_search(line_str, pm, kHomePath)) {
            ++pii_home_count;
            SecurityFinding sf;
            sf.id = "pii_hm_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Privacy;
            sf.severity = Severity::Info;
            sf.confidence = "medium";
            sf.rule_name = "Local User Home Path";
            sf.description = "Local filesystem home directory path exposes a local username.";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Filesystem path privacy check");
            findings.push_back(std::move(sf));
        }
        if (std::regex_search(line_str, pm, kPhone)) {
            SecurityFinding sf;
            sf.id = "pii_ph_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Privacy;
            sf.severity = Severity::Low;
            sf.confidence = "low";
            sf.rule_name = "Phone Number";
            sf.description = "Possible international phone number detected.";
            sf.line = line_no;
            sf.redacted_snippet = SecurityScanner::redact_value(pm[0].str());
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "PII phone pattern");
            findings.push_back(std::move(sf));
        }
    }
}

static void inspect_zip_archive(const FileScanMeta& meta, std::vector<SecurityFinding>& findings, ScanReport& report) {
    if (meta.extension != ".zip" && meta.extension != ".jar" && meta.extension != ".whl" && meta.extension != ".nupkg") {
        if (meta.is_archive) {
            report.unsupported_types.push_back(meta.extension);
            SecurityFinding sf;
            sf.id = "arc_unsup_" + crypto::sha256_hex(meta.repo_path).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Binary;
            sf.severity = Severity::Info;
            sf.confidence = "high";
            sf.rule_name = "Archive Format Not Fully Inspected";
            sf.description = "Deep entry inspection supports ZIP-family archives; contents of " + meta.extension + " were not scanned.";
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Format capability boundary");
            findings.push_back(std::move(sf));
        }
        return;
    }
    if (meta.size_bytes > 50ULL * 1024ULL * 1024ULL) {
        SecurityFinding sf;
        sf.id = "arc_sz_" + crypto::sha256_hex(meta.repo_path).substr(0, 10);
        sf.local_path = meta.local_path;
        sf.repo_path = meta.repo_path;
        sf.category = FindingCategory::Binary;
        sf.severity = Severity::Info;
        sf.confidence = "high";
        sf.rule_name = "Large Archive Skipped";
        sf.description = "Archive exceeds 50 MB inspection cap; entries were not inspected.";
        sf.suggested_action = "review";
        populate_finding_metadata(sf, "Inspection size limit");
        findings.push_back(std::move(sf));
        return;
    }

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, meta.local_path.c_str(), 0)) {
        report.scan_errors.push_back("Failed to open archive: " + meta.repo_path);
        return;
    }
    mz_uint count = mz_zip_reader_get_num_files(&zip);
    size_t inspected = 0;
    for (mz_uint i = 0; i < count && i < 2000; ++i) {
        mz_zip_archive_file_stat stat{};
        if (!mz_zip_reader_file_stat(&zip, i, &stat)) continue;
        std::string ename = stat.m_filename;
        if (ename.find("..") != std::string::npos || (!ename.empty() && (ename[0] == '/' || ename[0] == '\\'))) {
            SecurityFinding sf;
            sf.id = "arc_tr_" + crypto::sha256_hex(meta.repo_path + ename).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Archive;
            sf.severity = Severity::High;
            sf.confidence = "high";
            sf.rule_name = "Archive Path Traversal Entry";
            sf.description = "Archive contains an unsafe entry path (zip-slip pattern): " + ename;
            sf.suggested_action = "exclude";
            populate_finding_metadata(sf, "Non-extracting ZIP central directory inspection");
            findings.push_back(std::move(sf));
            continue;
        }
        if ((stat.m_bit_flag & 0x1) != 0) {
            SecurityFinding sf;
            sf.id = "arc_enc_" + crypto::sha256_hex(meta.repo_path + ename).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Binary;
            sf.severity = Severity::Medium;
            sf.confidence = "high";
            sf.rule_name = "Encrypted Archive Entry";
            sf.description = "Encrypted entry could not be content-inspected: " + ename;
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "ZIP encryption flag inspection");
            findings.push_back(std::move(sf));
            continue;
        }
        std::string eext = path_utils::lower_extension(ename);
        if (CertFilter::is_cert_extension(eext) || ename.find(".env") != std::string::npos) {
            SecurityFinding sf;
            sf.id = "arc_sn_" + crypto::sha256_hex(meta.repo_path + ename).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Archive;
            sf.severity = Severity::High;
            sf.confidence = "medium";
            sf.rule_name = "Sensitive File Inside Archive";
            sf.description = "Archive contains potentially sensitive entry: " + ename;
            sf.suggested_action = "review";
            populate_finding_metadata(sf, "Archive entry filename inspection");
            findings.push_back(std::move(sf));
            continue;
        }
        if (!stat.m_is_directory && stat.m_uncomp_size > 0 && stat.m_uncomp_size <= 256 * 1024 && inspected < 40) {
            size_t sz = 0;
            void* ptr = mz_zip_reader_extract_to_heap(&zip, i, &sz, 0);
            if (ptr) {
                ++inspected;
                std::string entry_text(static_cast<const char*>(ptr), sz);
                mz_free(ptr);
                if (entry_text.find("ghp_") != std::string::npos ||
                    entry_text.find("AKIA") != std::string::npos ||
                    entry_text.find("PRIVATE KEY-----") != std::string::npos) {
                    SecurityFinding sf;
                    sf.id = "arc_sc_" + crypto::sha256_hex(meta.repo_path + ename).substr(0, 10);
                    sf.local_path = meta.local_path;
                    sf.repo_path = meta.repo_path;
                    sf.category = FindingCategory::Secret;
                    sf.severity = Severity::Critical;
                    sf.confidence = "high";
                    sf.rule_name = "Secret Inside Archive";
                    sf.description = "Potential credential or private key found inside archive entry: " + ename;
                    sf.suggested_action = "exclude";
                    populate_finding_metadata(sf, "In-memory ZIP entry inspection");
                    findings.push_back(std::move(sf));
                }
            }
        }
    }
    mz_zip_reader_end(&zip);
}

ScanReport SecurityScanner::scan_discovery(
    const DiscoveryResult& disc,
    const std::vector<core::CustomSecretRule>& custom_rules,
    const std::vector<core::IgnoreRule>& ignore_rules,
    CertFilterMode cert_mode,
    const std::unordered_map<std::string, CertDecision>& cert_overrides,
    uint64_t max_text_scan_bytes) {

    const auto t_start = std::chrono::steady_clock::now();
    ScanReport report;
    report.warnings = disc.warnings;
    report.temp_extract_dirs = disc.temp_extract_dirs;
    report.inferred_project_type = disc.inferred_project_type;
    report.total_size_bytes = disc.total_size_bytes;
    report.inside_git_repo = disc.inside_git_repo;

    std::unordered_map<std::string, std::string> hash_to_first_path;
    std::set<std::string> unsup_set;
    std::set<std::string> review_files;

    for (const auto& df : disc.files) {
        FileScanMeta meta;
        meta.local_path = df.local_path;
        meta.repo_path = df.repo_path;
        meta.extension = df.extension;
        meta.size_bytes = df.size_bytes;
        meta.is_binary = df.is_binary;
        meta.is_executable = df.is_executable;
        meta.is_archive = df.is_archive;
        meta.is_broken_symlink = df.is_broken_symlink;

        if (df.is_broken_symlink) {
            report.files_skipped++;
            SecurityFinding sf;
            sf.id = "sym_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
            sf.local_path = df.local_path;
            sf.repo_path = df.repo_path;
            sf.category = FindingCategory::Symlink;
            sf.severity = Severity::High;
            sf.confidence = "high";
            sf.rule_name = "Broken Symbolic Link";
            sf.description = "Symbolic link target does not exist.";
            sf.suggested_action = "exclude";
            populate_finding_metadata(sf, "Filesystem symlink verification");
            report.findings.push_back(std::move(sf));
            meta.purpose = FilePurpose::Temporary;
            meta.purpose_reason = "Broken symlink.";
            report.files.push_back(std::move(meta));
            continue;
        }

        report.files_inspected++;

        bool matched_ignore = false;
        for (const auto& ir : ignore_rules) {
            if (matches_ignore_rule(df.repo_path, ir)) {
                matched_ignore = true;
                meta.purpose = FilePurpose::DevelopmentOnly;
                meta.build_kind = BuildArtifactKind::BuildCache;
                meta.purpose_reason = "Matched permanent ignore rule: " + ir.pattern;
                SecurityFinding sf;
                sf.id = "ign_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                sf.local_path = df.local_path;
                sf.repo_path = df.repo_path;
                sf.category = FindingCategory::UnnecessaryFile;
                sf.severity = Severity::Low;
                sf.confidence = "high";
                sf.rule_name = "Permanent Ignore Rule";
                sf.description = "Matched user ignore rule: " + ir.pattern;
                sf.suggested_action = "exclude";
                populate_finding_metadata(sf, "User ignore rule");
                report.findings.push_back(std::move(sf));
                break;
            }
        }

        if (!matched_ignore) {
            auto info = classify_file_purpose(df.repo_path, df.extension, disc.inferred_project_type);
            meta.purpose = info.purpose;
            meta.build_kind = info.build_kind;
            meta.purpose_reason = info.reason;
            if (info.purpose == FilePurpose::DevelopmentOnly || info.purpose == FilePurpose::BuildArtifact || info.purpose == FilePurpose::Temporary) {
                bool is_build = (info.purpose == FilePurpose::BuildArtifact ||
                                 info.build_kind == BuildArtifactKind::BuildLog ||
                                 info.build_kind == BuildArtifactKind::DebugSymbol ||
                                 info.build_kind == BuildArtifactKind::CompilerIntermediate);
                SecurityFinding sf;
                sf.id = "unn_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                sf.local_path = df.local_path;
                sf.repo_path = df.repo_path;
                sf.category = is_build ? FindingCategory::BuildArtifact : FindingCategory::UnnecessaryFile;
                sf.severity = (info.purpose == FilePurpose::Temporary) ? Severity::Low : Severity::Info;
                sf.confidence = "high";
                sf.rule_name = (info.build_kind == BuildArtifactKind::BuildLog) ? "Build Log" :
                               (info.build_kind == BuildArtifactKind::DebugSymbol) ? "Debug Symbol" :
                               (info.build_kind == BuildArtifactKind::CompilerIntermediate) ? "Compiler Intermediate" :
                               (info.build_kind == BuildArtifactKind::Installer) ? "Application Installer" :
                               (info.build_kind == BuildArtifactKind::DistributableBinary) ? "Distributable Binary" :
                               (info.purpose == FilePurpose::Temporary) ? "Temporary / OS Artifact" : "Dependency / IDE Directory";
                sf.description = info.reason;
                sf.suggested_action = (info.build_kind == BuildArtifactKind::DistributableBinary || info.build_kind == BuildArtifactKind::Installer) ? "review" : "exclude";
                populate_finding_metadata(sf, "Project-aware artifact classification");
                report.findings.push_back(std::move(sf));
            }
        }

        if (df.size_bytes > 0 && df.size_bytes <= 25ULL * 1024ULL * 1024ULL) {
            if (auto h = crypto::sha256_file_hex(path_utils::utf8_to_wide(df.local_path))) {
                meta.sha256 = *h;
                if (auto it = hash_to_first_path.find(*h); it != hash_to_first_path.end()) {
                    meta.duplicate_of = it->second;
                } else {
                    hash_to_first_path[*h] = df.repo_path;
                }
            }
        }

        if (df.size_bytes > 100ULL * 1024ULL * 1024ULL) {
            SecurityFinding sf;
            sf.id = "big_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
            sf.local_path = df.local_path;
            sf.repo_path = df.repo_path;
            sf.category = FindingCategory::Oversized;
            sf.severity = Severity::High;
            sf.confidence = "high";
            sf.rule_name = "Exceeds GitHub 100 MB Limit";
            sf.description = "File size (" + path_utils::format_bytes(df.size_bytes) +
                             ") exceeds GitHub's 100 MB limit for regular Git objects. Use Git LFS or exclude.";
            sf.suggested_action = "use_lfs";
            populate_finding_metadata(sf, "GitHub object size limit check");
            report.findings.push_back(std::move(sf));
        } else if (df.size_bytes > 50ULL * 1024ULL * 1024ULL) {
            SecurityFinding sf;
            sf.id = "wrn_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
            sf.local_path = df.local_path;
            sf.repo_path = df.repo_path;
            sf.category = FindingCategory::Oversized;
            sf.severity = Severity::Medium;
            sf.confidence = "high";
            sf.rule_name = "Large File (>50 MB)";
            sf.description = "GitHub warns on files larger than 50 MB (" + path_utils::format_bytes(df.size_bytes) + ").";
            sf.suggested_action = "use_lfs";
            populate_finding_metadata(sf, "GitHub object size limit check");
            report.findings.push_back(std::move(sf));
        }

        std::vector<uint8_t> sample;
        if (df.size_bytes > 0) {
            size_t to_read = static_cast<size_t>(std::min<uint64_t>(df.size_bytes, df.is_binary ? 65536ULL : max_text_scan_bytes));
            std::ifstream ifs(path_utils::utf8_to_wide(df.local_path), std::ios::binary);
            if (ifs) {
                sample.resize(to_read);
                ifs.read(reinterpret_cast<char*>(sample.data()), static_cast<std::streamsize>(to_read));
                sample.resize(static_cast<size_t>(ifs.gcount()));
            } else {
                report.scan_errors.push_back("Could not read file: " + df.repo_path);
            }
        }

        bool is_cert_private_key = false;
        if (auto cf = CertFilter::inspect_file(df.local_path, df.repo_path, sample, df.size_bytes)) {
            cf->decision = CertFilter::evaluate_decision(*cf, cert_mode, cert_overrides);
            is_cert_private_key = cf->contains_private_key;
            if (cf->contains_private_key) {
                meta.purpose = FilePurpose::Sensitive;
                meta.purpose_reason = cf->reason;
            }
            report.cert_findings.push_back(std::move(*cf));
        }

        if (df.is_binary && !df.is_archive) {
            if (!df.extension.empty()) unsup_set.insert(df.extension);
            if (PeInspector::is_pe_extension(df.extension)) {
                PeInfo pe = PeInspector::inspect_file(df.local_path);
                meta.pe_info = pe;
                if (pe.is_pe) {
                    meta.is_executable = true;
                    nlohmann::json pe_json = PeInspector::to_json(pe);
                    if (pe.pdb_leaks_local_path) {
                        SecurityFinding pf;
                        pf.id = "pe_pdb_" + crypto::sha256_hex(df.repo_path + pe.pdb_path).substr(0, 10);
                        pf.local_path = df.local_path;
                        pf.repo_path = df.repo_path;
                        pf.category = FindingCategory::Privacy;
                        pf.severity = Severity::High;
                        pf.confidence = "high";
                        pf.rule_name = "PE Binary Leaks Local PDB Path";
                        pf.description = "Embedded CodeView debug record exposes a local filesystem path: " + pe.pdb_path;
                        pf.redacted_snippet = pe.pdb_path;
                        pf.suggested_action = "exclude";
                        pf.pe_metadata = pe_json;
                        populate_finding_metadata(pf, "Static PE CodeView RSDS debug inspection",
                                                  "Debug directory contains a local user directory path.");
                        report.findings.push_back(std::move(pf));
                    }
                    SecurityFinding sf;
                    sf.id = "pe_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                    sf.local_path = df.local_path;
                    sf.repo_path = df.repo_path;
                    sf.category = FindingCategory::Binary;
                    sf.severity = Severity::Medium;
                    sf.confidence = "high";
                    sf.rule_name = "PE Binary (" + pe.machine_arch + " · " + pe.subsystem_name + ")";
                    std::string desc = "Compiled PE image: " + pe.machine_arch + ", subsystem " + pe.subsystem_name +
                                       ", Authenticode " + std::string(pe.has_authenticode ? "present" : "missing") + ".";
                    if (!pe.pdb_path.empty()) desc += " Embedded PDB: " + pe.pdb_path;
                    sf.description = desc;
                    sf.redacted_snippet = pe.pdb_path;
                    sf.suggested_action = "review";
                    sf.pe_metadata = pe_json;
                    populate_finding_metadata(sf, "Static PE32/PE32+ header & directory inspection",
                                              "Binary cannot be text-scanned; PE headers and debug metadata were inspected statically.");
                    report.findings.push_back(std::move(sf));
                } else {
                    SecurityFinding sf;
                    sf.id = "bin_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                    sf.local_path = df.local_path;
                    sf.repo_path = df.repo_path;
                    sf.category = FindingCategory::Binary;
                    sf.severity = Severity::Medium;
                    sf.confidence = "high";
                    sf.rule_name = "Executable Binary (Limited Inspection)";
                    sf.description = "Executable or native binary detected; PE header could not be parsed (" + pe.parse_error + ").";
                    sf.suggested_action = "review";
                    populate_finding_metadata(sf, "Binary magic header & limitation notice");
                    report.findings.push_back(std::move(sf));
                }
            } else {
                SecurityFinding sf;
                sf.id = "bin_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                sf.local_path = df.local_path;
                sf.repo_path = df.repo_path;
                sf.category = FindingCategory::Binary;
                sf.severity = df.is_executable ? Severity::Medium : Severity::Info;
                sf.confidence = "high";
                sf.rule_name = df.is_executable ? "Executable Binary (Limited Inspection)" : "Binary File (Limited Inspection)";
                sf.description = df.is_executable
                    ? "Executable or native binary detected; deep content scanning is limited to header and metadata checks."
                    : "Binary content cannot be fully text-scanned for embedded credentials.";
                sf.suggested_action = "review";
                populate_finding_metadata(sf, "Binary magic header & limitation notice");
                report.findings.push_back(std::move(sf));
            }
        }

        if (df.is_archive) {
            inspect_zip_archive(meta, report.findings, report);
        }

        std::string text_str;
        if (!df.is_binary && !sample.empty() && !is_cert_private_key) {
            text_str.assign(reinterpret_cast<const char*>(sample.data()), sample.size());
        }
        check_sensitive_filename(meta, text_str, report.findings);
        if (!text_str.empty()) {
            scan_text_content(meta, text_str, custom_rules, is_cert_private_key, report.findings);
        }

        report.files.push_back(std::move(meta));
    }

    for (const auto& u : report.unsupported_types) unsup_set.insert(u);
    report.unsupported_types.assign(unsup_set.begin(), unsup_set.end());

    report.cert_summary = CertFilter::summarize(report.cert_findings);

    for (const auto& f : report.findings) {
        if (f.suggested_action == "review" || f.severity == Severity::Critical || f.severity == Severity::High) {
            review_files.insert(f.repo_path);
        }
        switch (f.severity) {
            case Severity::Critical: report.critical_count++; break;
            case Severity::High: report.high_count++; break;
            case Severity::Medium: report.medium_count++; break;
            case Severity::Low: report.low_count++; break;
            case Severity::Info: report.info_count++; break;
        }
    }
    report.files_requiring_review = static_cast<int>(review_files.size());
    size_t total_count = report.files.size();
    report.coverage_percent = total_count > 0
        ? (static_cast<double>(report.files_inspected) / static_cast<double>(total_count)) * 100.0
        : 100.0;
    compute_security_score(report.critical_count, report.high_count, report.medium_count,
                           report.low_count, report.cert_summary.detected_private_key_files,
                           report.security_score, report.security_grade);
    report.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t_start).count();
    return report;
}

void SecurityScanner::compute_security_score(int criticals, int highs, int mediums, int lows, int private_key_certs,
                                             int& out_score, std::string& out_grade) {
    int score = 100 - (criticals * 25) - (highs * 12) - (mediums * 5) - (lows * 1) - (private_key_certs * 20);
    out_score = std::clamp(score, 0, 100);
    if (out_score >= 90) out_grade = "A";
    else if (out_score >= 75) out_grade = "B";
    else if (out_score >= 60) out_grade = "C";
    else if (out_score >= 40) out_grade = "D";
    else out_grade = "F";
}

ScanReport SecurityScanner::scan_paths(
    const std::vector<SourceMapping>& mappings,
    const std::vector<core::CustomSecretRule>& custom_rules,
    const std::vector<core::IgnoreRule>& ignore_rules,
    CertFilterMode cert_mode,
    const std::unordered_map<std::string, CertDecision>& cert_overrides) {

    auto disc = FsScanner::discover(mappings);
    return scan_discovery(disc, custom_rules, ignore_rules, cert_mode, cert_overrides);
}

nlohmann::json SecurityScanner::finding_to_json(const SecurityFinding& f) {
    return {
        {"id", f.id},
        {"local_path", f.local_path},
        {"repo_path", f.repo_path},
        {"file_name", f.file_name.empty() ? basename_of(f.repo_path) : f.file_name},
        {"category", category_to_string(f.category)},
        {"severity", severity_to_string(f.severity)},
        {"confidence", f.confidence},
        {"confidence_label", f.confidence_label},
        {"detection_method", f.detection_method},
        {"rule_name", f.rule_name},
        {"description", f.description},
        {"classification_reason", f.classification_reason},
        {"recommended_action_text", f.recommended_action_text},
        {"upload_status", f.upload_status},
        {"line", f.line},
        {"column", f.column},
        {"redacted_snippet", f.redacted_snippet},
        {"suggested_action", f.suggested_action},
        {"suggested_placeholder", f.suggested_placeholder},
        {"pe_metadata", f.pe_metadata.is_object() ? f.pe_metadata : nlohmann::json(nullptr)}
    };
}

nlohmann::json SecurityScanner::report_to_json(const ScanReport& r) {
    nlohmann::json files_arr = nlohmann::json::array();
    for (const auto& fm : r.files) {
        files_arr.push_back({
            {"local_path", fm.local_path},
            {"repo_path", fm.repo_path},
            {"extension", fm.extension},
            {"size_bytes", fm.size_bytes},
            {"is_binary", fm.is_binary},
            {"is_executable", fm.is_executable},
            {"is_archive", fm.is_archive},
            {"is_broken_symlink", fm.is_broken_symlink},
            {"purpose", purpose_to_string(fm.purpose)},
            {"build_kind", build_kind_to_string(fm.build_kind)},
            {"purpose_reason", fm.purpose_reason},
            {"sha256", fm.sha256},
            {"duplicate_of", fm.duplicate_of},
            {"pe_info", fm.pe_info.is_pe ? PeInspector::to_json(fm.pe_info) : nlohmann::json(nullptr)}
        });
    }
    nlohmann::json find_arr = nlohmann::json::array();
    for (const auto& f : r.findings) find_arr.push_back(finding_to_json(f));

    nlohmann::json cert_arr = nlohmann::json::array();
    for (const auto& cf : r.cert_findings) cert_arr.push_back(CertFilter::finding_to_json(cf));

    return {
        {"files", files_arr},
        {"findings", find_arr},
        {"cert_findings", cert_arr},
        {"cert_summary", CertFilter::summary_to_json(r.cert_summary)},
        {"warnings", r.warnings},
        {"unsupported_types", r.unsupported_types},
        {"scan_errors", r.scan_errors},
        {"inferred_project_type", r.inferred_project_type},
        {"total_size_bytes", r.total_size_bytes},
        {"inside_git_repo", r.inside_git_repo},
        {"security_score", r.security_score},
        {"security_grade", r.security_grade},
        {"telemetry", {
            {"duration_ms", r.duration_ms},
            {"files_inspected", r.files_inspected},
            {"files_skipped", r.files_skipped},
            {"files_requiring_review", r.files_requiring_review},
            {"coverage_percent", r.coverage_percent}
        }},
        {"counts", {
            {"total_files", r.files.size()},
            {"critical", r.critical_count},
            {"high", r.high_count},
            {"medium", r.medium_count},
            {"low", r.low_count},
            {"info", r.info_count},
            {"cert_files", r.cert_findings.size()}
        }}
    };
}

}
