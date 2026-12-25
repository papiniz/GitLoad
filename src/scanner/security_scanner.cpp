#include "scanner/security_scanner.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"

#include <miniz.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <regex>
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
};

static const std::vector<BuiltinRule>& builtin_secret_rules() {
    static const std::vector<BuiltinRule> kRules = {
        {"GitHub Classic PAT", R"(ghp_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub personal access token detected."},
        {"GitHub Fine-Grained PAT", R"(github_pat_[A-Za-z0-9_]{30,})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub fine-grained access token detected."},
        {"GitHub OAuth Token", R"(gho_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub OAuth token detected."},
        {"GitHub App/Refresh Token", R"(gh[usr]_[A-Za-z0-9]{36})", Severity::Critical, "high", "YOUR_GITHUB_TOKEN_HERE", "GitHub server/user/refresh token detected."},
        {"GitLab PAT", R"(glpat-[A-Za-z0-9_\-]{20,})", Severity::Critical, "high", "YOUR_GITLAB_TOKEN_HERE", "GitLab personal access token detected."},
        {"Bitbucket App Password", R"(ATBB[A-Za-z0-9_\-]{24,})", Severity::Critical, "high", "YOUR_BITBUCKET_TOKEN_HERE", "Bitbucket credential detected."},
        {"Discord Bot Token", R"([MN][A-Za-z\d]{23,27}\.[A-Za-z\d\-_]{6}\.[A-Za-z\d\-_]{27,})", Severity::Critical, "high", "YOUR_DISCORD_BOT_TOKEN_HERE", "Discord bot token detected."},
        {"Discord Webhook URL", R"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+)", Severity::High, "high", "YOUR_DISCORD_WEBHOOK_URL_HERE", "Discord webhook URL detected."},
        {"Slack Token", R"(xox[baprs]-[0-9A-Za-z\-]{10,})", Severity::Critical, "high", "YOUR_SLACK_TOKEN_HERE", "Slack API token detected."},
        {"Slack Webhook URL", R"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)", Severity::High, "high", "YOUR_SLACK_WEBHOOK_URL_HERE", "Slack webhook URL detected."},
        {"Telegram Bot Token", R"(\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b)", Severity::Critical, "high", "YOUR_TELEGRAM_BOT_TOKEN_HERE", "Telegram bot token detected."},
        {"AWS Access Key ID", R"(\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b)", Severity::Critical, "high", "YOUR_AWS_ACCESS_KEY_ID_HERE", "AWS access key ID detected."},
        {"AWS Secret Access Key", R"(aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?)", Severity::Critical, "high", "YOUR_AWS_SECRET_KEY_HERE", "AWS secret access key detected."},
        {"Google Cloud / Firebase API Key", R"(AIza[0-9A-Za-z_\-]{35})", Severity::High, "high", "YOUR_GOOGLE_API_KEY_HERE", "Google Cloud / Firebase API key detected."},
        {"Azure Storage Account Key", R"(AccountKey=([A-Za-z0-9+/=]{60,}))", Severity::Critical, "high", "YOUR_AZURE_STORAGE_KEY_HERE", "Azure storage account key detected."},
        {"OpenAI API Key", R"(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})", Severity::Critical, "high", "YOUR_OPENAI_API_KEY_HERE", "OpenAI API key detected."},
        {"Anthropic API Key", R"(sk-ant-[A-Za-z0-9_\-]{24,})", Severity::Critical, "high", "YOUR_ANTHROPIC_API_KEY_HERE", "Anthropic API key detected."},
        {"Stripe Live Secret Key", R"(sk_live_[0-9a-zA-Z]{24,})", Severity::Critical, "high", "YOUR_STRIPE_SECRET_KEY_HERE", "Stripe live secret key detected."},
        {"Stripe Restricted Key", R"(rk_live_[0-9a-zA-Z]{24,})", Severity::Critical, "high", "YOUR_STRIPE_SECRET_KEY_HERE", "Stripe live restricted key detected."},
        {"Stripe Webhook Secret", R"(whsec_[0-9a-zA-Z]{24,})", Severity::High, "high", "YOUR_WEBHOOK_SECRET_HERE", "Stripe webhook signing secret detected."},
        {"SendGrid API Key", R"(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", Severity::Critical, "high", "YOUR_SENDGRID_API_KEY_HERE", "SendGrid API key detected."},
        {"Twilio API Key", R"(\bSK[0-9a-fA-F]{32}\b)", Severity::High, "medium", "YOUR_TWILIO_API_KEY_HERE", "Twilio API key detected."},
        {"Database Connection String", R"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql|amqp)://[^:\s/]+:[^@\s]+@[^\s'"`]+)", Severity::Critical, "high", "YOUR_DATABASE_URL_HERE", "Database/service URL with embedded credentials detected."},
        {"Private Service URL Credentials", R"(https?://[^:\s/]+:[^@\s]{4,}@(?!example\.com|localhost|127\.0\.0\.1)[^\s'"`/]+)", Severity::High, "medium", "https://USER:PASSWORD@HOST", "URL with embedded basic authentication credentials."},
        {"SSH/RSA/EC Private Key Header", R"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)", Severity::Critical, "high", "[PRIVATE_KEY_REMOVED]", "Private key material detected inside file."},
        {"PGP Private Key Header", R"(-----BEGIN PGP PRIVATE KEY BLOCK-----)", Severity::Critical, "high", "[PGP_PRIVATE_KEY_REMOVED]", "PGP private key block detected."},
        {"Bearer Authorization Token", R"(\bBearer\s+[A-Za-z0-9\-._~+/]{24,}=*)", Severity::High, "medium", "Bearer YOUR_TOKEN_HERE", "Hardcoded Bearer token detected."},
        {"Basic Auth Header", R"(\bAuthorization\s*[:=]\s*['"]?Basic\s+[A-Za-z0-9+/=]{12,})", Severity::High, "high", "Authorization: Basic YOUR_CREDENTIALS", "Hardcoded Basic authentication header detected."},
        {"Cookie Session Header", R"(\bCookie\s*[:=]\s*['"]?[^'";\r\n]*(?:session|sid|token|auth)[^=\r\n]*=[^;\s'"]{12,})", Severity::High, "medium", "Cookie: YOUR_SESSION_COOKIE", "Authentication cookie value detected."},
        {"SMTP Password", R"(\b(?:smtp_password|smtp_pass|mail_password)\s*[:=]\s*['"]([^'"]{4,})['"])", Severity::High, "high", "YOUR_SMTP_PASSWORD_HERE", "Hardcoded SMTP password detected."},
        {"FTP Credentials", R"(\b(?:ftp_password|ftp_pass)\s*[:=]\s*['"]([^'"]{4,})['"])", Severity::High, "high", "YOUR_FTP_PASSWORD_HERE", "Hardcoded FTP password detected."},
        {"JWT Signing Secret", R"(\b(?:jwt_secret|jwt_signing_key|session_secret|signing_secret)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "high", "YOUR_JWT_SECRET_HERE", "JWT/session signing secret detected."},
        {"Encryption / Master Key", R"(\b(?:master_key|encryption_key|app_secret|client_secret)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "high", "YOUR_SECRET_KEY_HERE", "Encryption or client secret detected."},
        {"Hardcoded Password Assignment", R"(\b(?:password|passwd|db_password|db_pass|secret_key|api_key|api_secret|access_token)\s*[:=]\s*['"]([^'"]{8,})['"])", Severity::High, "medium", "YOUR_API_KEY_HERE", "Hardcoded password or API key assignment detected."},
        {"Firebase Service Account Key", R"("type"\s*:\s*"service_account"[\s\S]{0,400}"private_key")", Severity::Critical, "high", "[SERVICE_ACCOUNT_REMOVED]", "Cloud service account JSON containing private key."},
        {"Generic JWT Token", R"(\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b)", Severity::Medium, "medium", "YOUR_JWT_TOKEN_HERE", "Hardcoded JWT token detected."}
    };
    return kRules;
}

std::string SecurityScanner::category_to_string(FindingCategory c) {
    switch (c) {
        case FindingCategory::Secret: return "secret";
        case FindingCategory::SensitiveFile: return "sensitive_file";
        case FindingCategory::Privacy: return "privacy";
        case FindingCategory::UnnecessaryFile: return "unnecessary_file";
        case FindingCategory::Archive: return "archive";
        case FindingCategory::Binary: return "binary";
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
        bool all_hex = std::all_of(v.begin(), v.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        });
        if (all_hex) return true;
    }
    return false;
}

static bool matches_ignore_rule(const std::string& repo_path, const core::IgnoreRule& rule) {
    std::string p = path_utils::to_lower_ascii(repo_path);
    std::string pat = path_utils::to_lower_ascii(rule.pattern);
    if (pat.empty()) return false;
    if (rule.rule_type == "prefix") return p.rfind(pat, 0) == 0;
    if (rule.rule_type == "filename") {
        auto sl = p.find_last_of('/');
        std::string base = (sl == std::string::npos) ? p : p.substr(sl + 1);
        return base == pat;
    }
    if (rule.rule_type == "dir") {
        return p.rfind(pat + "/", 0) == 0 || p.find("/" + pat + "/") != std::string::npos;
    }
    // Simple wildcard glob (* only)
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

static std::pair<FilePurpose, std::string> classify_file_purpose(const std::string& repo_path,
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
    static const std::unordered_set<std::string> kBuildDirs = {"dist", "build", "out", "target"};

    for (size_t i = 0; i + 1 < segs.size(); ++i) {
        if (kDepDirs.count(segs[i])) {
            return {FilePurpose::DevelopmentOnly, "Dependency/cache directory (" + segs[i] + ")."};
        }
        if (kIdeDirs.count(segs[i])) {
            return {FilePurpose::DevelopmentOnly, "IDE configuration directory (" + segs[i] + ") — review before sharing."};
        }
        if (kBuildDirs.count(segs[i])) {
            // Project-aware: do not blindly drop dist/ for static/deployment-only projects
            if (project_type == "general" && segs[i] == "dist") {
                return {FilePurpose::Unknown, "Directory 'dist/' may be intentional deployment output — review manually."};
            }
            return {FilePurpose::BuildArtifact, "Generated build/output directory (" + segs[i] + ")."};
        }
    }

    if (base == "thumbs.db" || base == ".ds_store" || base == "desktop.ini") {
        return {FilePurpose::Temporary, "OS metadata file."};
    }
    if (ext == ".log" || ext == ".tmp" || ext == ".temp" || ext == ".bak" ||
        ext == ".swp" || ext == ".swo" || ext == ".dmp" || ext == ".mdmp" ||
        ext == ".obj" || ext == ".pdb" || ext == ".ilk" || ext == ".pch" ||
        ext == ".pyc" || ext == ".pyo" || (!base.empty() && base.back() == '~')) {
        return {FilePurpose::Temporary, "Temporary, debug log, crash dump, or swap/object artifact."};
    }
    return {FilePurpose::RequiredSource, "Project source/asset file."};
}

static void check_sensitive_filename(const FileScanMeta& meta,
                                     const std::string& content_text,
                                     std::vector<SecurityFinding>& findings) {
    std::string lower = path_utils::to_lower_ascii(meta.repo_path);
    auto sl = lower.find_last_of('/');
    std::string base = (sl == std::string::npos) ? lower : lower.substr(sl + 1);

    auto push = [&](Severity sev, const std::string& rule, const std::string& desc, const std::string& action) {
        SecurityFinding sf;
        sf.id = "sf_" + crypto::sha256_hex(meta.repo_path + rule).substr(0, 12);
        sf.local_path = meta.local_path;
        sf.repo_path = meta.repo_path;
        sf.category = FindingCategory::SensitiveFile;
        sf.severity = sev;
        sf.confidence = "high";
        sf.rule_name = rule;
        sf.description = desc;
        sf.suggested_action = action;
        findings.push_back(std::move(sf));
    };

    if (base == ".env.example" || base == ".env.sample" || base == ".env.template") {
        // Content-aware: harmless template unless real secrets are inside (caught by layer 1)
        return;
    }
    if (base == ".env" || base.rfind(".env.", 0) == 0) {
        push(Severity::Critical, "Environment File",
             "Environment configuration file may contain runtime secrets and API keys.", "exclude");
    } else if (base == ".npmrc" || base == ".pypirc") {
        if (content_text.find("authToken") != std::string::npos ||
            content_text.find("password") != std::string::npos ||
            content_text.find("_auth") != std::string::npos) {
            push(Severity::Critical, "Package Registry Credentials",
                 "Package manager configuration contains authentication credentials.", "exclude");
        } else {
            push(Severity::Medium, "Package Registry Config",
                 "Review package manager configuration before publishing.", "review");
        }
    } else if (base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" || base == "config" && lower.find(".ssh/") != std::string::npos) {
        push(Severity::Critical, "SSH Configuration / Key",
             "SSH private key or configuration file detected.", "exclude");
    } else if (base == "credentials" && lower.find(".aws/") != std::string::npos) {
        push(Severity::Critical, "AWS Credentials File", "AWS credentials file detected.", "exclude");
    } else if (base.find("cookies") != std::string::npos && (meta.extension == ".sqlite" || meta.extension == ".db" || meta.extension == ".json" || meta.extension == ".txt")) {
        push(Severity::High, "Potential Cookie Export", "Possible browser cookie/session export file.", "exclude");
    } else if ((base.find("backup") != std::string::npos || base.find("dump") != std::string::npos) &&
               (meta.extension == ".sql" || meta.extension == ".db" || meta.extension == ".sqlite" || meta.extension == ".bak")) {
        push(Severity::High, "Database Backup/Dump", "Database backup or dump file may contain sensitive data.", "exclude");
    } else if (base == "passwords.csv" || base == "passwords.txt" || base == "secrets.json" || base == "secrets.yaml") {
        push(Severity::Critical, "Credential Export File", "File name indicates exported passwords or secrets.", "exclude");
    }
}

static void scan_text_content(const FileScanMeta& meta,
                              const std::string& content,
                              const std::vector<core::CustomSecretRule>& custom_rules,
                              bool suppress_private_key_duplicate,
                              std::vector<SecurityFinding>& findings) {
    // Compile built-in rules once
    static const std::vector<std::regex> kCompiled = []() {
        std::vector<std::regex> v;
        for (const auto& r : builtin_secret_rules()) {
            std::string n = r.name;
            bool ci = (n.find("AWS Secret") != std::string::npos ||
                       n.find("Azure Storage") != std::string::npos ||
                       n.find("Bearer") != std::string::npos ||
                       n.find("Basic Auth") != std::string::npos ||
                       n.find("Cookie") != std::string::npos ||
                       n.find("SMTP") != std::string::npos ||
                       n.find("FTP") != std::string::npos ||
                       n.find("JWT Signing") != std::string::npos ||
                       n.find("Encryption") != std::string::npos ||
                       n.find("Hardcoded Password") != std::string::npos);
            v.emplace_back(r.pattern, ci ? std::regex::icase : std::regex::ECMAScript);
        }
        return v;
    }();

    // Multi-line check for Firebase service account JSON
    {
        std::smatch m;
        const auto& br = builtin_secret_rules();
        for (size_t ri = 0; ri < br.size(); ++ri) {
            if (std::string(br[ri].name) == "Firebase Service Account Key") {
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
                    findings.push_back(std::move(sf));
                }
            }
        }
    }

    // Compile custom rules
    std::vector<std::pair<const core::CustomSecretRule*, std::regex>> custom_rx;
    for (const auto& cr : custom_rules) {
        if (!cr.enabled || cr.pattern.empty()) continue;
        try {
            custom_rx.emplace_back(&cr, std::regex(cr.pattern));
        } catch (...) {}
    }

    // Line-by-line scan for secrets, high-entropy assignments, and PII
    static const std::regex kEntropyAssign(R"(\b([A-Za-z0-9_]*(?:key|token|secret|pass|auth|cred|salt)[A-Za-z0-9_]*)\s*[:=]\s*['"]?([A-Za-z0-9+/=_\-!@#$%^&*]{20,})['"]?)", std::regex::icase);
    static const std::regex kEmail(R"(\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b)");
    static const std::regex kPrivateIp(R"(\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)");
    static const std::regex kHomePath(R"((?:[A-Za-z]:\\Users\\[^\\\s"'`]+|/home/[A-Za-z0-9._\-]+))");
    static const std::regex kPhone(R"(\+\d{1,3}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{4}\b)");

    std::istringstream iss(content);
    std::string line_str;
    int line_no = 0;
    const auto& br = builtin_secret_rules();
    int pii_email_count = 0, pii_ip_count = 0, pii_home_count = 0;

    while (std::getline(iss, line_str)) {
        ++line_no;
        if (line_str.size() > 8192) continue;
        if (!line_str.empty() && line_str.back() == '\r') line_str.pop_back();

        bool matched_secret_on_line = false;

        for (size_t ri = 0; ri < br.size(); ++ri) {
            if (std::string(br[ri].name) == "Firebase Service Account Key") continue;
            if (suppress_private_key_duplicate &&
                (std::string(br[ri].name).find("Private Key Header") != std::string::npos)) {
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
                // Redact matched secret in snippet
                std::string redacted = line_str;
                redacted.replace(static_cast<size_t>(m.position(0)), static_cast<size_t>(m.length(0)), SecurityScanner::redact_value(m[0].str()));
                sf.redacted_snippet = redacted.size() > 200 ? redacted.substr(0, 200) : redacted;
                sf.suggested_action = "replace_secret";
                sf.suggested_placeholder = br[ri].placeholder;
                sf.raw_match_sha256 = crypto::sha256_hex(matched_val);
                findings.push_back(std::move(sf));
                matched_secret_on_line = true;
                break;
            }
        }

        // Custom SQLite rules
        if (!matched_secret_on_line) {
            for (const auto& [cr, rx] : custom_rx) {
                std::smatch m;
                if (std::regex_search(line_str, m, rx)) {
                    SecurityFinding sf;
                    sf.id = "cust_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no) + ":" + cr->name).substr(0, 12);
                    sf.local_path = meta.local_path;
                    sf.repo_path = meta.repo_path;
                    sf.category = FindingCategory::Secret;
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
                    findings.push_back(std::move(sf));
                    matched_secret_on_line = true;
                    break;
                }
            }
        }

        // Entropy check for unknown credentials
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
                        findings.push_back(std::move(sf));
                    }
                }
            }
        }

        // Context-calibrated PII / Privacy checks (capped per file to avoid spam)
        std::smatch pm;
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
                findings.push_back(std::move(sf));
            }
        }
        if (pii_ip_count < 3 && std::regex_search(line_str, pm, kPrivateIp)) {
            ++pii_ip_count;
            SecurityFinding sf;
            sf.id = "pii_ip_" + crypto::sha256_hex(meta.repo_path + ":" + std::to_string(line_no)).substr(0, 10);
            sf.local_path = meta.local_path;
            sf.repo_path = meta.repo_path;
            sf.category = FindingCategory::Privacy;
            sf.severity = Severity::Info;
            sf.confidence = "medium";
            sf.rule_name = "Private IP Address";
            sf.description = "Internal RFC1918 IP address detected (" + pm[0].str() + ").";
            sf.line = line_no;
            sf.redacted_snippet = pm[0].str();
            sf.suggested_action = "review";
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
            findings.push_back(std::move(sf));
        }
    }
}

// Safe in-memory ZIP inspection (never extracts to filesystem!)
static void inspect_zip_archive(const FileScanMeta& meta, std::vector<SecurityFinding>& findings) {
    if (meta.extension != ".zip" && meta.extension != ".jar" && meta.extension != ".whl" && meta.extension != ".nupkg") {
        return;
    }
    if (meta.size_bytes > 50ULL * 1024ULL * 1024ULL) {
        SecurityFinding sf;
        sf.id = "arc_sz_" + crypto::sha256_hex(meta.repo_path).substr(0, 10);
        sf.local_path = meta.local_path;
        sf.repo_path = meta.repo_path;
        sf.category = FindingCategory::Archive;
        sf.severity = Severity::Info;
        sf.confidence = "high";
        sf.rule_name = "Large Archive Skipped";
        sf.description = "Archive exceeds 50 MB inspection cap; entries were not inspected.";
        sf.suggested_action = "review";
        findings.push_back(std::move(sf));
        return;
    }

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, meta.local_path.c_str(), 0)) {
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
                // Quick secret signature check inside entry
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

    ScanReport report;
    report.warnings = disc.warnings;
    report.inferred_project_type = disc.inferred_project_type;
    report.total_size_bytes = disc.total_size_bytes;
    report.inside_git_repo = disc.inside_git_repo;

    std::unordered_map<std::string, std::string> hash_to_first_path;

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
            report.findings.push_back(std::move(sf));
            meta.purpose = FilePurpose::Temporary;
            meta.purpose_reason = "Broken symlink.";
            report.files.push_back(std::move(meta));
            continue;
        }

        // Ignore rule match
        bool matched_ignore = false;
        for (const auto& ir : ignore_rules) {
            if (matches_ignore_rule(df.repo_path, ir)) {
                matched_ignore = true;
                meta.purpose = FilePurpose::DevelopmentOnly;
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
                report.findings.push_back(std::move(sf));
                break;
            }
        }

        if (!matched_ignore) {
            auto [p, reason] = classify_file_purpose(df.repo_path, df.extension, disc.inferred_project_type);
            meta.purpose = p;
            meta.purpose_reason = reason;
            if (p == FilePurpose::DevelopmentOnly || p == FilePurpose::BuildArtifact || p == FilePurpose::Temporary) {
                SecurityFinding sf;
                sf.id = "unn_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
                sf.local_path = df.local_path;
                sf.repo_path = df.repo_path;
                sf.category = FindingCategory::UnnecessaryFile;
                sf.severity = (p == FilePurpose::Temporary) ? Severity::Low : Severity::Info;
                sf.confidence = "high";
                sf.rule_name = (p == FilePurpose::Temporary) ? "Temporary / Log Artifact" :
                               (p == FilePurpose::BuildArtifact) ? "Build Artifact" : "Dependency / IDE Directory";
                sf.description = reason;
                sf.suggested_action = "exclude";
                report.findings.push_back(std::move(sf));
            }
        }

        // Duplicate detection for reasonably sized files (<= 25 MB)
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

        // Oversized file detection (GitHub real limits: 50MB warning, 100MB hard limit without LFS)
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
            report.findings.push_back(std::move(sf));
        }

        // Read sample for certificate/content inspection
        std::vector<uint8_t> sample;
        if (df.size_bytes > 0) {
            size_t to_read = static_cast<size_t>(std::min<uint64_t>(df.size_bytes, df.is_binary ? 65536ULL : max_text_scan_bytes));
            std::ifstream ifs(path_utils::utf8_to_wide(df.local_path), std::ios::binary);
            if (ifs) {
                sample.resize(to_read);
                ifs.read(reinterpret_cast<char*>(sample.data()), static_cast<std::streamsize>(to_read));
                sample.resize(static_cast<size_t>(ifs.gcount()));
            }
        }

        // Dedicated OPTIONAL Certificate & Signing File detection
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

        // Check executable/binary
        if (df.is_executable && meta.purpose != FilePurpose::BuildArtifact) {
            SecurityFinding sf;
            sf.id = "bin_" + crypto::sha256_hex(df.repo_path).substr(0, 10);
            sf.local_path = df.local_path;
            sf.repo_path = df.repo_path;
            sf.category = FindingCategory::Binary;
            sf.severity = Severity::Medium;
            sf.confidence = "high";
            sf.rule_name = "Executable Binary";
            sf.description = "Executable or native binary detected — verify it belongs in source control.";
            sf.suggested_action = "review";
            report.findings.push_back(std::move(sf));
        }

        // Archive inspection (non-extracting, in-memory)
        if (df.is_archive) {
            inspect_zip_archive(meta, report.findings);
        }

        // Text-based sensitive file, secret, entropy & privacy inspection
        // Skip re-scanning raw text of private key cert files so key material is never leaked into snippets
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

    report.cert_summary = CertFilter::summarize(report.cert_findings);

    for (const auto& f : report.findings) {
        switch (f.severity) {
            case Severity::Critical: report.critical_count++; break;
            case Severity::High: report.high_count++; break;
            case Severity::Medium: report.medium_count++; break;
            case Severity::Low: report.low_count++; break;
            case Severity::Info: report.info_count++; break;
        }
    }
    return report;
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
        {"category", category_to_string(f.category)},
        {"severity", severity_to_string(f.severity)},
        {"confidence", f.confidence},
        {"rule_name", f.rule_name},
        {"description", f.description},
        {"line", f.line},
        {"column", f.column},
        {"redacted_snippet", f.redacted_snippet},
        {"suggested_action", f.suggested_action},
        {"suggested_placeholder", f.suggested_placeholder}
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
            {"purpose_reason", fm.purpose_reason},
            {"sha256", fm.sha256},
            {"duplicate_of", fm.duplicate_of}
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
        {"inferred_project_type", r.inferred_project_type},
        {"total_size_bytes", r.total_size_bytes},
        {"inside_git_repo", r.inside_git_repo},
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

} // namespace gitload::scanner
