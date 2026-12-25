#pragma once

#include "core/database.h"
#include "scanner/cert_filter.h"
#include "scanner/fs_scanner.h"
#include "scanner/pe_inspector.h"

#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>
#include <vector>

namespace gitload::scanner {

enum class FindingCategory {
    Secret,
    SensitiveFile,
    Privacy,
    NetworkInfra,
    DangerousConfig,
    BuildArtifact,
    UnnecessaryFile,
    Archive,
    Binary,
    CustomRule,
    Symlink,
    Oversized
};

enum class Severity {
    Critical,
    High,
    Medium,
    Low,
    Info
};

enum class FilePurpose {
    RequiredSource,
    RequiredRuntime,
    BuildArtifact,
    Temporary,
    DevelopmentOnly,
    Sensitive,
    UnnecessaryDuplicate,
    Unknown
};

enum class BuildArtifactKind {
    None,
    DistributableBinary,
    Installer,
    RuntimeDependency,
    BuildLog,
    DebugSymbol,
    CompilerIntermediate,
    TempFile,
    BuildCache
};

struct SecurityFinding {
    std::string id;
    std::string local_path;
    std::string repo_path;
    std::string file_name;
    FindingCategory category = FindingCategory::Secret;
    Severity severity = Severity::Medium;
    std::string confidence;
    std::string confidence_label;
    std::string detection_method;
    std::string rule_name;
    std::string description;
    std::string classification_reason;
    std::string recommended_action_text;
    std::string upload_status = "pending";
    int line = 0;
    int column = 0;
    std::string redacted_snippet;
    std::string suggested_action;
    std::string suggested_placeholder;
    std::string raw_match_sha256;
    nlohmann::json pe_metadata;
};

struct FileScanMeta {
    std::string local_path;
    std::string repo_path;
    std::string extension;
    uint64_t size_bytes = 0;
    bool is_binary = false;
    bool is_executable = false;
    bool is_archive = false;
    bool is_broken_symlink = false;
    FilePurpose purpose = FilePurpose::RequiredSource;
    BuildArtifactKind build_kind = BuildArtifactKind::None;
    std::string purpose_reason;
    std::string sha256;
    std::string duplicate_of;
    PeInfo pe_info;
};

struct ScanReport {
    std::vector<FileScanMeta> files;
    std::vector<SecurityFinding> findings;
    std::vector<CertFinding> cert_findings;
    CertSummary cert_summary;
    std::vector<std::string> warnings;
    std::vector<std::string> temp_extract_dirs;
    std::vector<std::string> unsupported_types;
    std::vector<std::string> scan_errors;
    std::string inferred_project_type;
    uint64_t total_size_bytes = 0;
    bool inside_git_repo = false;
    int64_t duration_ms = 0;
    int files_inspected = 0;
    int files_skipped = 0;
    int files_requiring_review = 0;
    double coverage_percent = 100.0;
    int critical_count = 0;
    int high_count = 0;
    int medium_count = 0;
    int low_count = 0;
    int info_count = 0;
    int security_score = 100;
    std::string security_grade = "A";
};

class SecurityScanner {
public:
    static std::string category_to_string(FindingCategory c);
    static std::string severity_to_string(Severity s);
    static std::string purpose_to_string(FilePurpose p);
    static std::string build_kind_to_string(BuildArtifactKind k);
    static void compute_security_score(int criticals, int highs, int mediums, int lows, int private_key_certs,
                                       int& out_score, std::string& out_grade);

    static ScanReport scan_discovery(
        const DiscoveryResult& disc,
        const std::vector<core::CustomSecretRule>& custom_rules = {},
        const std::vector<core::IgnoreRule>& ignore_rules = {},
        CertFilterMode cert_mode = CertFilterMode::ManualReview,
        const std::unordered_map<std::string, CertDecision>& cert_overrides = {},
        uint64_t max_text_scan_bytes = 4ULL * 1024ULL * 1024ULL);

    static ScanReport scan_paths(
        const std::vector<SourceMapping>& mappings,
        const std::vector<core::CustomSecretRule>& custom_rules = {},
        const std::vector<core::IgnoreRule>& ignore_rules = {},
        CertFilterMode cert_mode = CertFilterMode::ManualReview,
        const std::unordered_map<std::string, CertDecision>& cert_overrides = {});

    static std::string redact_value(const std::string& val);
    static nlohmann::json finding_to_json(const SecurityFinding& f);
    static nlohmann::json report_to_json(const ScanReport& r);
};

}
