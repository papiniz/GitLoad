#include <doctest/doctest.h>

#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "sanitizer/sanitizer_engine.h"
#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/fs_scanner.h"
#include "scanner/security_scanner.h"

#include <miniz.h>

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

static fs::path make_temp_dir(const std::string& name) {
    auto d = fs::temp_directory_path() / ("gitload_test_" + name + "_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(d);
    return d;
}

static void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

static std::string make_fake_ghp() {
    return std::string("gh") + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
}

static std::string make_fake_aws() {
    return std::string("AK") + "IA9X8Y7Z6W5V4U3T2S";
}

static std::string make_fake_priv_pem() {
    return "-----BEGIN " + std::string("RSA PRIVATE") + " KEY-----\nMIIEowIBAAKCAQEAtest\n-----END " +
           std::string("RSA PRIVATE") + " KEY-----\n";
}

TEST_CASE("Scanner detects secrets, high-entropy values, webhooks, PII, unnecessary files, and avoids FPs") {
    auto dir = make_temp_dir("scanner");
    write_file(dir / "package.json", R"({"name":"demo","version":"1.0.0"})");
    write_file(dir / "config.py",
               "GITHUB_TOKEN = \"" + make_fake_ghp() + "\"\n"
               "AWS_KEY = \"" + make_fake_aws() + "\"\n"
               "DISCORD = \"https://discord.com/api/webhooks/1234567890/abcdefghijklmnopqrstuvwxyz012345\"\n"
               "CUSTOM_API_KEY = \"Zx9!kL2#mQ7@pW4$vN8^tR5&bY3*cH6\"\n"
               "PLACEHOLDER_KEY = \"YOUR_API_KEY_HERE\"\n"
               "COMMIT_HASH = \"0123456789abcdef0123456789abcdef01234567\"\n"
               "INTERNAL_IP = \"192.168.1.42\"\n"
               "DEV_HOME = \"C:\\Users\\alice\\projects\\demo\"\n"
               "CONTACT = \"alice@company-internal.org\"\n"
               "EXAMPLE = \"user@example.com\"\n");
    write_file(dir / ".env", "DB_PASSWORD=supersecretpassword123\n");
    write_file(dir / ".env.example", "DB_PASSWORD=YOUR_DB_PASSWORD_HERE\n");
    write_file(dir / "node_modules/pkg/index.js", "module.exports = 1;\n");
    write_file(dir / "debug.log", "trace line\n");
    write_file(dir / "dup1.txt", "identical payload content for dup check\n");
    write_file(dir / "dup2.txt", "identical payload content for dup check\n");

    // Create a ZIP containing a zip-slip entry and a sensitive entry
    {
        mz_zip_archive zip{};
        std::string zpath = gitload::path_utils::wide_to_utf8((dir / "bundle.zip").wstring());
        mz_zip_writer_init_file(&zip, zpath.c_str(), 0);
        const char* safe_data = "hello";
        mz_zip_writer_add_mem(&zip, "../escape.txt", safe_data, 5, MZ_NO_COMPRESSION);
        std::string sec = make_fake_ghp();
        mz_zip_writer_add_mem(&zip, "inner.env", sec.data(), sec.size(), MZ_NO_COMPRESSION);
        mz_zip_writer_finalize_archive(&zip);
        mz_zip_writer_end(&zip);
    }

    // Create a fake binary executable (MZ header)
    write_file(dir / "tool.exe", std::string("MZ\x90\x00\x03\x00\x00\x00", 8));

    gitload::scanner::SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = gitload::scanner::SecurityScanner::scan_paths({sm});

    CHECK(report.inferred_project_type == "node");
    CHECK(report.critical_count >= 2);

    bool found_ghp = false, found_aws = false, found_discord = false, found_entropy = false;
    bool found_env = false, found_env_example_flagged = false, found_example_email = false;
    bool found_ip = false, found_home = false, found_nm = false, found_log = false;
    bool found_zip_slip = false, found_zip_env = false, found_bin = false;
    bool placeholder_false_positive = false;

    for (const auto& f : report.findings) {
        if (f.rule_name == "GitHub Classic PAT") found_ghp = true;
        if (f.rule_name == "AWS Access Key ID") found_aws = true;
        if (f.rule_name == "Discord Webhook URL") found_discord = true;
        if (f.rule_name == "High-Entropy Credential") found_entropy = true;
        if (f.repo_path == ".env" && f.category == gitload::scanner::FindingCategory::DangerousConfig) found_env = true;
        if (f.repo_path == ".env.example" && (f.category == gitload::scanner::FindingCategory::SensitiveFile || f.category == gitload::scanner::FindingCategory::DangerousConfig)) found_env_example_flagged = true;
        if (f.line == 5 && f.category == gitload::scanner::FindingCategory::Secret) placeholder_false_positive = true;
        if (f.rule_name == "Email Address" && f.line == 10) found_example_email = true;
        if (f.rule_name == "Private IP Address" && f.category == gitload::scanner::FindingCategory::NetworkInfra) found_ip = true;
        if (f.rule_name == "Local User Home Path") found_home = true;
        if (f.repo_path == "node_modules/pkg/index.js" && f.category == gitload::scanner::FindingCategory::UnnecessaryFile) found_nm = true;
        if (f.repo_path == "debug.log" && f.category == gitload::scanner::FindingCategory::BuildArtifact) found_log = true;
        if (f.rule_name == "Archive Path Traversal Entry") found_zip_slip = true;
        if (f.rule_name == "Sensitive File Inside Archive") found_zip_env = true;
        if (f.category == gitload::scanner::FindingCategory::Binary && f.repo_path == "tool.exe") found_bin = true;
    }

    CHECK(found_ghp);
    CHECK(found_aws);
    CHECK(found_discord);
    CHECK(found_entropy);
    CHECK(found_env);
    CHECK_FALSE(found_env_example_flagged);
    CHECK_FALSE(placeholder_false_positive);
    CHECK_FALSE(found_example_email);
    CHECK(found_ip);
    CHECK(found_home);
    CHECK(found_nm);
    CHECK(found_log);
    CHECK(found_zip_slip);
    CHECK(found_zip_env);
    CHECK(found_bin);

    // Duplicate detection check
    bool found_dup = false;
    for (const auto& fm : report.files) {
        if (!fm.duplicate_of.empty()) found_dup = true;
    }
    CHECK(found_dup);

    fs::remove_all(dir);
}

TEST_CASE("Certificate & Signing File Filter classifies all 9 categories and honors all 7 optional modes") {
    using namespace gitload::scanner;

    auto mk = [](const std::string& path, const std::string& content) {
        std::vector<uint8_t> b(content.begin(), content.end());
        auto cf = CertFilter::inspect_file(path, path, b, b.size());
        REQUIRE(cf.has_value());
        return *cf;
    };

    auto priv = mk("certs/server.pem", make_fake_priv_pem());
    CHECK(priv.category == CertCategory::PrivateKey);
    CHECK(priv.contains_private_key);
    CHECK(priv.severity == "critical");

    auto pub_cert = mk("certs/ca.crt", "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n");
    CHECK(pub_cert.category == CertCategory::PublicCertificate);
    CHECK_FALSE(pub_cert.contains_private_key);

    auto chain = mk("certs/bundle.pem",
                    "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n"
                    "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n");
    CHECK(chain.category == CertCategory::CertificateChain);

    auto csr = mk("certs/req.csr", "-----BEGIN CERTIFICATE REQUEST-----\nCCC\n-----END CERTIFICATE REQUEST-----\n");
    CHECK(csr.category == CertCategory::CertificateSigningRequest);

    auto pub_key = mk("certs/id_ed25519.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest user@host\n");
    CHECK(pub_key.category == CertCategory::PublicKey);

    std::string pfx_bytes(4, '\x30');
    auto pfx = mk("certs/signing.pfx", pfx_bytes);
    CHECK(pfx.category == CertCategory::PrivateKeyContainer);
    CHECK(pfx.contains_private_key);

    auto mp = mk("ios/app.mobileprovision", "<plist><key>ProvisionedDevices</key><key>TeamIdentifier</key></plist>");
    CHECK(mp.category == CertCategory::ApplicationSigningMaterial);

    std::string cs_der = std::string("\x30\x20", 2) + std::string("\x2B\x06\x01\x05\x05\x07\x03\x03", 8);
    auto cs = mk("win/codesign.cer", cs_der);
    CHECK(cs.category == CertCategory::CodeSigningCertificate);

    auto unk = mk("certs/mystery.der", "not-a-valid-header");
    CHECK(unk.category == CertCategory::UnknownCryptographicFile);

    // Embedded PEM private key inside a .txt file (content inspection, not just extension)
    auto embedded = mk("notes/backup.txt", make_fake_priv_pem());
    CHECK(embedded.category == CertCategory::PrivateKey);
    CHECK(embedded.detected_by_content);
    CHECK_FALSE(embedded.detected_by_extension);

    // Verify all 7 user-controlled modes
    std::unordered_map<std::string, CertDecision> empty_ov;
    CHECK(CertFilter::evaluate_decision(priv, CertFilterMode::IncludeAll, empty_ov) == CertDecision::Include);
    CHECK(CertFilter::evaluate_decision(pub_cert, CertFilterMode::ExcludeAll, empty_ov) == CertDecision::Exclude);
    CHECK(CertFilter::evaluate_decision(priv, CertFilterMode::ExcludePrivateKeysOnly, empty_ov) == CertDecision::Exclude);
    CHECK(CertFilter::evaluate_decision(pub_cert, CertFilterMode::ExcludePrivateKeysOnly, empty_ov) == CertDecision::Include);
    CHECK(CertFilter::evaluate_decision(cs, CertFilterMode::ExcludeSigningCerts, empty_ov) == CertDecision::Exclude);
    CHECK(CertFilter::evaluate_decision(chain, CertFilterMode::ExcludeCertBundles, empty_ov) == CertDecision::Exclude);
    CHECK(CertFilter::evaluate_decision(pub_cert, CertFilterMode::ManualReview, empty_ov) == CertDecision::PendingReview);
    CHECK(CertFilter::evaluate_decision(pub_cert, CertFilterMode::SelectIndividual, empty_ov) == CertDecision::PendingReview);

    // Manual override beats mode
    std::unordered_map<std::string, CertDecision> ov = {{pub_cert.repo_path, CertDecision::ManualApprove}};
    CHECK(CertFilter::evaluate_decision(pub_cert, CertFilterMode::ExcludeAll, ov) == CertDecision::ManualApprove);
}

TEST_CASE("Path utilities reject traversal and reserved device names") {
    using gitload::path_utils::normalize_repo_path;
    CHECK(normalize_repo_path("src/main.cpp").value() == "src/main.cpp");
    CHECK(normalize_repo_path("\\docs\\guide.md").value() == "docs/guide.md");
    CHECK_FALSE(normalize_repo_path("../secret.txt").has_value());
    CHECK_FALSE(normalize_repo_path("src/../../etc/passwd").has_value());
    CHECK_FALSE(normalize_repo_path("C:\\Windows\\System32").has_value());
    CHECK_FALSE(normalize_repo_path("\\\\server\\share\\file").has_value());
    CHECK_FALSE(normalize_repo_path("src/CON.txt").has_value());
}

TEST_CASE("Security telemetry, certificate format/encryption, and build log exclusion") {
    using namespace gitload::scanner;
    using namespace gitload::sanitizer;

    auto dir = make_temp_dir("intel");
    auto stg_root = make_temp_dir("intel_stg");
    write_file(dir / "dist/app.exe", std::string("MZ\x90\x00\x03\x00\x00\x00", 8));
    write_file(dir / "build.log", "compiler trace\n");
    write_file(dir / "app.cfg", "NODE_TLS_REJECT_UNAUTHORIZED=0\nhost = db.internal\n");

    SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = SecurityScanner::scan_paths({sm});
    CHECK(report.files_inspected >= 3);
    CHECK(report.coverage_percent == doctest::Approx(100.0));
    CHECK(report.duration_ms >= 0);

    bool found_cfg = false, found_internal = false, found_dist = false, found_build_log = false;
    for (const auto& f : report.findings) {
        if (f.category == FindingCategory::DangerousConfig) found_cfg = true;
        if (f.category == FindingCategory::NetworkInfra) found_internal = true;
        CHECK_FALSE(f.confidence_label.empty());
        CHECK_FALSE(f.detection_method.empty());
    }
    for (const auto& fm : report.files) {
        if (fm.build_kind == BuildArtifactKind::DistributableBinary) found_dist = true;
        if (fm.build_kind == BuildArtifactKind::BuildLog) found_build_log = true;
    }
    CHECK(found_cfg);
    CHECK(found_internal);
    CHECK(found_dist);
    CHECK(found_build_log);

    StagingManager staging(stg_root);
    REQUIRE(staging.create_session("bf1"));
    REQUIRE(staging.populate_from_scan(report));
    auto res = SanitizerEngine::apply_build_filter(staging, report, true);
    CHECK(res.included_distributables >= 1);
    CHECK(res.logs_kept_excluded >= 1);
    CHECK(staging.files().at("build.log").op == StagedOp::Excluded);
    CHECK(staging.files().at("dist/app.exe").op != StagedOp::Excluded);

    std::string enc_pem = "-----BEGIN ENCRYPTED " + std::string("PRIVATE KEY") + "-----\ntest\n-----END ENCRYPTED " + std::string("PRIVATE KEY") + "-----\n";
    std::vector<uint8_t> eb(enc_pem.begin(), enc_pem.end());
    auto cf = CertFilter::inspect_file("id.pem", "id.pem", eb, eb.size());
    REQUIRE(cf.has_value());
    CHECK(cf->encryption_status == "Encrypted");
    CHECK(cf->detected_format == "PEM Private Key");
    CHECK(cf->content_readable);

    staging.destroy_session();
    fs::remove_all(dir);
    fs::remove_all(stg_root);
}
