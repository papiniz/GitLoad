#include <doctest/doctest.h>

#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "sanitizer/sanitizer_engine.h"
#include "sanitizer/staging_manager.h"
#include "scanner/cert_filter.h"
#include "scanner/fs_scanner.h"
#include "scanner/pe_inspector.h"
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

static std::vector<uint8_t> build_synthetic_pe64_driver(const std::string& pdb_path) {
    auto put_u16 = [](std::vector<uint8_t>& buf, size_t off, uint16_t v) {
        buf[off] = static_cast<uint8_t>(v & 0xFF);
        buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    };
    auto put_u32 = [](std::vector<uint8_t>& buf, size_t off, uint32_t v) {
        buf[off] = static_cast<uint8_t>(v & 0xFF);
        buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
        buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
        buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    };

    const size_t e_lfanew = 0x80;
    const size_t opt_off = e_lfanew + 24;
    const size_t opt_size = 240;
    const size_t sect_off = opt_off + opt_size;
    const uint32_t raw_ptr = 0x400;
    const uint32_t raw_rva = 0x1000;
    const uint32_t cv_off = 0x440;
    const uint32_t cv_size = static_cast<uint32_t>(24 + pdb_path.size() + 1);

    std::vector<uint8_t> pe(0x600, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    put_u32(pe, 0x3C, static_cast<uint32_t>(e_lfanew));

    pe[e_lfanew] = 'P'; pe[e_lfanew + 1] = 'E';
    put_u16(pe, e_lfanew + 4, 0x8664);
    put_u16(pe, e_lfanew + 6, 1);
    put_u32(pe, e_lfanew + 8, 1700000000);
    put_u16(pe, e_lfanew + 20, static_cast<uint16_t>(opt_size));

    put_u16(pe, opt_off, 0x20B);
    put_u32(pe, opt_off + 60, 0x400);
    put_u16(pe, opt_off + 68, 1);
    put_u32(pe, opt_off + 108, 16);

    put_u32(pe, opt_off + 112 + 6 * 8, raw_rva);
    put_u32(pe, opt_off + 112 + 6 * 8 + 4, 28);

    std::copy_n(".rdata", 6, pe.begin() + static_cast<ptrdiff_t>(sect_off));
    put_u32(pe, sect_off + 8, 0x200);
    put_u32(pe, sect_off + 12, raw_rva);
    put_u32(pe, sect_off + 16, 0x200);
    put_u32(pe, sect_off + 20, raw_ptr);

    put_u32(pe, raw_ptr + 12, 2);
    put_u32(pe, raw_ptr + 16, cv_size);
    put_u32(pe, raw_ptr + 20, raw_rva + 0x40);
    put_u32(pe, raw_ptr + 24, cv_off);

    pe[cv_off] = 'R'; pe[cv_off + 1] = 'S'; pe[cv_off + 2] = 'D'; pe[cv_off + 3] = 'S';
    std::copy(pdb_path.begin(), pdb_path.end(), pe.begin() + static_cast<ptrdiff_t>(cv_off + 24));
    return pe;
}

TEST_CASE("PE inspector extracts arch, subsystem, Authenticode flag, and leaked PDB path") {
    using namespace gitload::scanner;

    const std::string pdb = "C:\\Users\\devuser\\secret\\driver.pdb";
    auto pe_bytes = build_synthetic_pe64_driver(pdb);
    auto info = PeInspector::inspect_bytes(pe_bytes);
    CHECK(info.is_pe);
    CHECK(info.is_64bit);
    CHECK(info.machine_arch == "x64");
    CHECK(info.subsystem_name == "Windows Native Driver");
    CHECK_FALSE(info.has_authenticode);
    CHECK(info.has_debug_directory);
    CHECK(info.pdb_path == pdb);
    CHECK(info.pdb_leaks_local_path);

    auto dir = make_temp_dir("pe_scan");
    {
        std::ofstream ofs(dir / "sample_drv.sys", std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(pe_bytes.data()), static_cast<std::streamsize>(pe_bytes.size()));
    }
    write_file(dir / "sign.ps1", "signtool sign /f cert.pfx /p MySignPass123 sample_drv.sys\n");
    write_file(dir / "App.vcxproj.user", "<Project />\n");

    SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = SecurityScanner::scan_paths({sm});

    bool saw_pe_pdb_leak = false, saw_pe_meta = false, saw_signtool = false, saw_vcxproj_user = false;
    for (const auto& f : report.findings) {
        if (f.rule_name == "PE Binary Leaks Local PDB Path" && f.severity == Severity::High) {
            saw_pe_pdb_leak = true;
        }
        if (f.rule_name.find("PE Binary") == 0 && f.pe_metadata.is_object()) {
            saw_pe_meta = true;
            CHECK(f.pe_metadata.value("machine_arch", "") == "x64");
            CHECK(f.pe_metadata.value("subsystem_name", "") == "Windows Native Driver");
        }
        if (f.rule_name == "SignTool Certificate Password") {
            saw_signtool = true;
        }
    }
    for (const auto& fm : report.files) {
        if (fm.repo_path == "App.vcxproj.user" && fm.purpose == FilePurpose::DevelopmentOnly) {
            saw_vcxproj_user = true;
        }
    }
    CHECK(saw_pe_pdb_leak);
    CHECK(saw_pe_meta);
    CHECK(saw_signtool);
    CHECK(saw_vcxproj_user);
    CHECK(report.security_score < 100);
    CHECK(report.security_grade != "A");

    fs::remove_all(dir);
}

TEST_CASE("Folder hierarchy preservation and safe ZIP unpacking") {
    using namespace gitload::scanner;

    auto dir = make_temp_dir("folder_zip");
    auto drv_dir = dir / "MyDriver";
    write_file(drv_dir / "src/main.c", "int main() { return 0; }\n");
    write_file(drv_dir / "sub/helper.h", "#pragma once\n");

    SourceMapping sm_folder{gitload::path_utils::wide_to_utf8(drv_dir.wstring()), "MyDriver", true, false};
    auto disc_folder = FsScanner::discover({sm_folder});
    REQUIRE(disc_folder.files.size() == 2);
    bool has_main = false, has_helper = false;
    for (const auto& f : disc_folder.files) {
        if (f.repo_path == "MyDriver/src/main.c") has_main = true;
        if (f.repo_path == "MyDriver/sub/helper.h") has_helper = true;
    }
    CHECK(has_main);
    CHECK(has_helper);

    auto loose_zip = dir / "pkg.zip";
    {
        mz_zip_archive zip{};
        std::string zp = gitload::path_utils::wide_to_utf8(loose_zip.wstring());
        mz_zip_writer_init_file(&zip, zp.c_str(), 0);
        const char* a = "hello";
        mz_zip_writer_add_mem(&zip, "src/a.cpp", a, 5, MZ_NO_COMPRESSION);
        std::string sec = "TOKEN = \"" + make_fake_ghp() + "\"\n";
        mz_zip_writer_add_mem(&zip, "config.py", sec.data(), sec.size(), MZ_NO_COMPRESSION);
        const char* esc = "evil";
        mz_zip_writer_add_mem(&zip, "../escape.txt", esc, 4, MZ_NO_COMPRESSION);
        const char* mac = "meta";
        mz_zip_writer_add_mem(&zip, "__MACOSX/junk", mac, 4, MZ_NO_COMPRESSION);
        mz_zip_writer_finalize_archive(&zip);
        mz_zip_writer_end(&zip);
    }

    SourceMapping sm_zip_unpack{gitload::path_utils::wide_to_utf8(loose_zip.wstring()), "pkg", false, true};
    auto rep_zip = SecurityScanner::scan_paths({sm_zip_unpack});
    bool saw_a = false, saw_cfg = false, saw_escape = false, saw_mac = false, saw_secret = false;
    for (const auto& fm : rep_zip.files) {
        if (fm.repo_path == "pkg/src/a.cpp") saw_a = true;
        if (fm.repo_path == "pkg/config.py") saw_cfg = true;
        if (fm.repo_path.find("escape.txt") != std::string::npos) saw_escape = true;
        if (fm.repo_path.find("__MACOSX") != std::string::npos) saw_mac = true;
    }
    for (const auto& f : rep_zip.findings) {
        if (f.repo_path == "pkg/config.py" && f.rule_name == "GitHub Classic PAT") saw_secret = true;
    }
    CHECK(saw_a);
    CHECK(saw_cfg);
    CHECK_FALSE(saw_escape);
    CHECK_FALSE(saw_mac);
    CHECK(saw_secret);
    REQUIRE(rep_zip.temp_extract_dirs.size() == 1);
    CHECK_FALSE(fs::exists(fs::path(gitload::path_utils::utf8_to_wide(rep_zip.temp_extract_dirs[0])).parent_path() / "escape.txt"));
    for (const auto& td : rep_zip.temp_extract_dirs) fs::remove_all(gitload::path_utils::utf8_to_wide(td));

    auto nested_zip = dir / "MyProj.zip";
    {
        mz_zip_archive zip{};
        std::string zp = gitload::path_utils::wide_to_utf8(nested_zip.wstring());
        mz_zip_writer_init_file(&zip, zp.c_str(), 0);
        const char* b = "code";
        mz_zip_writer_add_mem(&zip, "MyProj/src/app.cpp", b, 4, MZ_NO_COMPRESSION);
        mz_zip_writer_add_mem(&zip, "MyProj/README.md", b, 4, MZ_NO_COMPRESSION);
        mz_zip_writer_finalize_archive(&zip);
        mz_zip_writer_end(&zip);
    }

    SourceMapping sm_nested{gitload::path_utils::wide_to_utf8(nested_zip.wstring()), "MyProj", false, true};
    auto disc_nested = FsScanner::discover({sm_nested});
    bool saw_no_double = false, saw_double = false;
    for (const auto& f : disc_nested.files) {
        if (f.repo_path == "MyProj/src/app.cpp") saw_no_double = true;
        if (f.repo_path.find("MyProj/MyProj/") == 0) saw_double = true;
    }
    CHECK(saw_no_double);
    CHECK_FALSE(saw_double);
    for (const auto& td : disc_nested.temp_extract_dirs) fs::remove_all(gitload::path_utils::utf8_to_wide(td));

    SourceMapping sm_keep_zip{gitload::path_utils::wide_to_utf8(loose_zip.wstring()), "", false, false};
    auto disc_keep = FsScanner::discover({sm_keep_zip});
    REQUIRE(disc_keep.files.size() == 1);
    CHECK(disc_keep.files[0].repo_path == "pkg.zip");
    CHECK(disc_keep.temp_extract_dirs.empty());

    fs::remove_all(dir);
}
