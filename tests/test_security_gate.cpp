#include <doctest/doctest.h>

#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "sanitizer/sanitizer_engine.h"
#include "sanitizer/staging_manager.h"
#include "scanner/security_scanner.h"
#include "upload/upload_engine.h"

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

TEST_CASE("Final Security Gate blocks unresolved criticals, unexpected staging files, and remote drift") {
    auto dir = fs::temp_directory_path() / ("gitload_gate_" + gitload::crypto::random_hex_id(4));
    auto stage_root = fs::temp_directory_path() / ("gitload_gstg_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(dir);

    std::string fake_tok = std::string("gh") + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    {
        std::ofstream ofs(dir / "app.py", std::ios::binary);
        ofs << "TOKEN = \"" << fake_tok << "\"\n";
    }
    {
        std::ofstream ofs(dir / "README.md", std::ios::binary);
        ofs << "# Clean\n";
    }

    gitload::scanner::SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = gitload::scanner::SecurityScanner::scan_paths({sm});

    gitload::sanitizer::StagingManager staging(stage_root);
    REQUIRE(staging.create_session("g1"));
    REQUIRE(staging.populate_from_scan(report));

    // Unsanitized => gate MUST block
    auto gate1 = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    CHECK(gate1.blocked);
    CHECK_FALSE(gate1.passed);
    CHECK(gate1.unresolved_criticals >= 1);

    // Sanitize => gate passes
    gitload::sanitizer::SanitizerEngine::apply_policy(
        staging, report, gitload::sanitizer::CleaningPolicy::RecommendedCleanup);
    auto gate2 = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    CHECK(gate2.passed);
    CHECK_FALSE(gate2.blocked);

    // Remote branch changed => gate blocks
    auto gate_drift = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, true);
    CHECK(gate_drift.blocked);

    // Unexpected file dropped directly into staging dir => gate blocks
    {
        std::ofstream ofs(staging.session_dir() / "sneaky.txt", std::ios::binary);
        ofs << "unexpected";
    }
    auto gate_unexp = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    CHECK(gate_unexp.blocked);

    staging.destroy_session();
    fs::remove_all(dir);
    fs::remove_all(stage_root);
}

TEST_CASE("Final Security Gate blocks .sys driver binary unless explicitly kept") {
    auto dir = fs::temp_directory_path() / ("gitload_sys_" + gitload::crypto::random_hex_id(4));
    auto stage_root = fs::temp_directory_path() / ("gitload_sstg_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(dir);

    {
        std::ofstream ofs(dir / "driver.sys", std::ios::binary);
        ofs.write("MZ\x90\x00\x03\x00\x00\x00", 8);
    }

    gitload::scanner::SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = gitload::scanner::SecurityScanner::scan_paths({sm});

    gitload::sanitizer::StagingManager staging(stage_root);
    REQUIRE(staging.create_session("sys1"));
    REQUIRE(staging.populate_from_scan(report));

    auto gate1 = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    CHECK(gate1.blocked);

    bool bin_check_failed = false;
    for (const auto& c : gate1.checks) {
        if (c.name == "No unexpected executable/dump binaries" && !c.passed) bin_check_failed = true;
    }
    CHECK(bin_check_failed);

    REQUIRE(staging.keep_despite_warning("driver.sys", "Approved test driver"));
    auto gate2 = gitload::upload::UploadEngine::run_final_security_gate(
        staging, {}, {}, gitload::scanner::CertFilterMode::ManualReview, {}, false);
    CHECK(gate2.passed);

    staging.destroy_session();
    fs::remove_all(dir);
    fs::remove_all(stage_root);
}
