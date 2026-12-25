#include <doctest/doctest.h>

#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "diff/diff_engine.h"
#include "sanitizer/sanitizer_engine.h"
#include "sanitizer/staging_manager.h"
#include "scanner/security_scanner.h"

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

static std::string read_all(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(ifs), {});
}

TEST_CASE("Sanitizer modifies only isolated staging, preserves originals, redacts diffs, and supports undo") {
    auto dir = fs::temp_directory_path() / ("gitload_san_" + gitload::crypto::random_hex_id(4));
    auto stage_root = fs::temp_directory_path() / ("gitload_stg_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(dir);

    std::string fake_tok = std::string("gh") + "p_" + "9z8Y7x6W5v4U3t2S1r0Q9p8O7n6M5l4K3j2I";
    std::string orig_cfg = "name = \"demo\"\napi_key = \"" + fake_tok + "\"\ndebug = false\n";
    auto cfg_path = dir / "config.py";
    {
        std::ofstream ofs(cfg_path, std::ios::binary);
        ofs << orig_cfg;
    }
    auto log_path = dir / "debug.log";
    {
        std::ofstream ofs(log_path, std::ios::binary);
        ofs << "some debug output\n";
    }

    gitload::scanner::SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = gitload::scanner::SecurityScanner::scan_paths({sm});

    gitload::sanitizer::StagingManager staging(stage_root);
    REQUIRE(staging.create_session("s1"));
    REQUIRE(staging.populate_from_scan(report));

    auto clean = gitload::sanitizer::SanitizerEngine::apply_policy(
        staging, report, gitload::sanitizer::CleaningPolicy::RecommendedCleanup);
    CHECK(clean.files_excluded >= 1);
    CHECK(clean.secrets_sanitized >= 1);

    // Original local file MUST remain untouched
    CHECK(read_all(cfg_path) == orig_cfg);
    CHECK(fs::exists(log_path));

    // Staged config MUST contain placeholder and NOT raw token
    auto staged_cfg = staging.read_staged_text("config.py");
    REQUIRE(staged_cfg.has_value());
    CHECK(staged_cfg->find("YOUR_GITHUB_TOKEN_HERE") != std::string::npos);
    CHECK(staged_cfg->find(fake_tok) == std::string::npos);

    // Diff report MUST redact the secret token on removed lines!
    auto diff = gitload::diff::DiffEngine::build_report(staging, report);
    CHECK(diff.summary.files_selected == 2);
    CHECK(diff.summary.files_excluded == 1);
    CHECK(diff.summary.files_modified == 1);
    CHECK(diff.summary.secrets_sanitized == 1);

    bool checked_redaction = false;
    for (const auto& fd : diff.file_diffs) {
        if (fd.destination_path == "config.py") {
            CHECK(fd.unified_text.find(fake_tok) == std::string::npos);
            CHECK(fd.unified_text.find("[REDACTED]") != std::string::npos);
            CHECK(fd.unified_text.find("YOUR_GITHUB_TOKEN_HERE") != std::string::npos);
            checked_redaction = true;
        }
    }
    CHECK(checked_redaction);

    // Undo restores previous staged content
    REQUIRE(staging.undo_file("config.py"));
    auto reverted = staging.read_staged_text("config.py");
    REQUIRE(reverted.has_value());
    CHECK(*reverted == orig_cfg);

    // Restore excluded file
    REQUIRE(staging.restore_file("debug.log"));
    CHECK(staging.files().at("debug.log").op == gitload::sanitizer::StagedOp::Included);

    // Line removal test
    REQUIRE(staging.remove_line("config.py", 3, "Remove debug flag"));
    auto after_rm = staging.read_staged_text("config.py");
    REQUIRE(after_rm.has_value());
    CHECK(after_rm->find("debug = false") == std::string::npos);

    staging.destroy_session();
    fs::remove_all(dir);
    fs::remove_all(stage_root);
}

TEST_CASE("Bulk cleaners sanitize secrets, anonymize local paths, deduplicate, generate gitignore, and reset") {
    using namespace gitload::scanner;
    using namespace gitload::sanitizer;

    auto dir = fs::temp_directory_path() / ("gitload_bulk_" + gitload::crypto::random_hex_id(4));
    auto stage_root = fs::temp_directory_path() / ("gitload_bstg_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(dir);

    std::string fake_tok = std::string("gh") + "p_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R";
    {
        std::ofstream ofs(dir / "main.cpp", std::ios::binary);
        ofs << "// path: C:\\Users\\papiniz\\secret\\proj\n"
            << "const char* tok = \"" << fake_tok << "\";\n";
    }
    {
        std::ofstream ofs(dir / "dup_a.txt", std::ios::binary);
        ofs << "exact same bytes 1234567890\n";
    }
    {
        std::ofstream ofs(dir / "dup_b.txt", std::ios::binary);
        ofs << "exact same bytes 1234567890\n";
    }
    {
        std::ofstream ofs(dir / "App.vcxproj.user", std::ios::binary);
        ofs << "<Project />\n";
    }

    SourceMapping sm{gitload::path_utils::wide_to_utf8(dir.wstring()), "", true};
    auto report = SecurityScanner::scan_paths({sm});

    StagingManager staging(stage_root);
    REQUIRE(staging.create_session("b1"));
    REQUIRE(staging.populate_from_scan(report));

    auto st_before = staging.get_staging_stats(report);
    CHECK(st_before.security_score < 90);
    CHECK(st_before.duplicate_count == 1);

    auto sec_rep = SanitizerEngine::sanitize_all_secrets(staging, report);
    CHECK(sec_rep.secrets_sanitized >= 1);

    auto path_rep = SanitizerEngine::anonymize_all_local_paths(staging, report);
    CHECK(path_rep.paths_anonymized >= 1);
    auto staged_cpp = staging.read_staged_text("main.cpp");
    REQUIRE(staged_cpp.has_value());
    CHECK(staged_cpp->find("YOUR_USER") != std::string::npos);
    CHECK(staged_cpp->find("papiniz") == std::string::npos);
    CHECK(staged_cpp->find(fake_tok) == std::string::npos);

    auto path_rep2 = SanitizerEngine::anonymize_all_local_paths(staging, report);
    CHECK(path_rep2.paths_anonymized == 0);

    auto dup_rep = SanitizerEngine::deduplicate_staged_files(staging, report);
    CHECK(dup_rep.duplicates_excluded == 1);

    auto gi_rep = SanitizerEngine::generate_smart_gitignore(staging, report);
    CHECK(gi_rep.gitignore_generated);
    auto gi_text = staging.read_staged_text(".gitignore");
    REQUIRE(gi_text.has_value());
    CHECK(gi_text->find("*.vcxproj.user") != std::string::npos);
    CHECK(gi_text->find(".env") != std::string::npos);

    auto st_after = staging.get_staging_stats(report);
    CHECK(st_after.security_score > st_before.security_score);

    REQUIRE(staging.reset_all(report));
    CHECK(staging.files().at("dup_b.txt").op == StagedOp::Included);
    CHECK(staging.files().count(".gitignore") == 0);

    staging.destroy_session();
    fs::remove_all(dir);
    fs::remove_all(stage_root);
}
