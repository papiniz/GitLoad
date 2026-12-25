#include <doctest/doctest.h>

#include "core/crypto_utils.h"
#include "core/path_utils.h"
#include "updater/update_manager.h"

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

TEST_CASE("SemVer parsing and prerelease ordering") {
    using gitload::updater::SemVer;
    auto v1 = SemVer::parse("v1.0.0");
    auto v2 = SemVer::parse("1.2.0");
    auto vpre = SemVer::parse("v1.2.0-beta.1");
    REQUIRE(v1.valid);
    REQUIRE(v2.valid);
    REQUIRE(vpre.valid);
    CHECK(v2.compare(v1) > 0);
    CHECK(vpre.compare(v1) > 0);
    CHECK(v2.compare(vpre) > 0);
    CHECK_FALSE(SemVer::parse("not-a-version").valid);
}

TEST_CASE("Updater verifies ECDSA P-256 signature and SHA-256, rejects tampered manifest or binary") {
    auto kp = gitload::crypto::generate_ecdsa_p256_keypair();
    REQUIRE(kp.has_value());

    auto dir = fs::temp_directory_path() / ("gitload_upd_" + gitload::crypto::random_hex_id(4));
    fs::create_directories(dir);
    auto asset = dir / "GitLoad-1.1.0-win64-setup.exe";
    {
        std::ofstream ofs(asset, std::ios::binary);
        ofs << "fake-installer-binary-payload";
    }
    auto sha = gitload::crypto::sha256_file_hex(asset);
    REQUIRE(sha.has_value());

    std::string manifest = *sha + "  GitLoad-1.1.0-win64-setup.exe\n";
    auto sig = gitload::crypto::ecdsa_p256_sign(
        kp->private_blob,
        reinterpret_cast<const uint8_t*>(manifest.data()),
        manifest.size());
    REQUIRE(sig.has_value());
    std::string sig_b64 = gitload::crypto::base64_encode(*sig);

    gitload::updater::UpdateManager um("papiniz", "GitLoad", "1.0.0");
    um.set_public_key_override(kp->public_blob);

    std::string exp_sha, comp_sha;
    bool sig_ok = false, hash_ok = false;
    // Valid case
    CHECK(um.verify_manifest_and_file(manifest, sig_b64, "GitLoad-1.1.0-win64-setup.exe", asset,
                                      &exp_sha, &comp_sha, &sig_ok, &hash_ok));
    CHECK(sig_ok);
    CHECK(hash_ok);

    // Invalid signature case (wrong keypair)
    auto other_kp = gitload::crypto::generate_ecdsa_p256_keypair();
    um.set_public_key_override(other_kp->public_blob);
    CHECK_FALSE(um.verify_manifest_and_file(manifest, sig_b64, "GitLoad-1.1.0-win64-setup.exe", asset,
                                            &exp_sha, &comp_sha, &sig_ok, &hash_ok));
    CHECK_FALSE(sig_ok);

    // Restore valid key, tamper with installer file => SHA-256 mismatch
    um.set_public_key_override(kp->public_blob);
    {
        std::ofstream ofs(asset, std::ios::binary | std::ios::app);
        ofs << "TAMPERED";
    }
    CHECK_FALSE(um.verify_manifest_and_file(manifest, sig_b64, "GitLoad-1.1.0-win64-setup.exe", asset,
                                            &exp_sha, &comp_sha, &sig_ok, &hash_ok));
    CHECK(sig_ok);
    CHECK_FALSE(hash_ok);

    fs::remove_all(dir);
}

TEST_CASE("Updater handles offline startup gracefully without throwing") {
    // Port 1 on loopback refuses immediately
    gitload::updater::UpdateManager um("papiniz", "GitLoad", "1.0.0", "http://127.0.0.1:1", true);
    auto res = um.check_for_updates(false);
    CHECK_FALSE(res.ok);
    CHECK(res.offline);
    CHECK_FALSE(res.update_available);
}
