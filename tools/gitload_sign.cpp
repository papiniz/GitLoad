#include "core/crypto_utils.h"
#include "core/path_utils.h"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::vector<uint8_t> read_all(const std::string& path) {
    std::ifstream ifs(gitload::path_utils::utf8_to_wide(path), std::ios::binary);
    if (!ifs) return {};
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(ifs), {});
}

static bool write_all(const std::string& path, const std::vector<uint8_t>& data) {
    auto wp = std::filesystem::path(gitload::path_utils::utf8_to_wide(path));
    if (wp.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(wp.parent_path(), ec);
    }
    std::ofstream ofs(wp, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

static std::string make_pubkey_header(const std::vector<uint8_t>& pub) {
    std::ostringstream oss;
    oss << "#pragma once\n"
        << "#include <array>\n"
        << "#include <cstdint>\n\n"
        << "namespace gitload::updater {\n\n"
        << "// ECDSA P-256 public verification key (BCRYPT_ECCPUBLIC_BLOB)\n"
        << "// Private signing key is stored OUTSIDE this repository.\n"
        << "inline constexpr std::array<uint8_t, " << pub.size() << "> kReleasePublicKeyBlob = {\n    ";
    for (size_t i = 0; i < pub.size(); ++i) {
        char b[8];
        std::snprintf(b, sizeof(b), "0x%02X", pub[i]);
        oss << b;
        if (i + 1 < pub.size()) oss << ", ";
        if ((i + 1) % 12 == 0 && i + 1 < pub.size()) oss << "\n    ";
    }
    oss << "\n};\n\n} // namespace gitload::updater\n";
    return oss.str();
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage:\n"
                  << "  gitload_sign keygen <priv.key> <pub_header.h>\n"
                  << "  gitload_sign sign <priv.key> <file> <out.sig>\n"
                  << "  gitload_sign verify <pub.bin> <file> <sig_b64_file>\n"
                  << "  gitload_sign export-pub <priv.key> <pub.bin>\n"
                  << "  gitload_sign sha256 <file>\n";
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "keygen" && argc == 4) {
        auto kp = gitload::crypto::generate_ecdsa_p256_keypair();
        if (!kp) {
            std::cerr << "Failed to generate ECDSA P-256 keypair.\n";
            return 2;
        }
        std::string priv_b64 = gitload::crypto::base64_encode(kp->private_blob);
        std::vector<uint8_t> priv_bytes(priv_b64.begin(), priv_b64.end());
        if (!write_all(argv[2], priv_bytes)) {
            std::cerr << "Failed to write private key.\n";
            return 3;
        }
        std::string pub_path = std::string(argv[2]) + ".pub";
        write_all(pub_path, kp->public_blob);
        std::string hdr = make_pubkey_header(kp->public_blob);
        std::vector<uint8_t> hdr_bytes(hdr.begin(), hdr.end());
        if (!write_all(argv[3], hdr_bytes)) {
            std::cerr << "Failed to write public key header.\n";
            return 4;
        }
        std::cout << "Generated ECDSA P-256 keypair successfully.\n";
        return 0;
    }
    if (cmd == "sign" && argc == 5) {
        auto priv_raw = read_all(argv[2]);
        std::string priv_b64(priv_raw.begin(), priv_raw.end());
        auto priv_blob = gitload::crypto::base64_decode(gitload::path_utils::trim(priv_b64));
        if (!priv_blob) {
            std::cerr << "Invalid private key format.\n";
            return 2;
        }
        auto data = read_all(argv[3]);
        if (data.empty()) {
            std::cerr << "Input file missing or empty.\n";
            return 3;
        }
        auto sig = gitload::crypto::ecdsa_p256_sign(*priv_blob, data.data(), data.size());
        if (!sig) {
            std::cerr << "Signing failed.\n";
            return 4;
        }
        std::string sig_b64 = gitload::crypto::base64_encode(*sig) + "\n";
        std::vector<uint8_t> sig_bytes(sig_b64.begin(), sig_b64.end());
        if (!write_all(argv[4], sig_bytes)) {
            std::cerr << "Failed to write signature.\n";
            return 5;
        }
        std::cout << "Signed successfully.\n";
        return 0;
    }
    if (cmd == "verify" && argc == 5) {
        auto pub_blob = read_all(argv[2]);
        auto data = read_all(argv[3]);
        auto sig_raw = read_all(argv[4]);
        auto sig = gitload::crypto::base64_decode(gitload::path_utils::trim(std::string(sig_raw.begin(), sig_raw.end())));
        if (pub_blob.empty() || data.empty() || !sig) {
            std::cerr << "Invalid verify inputs.\n";
            return 2;
        }
        if (!gitload::crypto::ecdsa_p256_verify(pub_blob, data.data(), data.size(), *sig)) {
            std::cerr << "SIGNATURE INVALID\n";
            return 10;
        }
        std::cout << "SIGNATURE VALID\n";
        return 0;
    }
    if (cmd == "sha256" && argc == 3) {
        auto h = gitload::crypto::sha256_file_hex(gitload::path_utils::utf8_to_wide(argv[2]));
        if (!h) {
            std::cerr << "Failed to hash file.\n";
            return 2;
        }
        std::cout << *h << "\n";
        return 0;
    }
    std::cerr << "Invalid arguments.\n";
    return 1;
}
