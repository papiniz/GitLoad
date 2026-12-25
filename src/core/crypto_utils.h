#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace gitload::crypto {

std::string bytes_to_hex(const std::vector<uint8_t>& bytes);
std::optional<std::vector<uint8_t>> hex_to_bytes(const std::string& hex);

std::string base64_encode(const std::vector<uint8_t>& data);
std::string base64_encode(const std::string& data);
std::optional<std::vector<uint8_t>> base64_decode(const std::string& b64);

// SHA-256 helpers using Windows CNG (bcrypt.lib)
std::optional<std::vector<uint8_t>> sha256_bytes(const uint8_t* data, size_t len);
std::string sha256_hex(const std::string& data);
std::string sha256_hex(const std::vector<uint8_t>& data);
std::optional<std::string> sha256_file_hex(const std::filesystem::path& path);

// Incremental SHA-256 stream hasher
class Sha256Stream {
public:
    Sha256Stream();
    ~Sha256Stream();
    Sha256Stream(const Sha256Stream&) = delete;
    Sha256Stream& operator=(const Sha256Stream&) = delete;

    bool update(const uint8_t* data, size_t len);
    std::optional<std::string> finalize_hex();
    std::optional<std::vector<uint8_t>> finalize_bytes();

private:
    void* alg_ = nullptr;
    void* hash_ = nullptr;
    std::vector<uint8_t> hash_obj_;
    bool ok_ = false;
};

// ECDSA P-256 release signing (Windows CNG BCRYPT_ECDSA_P256_ALGORITHM)
struct EcdsaKeyPair {
    std::vector<uint8_t> private_blob; // BCRYPT_ECCPRIVATE_BLOB
    std::vector<uint8_t> public_blob;  // BCRYPT_ECCPUBLIC_BLOB
};

std::optional<EcdsaKeyPair> generate_ecdsa_p256_keypair();
std::optional<std::vector<uint8_t>> ecdsa_p256_sign(const std::vector<uint8_t>& private_blob,
                                                    const uint8_t* data, size_t len);
bool ecdsa_p256_verify(const std::vector<uint8_t>& public_blob,
                       const uint8_t* data, size_t len,
                       const std::vector<uint8_t>& signature);

// Shannon entropy (bits per character) for secret detection
double shannon_entropy(const std::string& s);

// Generate cryptographically random hex ID
std::string random_hex_id(size_t num_bytes = 12);

} // namespace gitload::crypto
