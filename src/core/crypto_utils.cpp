#include "core/crypto_utils.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cmath>
#include <fstream>
#include <unordered_map>

namespace gitload::crypto {

std::string bytes_to_hex(const std::vector<uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::optional<std::vector<uint8_t>> hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    if (data.empty()) return {};
    DWORD out_len = 0;
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &out_len)) {
        return {};
    }
    std::string out(out_len, '\0');
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &out_len)) {
        return {};
    }
    while (!out.empty() && (out.back() == '\0' || out.back() == '\r' || out.back() == '\n')) {
        out.pop_back();
    }
    return out;
}

std::string base64_encode(const std::string& data) {
    std::vector<uint8_t> v(data.begin(), data.end());
    return base64_encode(v);
}

std::optional<std::vector<uint8_t>> base64_decode(const std::string& b64) {
    if (b64.empty()) return std::vector<uint8_t>{};
    DWORD out_len = 0;
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                              CRYPT_STRING_BASE64_ANY, nullptr, &out_len, nullptr, nullptr)) {
        return std::nullopt;
    }
    std::vector<uint8_t> out(out_len);
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                              CRYPT_STRING_BASE64_ANY, out.data(), &out_len, nullptr, nullptr)) {
        return std::nullopt;
    }
    out.resize(out_len);
    return out;
}

Sha256Stream::Sha256Stream() {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return;
    }
    DWORD obj_len = 0, cb = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                                          reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return;
    }
    hash_obj_.resize(obj_len);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, hash_obj_.data(), obj_len, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return;
    }
    alg_ = alg;
    hash_ = hash;
    ok_ = true;
}

Sha256Stream::~Sha256Stream() {
    if (hash_) BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(hash_));
    if (alg_) BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(alg_), 0);
}

bool Sha256Stream::update(const uint8_t* data, size_t len) {
    if (!ok_) return false;
    if (len == 0) return true;
    return BCRYPT_SUCCESS(BCryptHashData(static_cast<BCRYPT_HASH_HANDLE>(hash_),
                                         const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0));
}

std::optional<std::vector<uint8_t>> Sha256Stream::finalize_bytes() {
    if (!ok_) return std::nullopt;
    std::vector<uint8_t> digest(32);
    if (!BCRYPT_SUCCESS(BCryptFinishHash(static_cast<BCRYPT_HASH_HANDLE>(hash_),
                                         digest.data(), static_cast<ULONG>(digest.size()), 0))) {
        ok_ = false;
        return std::nullopt;
    }
    ok_ = false;
    return digest;
}

std::optional<std::string> Sha256Stream::finalize_hex() {
    auto b = finalize_bytes();
    if (!b) return std::nullopt;
    return bytes_to_hex(*b);
}

std::optional<std::vector<uint8_t>> sha256_bytes(const uint8_t* data, size_t len) {
    Sha256Stream s;
    if (!s.update(data, len)) return std::nullopt;
    return s.finalize_bytes();
}

std::string sha256_hex(const std::string& data) {
    auto b = sha256_bytes(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    return b ? bytes_to_hex(*b) : std::string{};
}

std::string sha256_hex(const std::vector<uint8_t>& data) {
    auto b = sha256_bytes(data.data(), data.size());
    return b ? bytes_to_hex(*b) : std::string{};
}

std::optional<std::string> sha256_file_hex(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return std::nullopt;
    Sha256Stream s;
    std::vector<uint8_t> buf(64 * 1024);
    while (ifs) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = ifs.gcount();
        if (got > 0) {
            if (!s.update(buf.data(), static_cast<size_t>(got))) return std::nullopt;
        }
    }
    if (!ifs.eof()) return std::nullopt;
    return s.finalize_hex();
}

std::optional<EcdsaKeyPair> generate_ecdsa_p256_keypair() {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        return std::nullopt;
    }
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &key, 256, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return std::nullopt;
    }
    if (!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(key, 0))) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        return std::nullopt;
    }
    DWORD priv_len = 0, pub_len = 0;
    BCryptExportKey(key, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &priv_len, 0);
    BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &pub_len, 0);
    EcdsaKeyPair kp;
    kp.private_blob.resize(priv_len);
    kp.public_blob.resize(pub_len);
    bool ok = BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                                             kp.private_blob.data(), priv_len, &priv_len, 0)) &&
              BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                                             kp.public_blob.data(), pub_len, &pub_len, 0));
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return std::nullopt;
    return kp;
}

std::optional<std::vector<uint8_t>> ecdsa_p256_sign(const std::vector<uint8_t>& private_blob,
                                                    const uint8_t* data, size_t len) {
    auto digest = sha256_bytes(data, len);
    if (!digest) return std::nullopt;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        return std::nullopt;
    }
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &key,
                                            const_cast<PUCHAR>(private_blob.data()),
                                            static_cast<ULONG>(private_blob.size()), 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return std::nullopt;
    }
    DWORD sig_len = 0;
    if (!BCRYPT_SUCCESS(BCryptSignHash(key, nullptr, digest->data(), static_cast<ULONG>(digest->size()),
                                       nullptr, 0, &sig_len, 0))) {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        return std::nullopt;
    }
    std::vector<uint8_t> sig(sig_len);
    bool ok = BCRYPT_SUCCESS(BCryptSignHash(key, nullptr, digest->data(), static_cast<ULONG>(digest->size()),
                                            sig.data(), sig_len, &sig_len, 0));
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return std::nullopt;
    sig.resize(sig_len);
    return sig;
}

bool ecdsa_p256_verify(const std::vector<uint8_t>& public_blob,
                       const uint8_t* data, size_t len,
                       const std::vector<uint8_t>& signature) {
    auto digest = sha256_bytes(data, len);
    if (!digest) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        return false;
    }
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key,
                                            const_cast<PUCHAR>(public_blob.data()),
                                            static_cast<ULONG>(public_blob.size()), 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    NTSTATUS status = BCryptVerifySignature(
        key, nullptr, digest->data(), static_cast<ULONG>(digest->size()),
        const_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), 0);
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return BCRYPT_SUCCESS(status);
}

double shannon_entropy(const std::string& s) {
    if (s.empty()) return 0.0;
    std::unordered_map<unsigned char, size_t> freq;
    for (unsigned char c : s) freq[c]++;
    double inv_n = 1.0 / static_cast<double>(s.size());
    double h = 0.0;
    for (const auto& [ch, count] : freq) {
        (void)ch;
        double p = static_cast<double>(count) * inv_n;
        h -= p * std::log2(p);
    }
    return h;
}

std::string random_hex_id(size_t num_bytes) {
    std::vector<uint8_t> buf(num_bytes);
    BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return bytes_to_hex(buf);
}

} // namespace gitload::crypto
