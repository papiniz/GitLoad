#include "scanner/cert_filter.h"
#include "core/crypto_utils.h"
#include "core/path_utils.h"

#include <algorithm>
#include <cstring>
#include <optional>
#include <unordered_set>

namespace gitload::scanner {

static const std::unordered_set<std::string>& cert_extensions() {
    static const std::unordered_set<std::string> kExts = {
        ".pfx", ".p12", ".p7b", ".p7c", ".p7s",
        ".cer", ".crt", ".pem", ".der", ".key",
        ".pub", ".csr", ".jks", ".keystore", ".p8",
        ".p10", ".p11", ".spc", ".sst", ".mobileprovision"
    };
    return kExts;
}

bool CertFilter::is_cert_extension(const std::string& ext_lower) {
    return cert_extensions().count(path_utils::to_lower_ascii(ext_lower)) > 0;
}

std::string CertFilter::category_to_string(CertCategory c) {
    switch (c) {
        case CertCategory::None: return "none";
        case CertCategory::PrivateKey: return "private_key";
        case CertCategory::PublicKey: return "public_key";
        case CertCategory::PrivateKeyContainer: return "private_key_container";
        case CertCategory::PublicCertificate: return "public_certificate";
        case CertCategory::CertificateSigningRequest: return "certificate_signing_request";
        case CertCategory::CertificateChain: return "certificate_chain";
        case CertCategory::CodeSigningCertificate: return "code_signing_certificate";
        case CertCategory::ApplicationSigningMaterial: return "application_signing_material";
        case CertCategory::UnknownCryptographicFile: return "unknown_cryptographic_file";
    }
    return "unknown_cryptographic_file";
}

std::string CertFilter::mode_to_string(CertFilterMode m) {
    switch (m) {
        case CertFilterMode::IncludeAll: return "include_all";
        case CertFilterMode::ExcludeAll: return "exclude_all";
        case CertFilterMode::SelectIndividual: return "select_individual";
        case CertFilterMode::ExcludePrivateKeysOnly: return "exclude_private_keys_only";
        case CertFilterMode::ExcludeSigningCerts: return "exclude_signing_certs";
        case CertFilterMode::ExcludeCertBundles: return "exclude_cert_bundles";
        case CertFilterMode::ManualReview: return "manual_review";
    }
    return "manual_review";
}

CertFilterMode CertFilter::mode_from_string(const std::string& s) {
    if (s == "include_all") return CertFilterMode::IncludeAll;
    if (s == "exclude_all") return CertFilterMode::ExcludeAll;
    if (s == "select_individual") return CertFilterMode::SelectIndividual;
    if (s == "exclude_private_keys_only") return CertFilterMode::ExcludePrivateKeysOnly;
    if (s == "exclude_signing_certs") return CertFilterMode::ExcludeSigningCerts;
    if (s == "exclude_cert_bundles") return CertFilterMode::ExcludeCertBundles;
    return CertFilterMode::ManualReview;
}

std::string CertFilter::decision_to_string(CertDecision d) {
    switch (d) {
        case CertDecision::Include: return "include";
        case CertDecision::Exclude: return "exclude";
        case CertDecision::ManualApprove: return "manual_approve";
        case CertDecision::PendingReview: return "pending_review";
    }
    return "pending_review";
}

CertDecision CertFilter::decision_from_string(const std::string& s) {
    if (s == "include") return CertDecision::Include;
    if (s == "exclude") return CertDecision::Exclude;
    if (s == "manual_approve") return CertDecision::ManualApprove;
    return CertDecision::PendingReview;
}

static size_t count_substring(const std::string& text, const std::string& needle) {
    size_t count = 0, pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

static bool bytes_contain(const std::vector<uint8_t>& buf, const std::initializer_list<uint8_t>& seq) {
    if (buf.size() < seq.size()) return false;
    auto it = std::search(buf.begin(), buf.end(), seq.begin(), seq.end());
    return it != buf.end();
}

static bool contains_code_signing_oid(const std::vector<uint8_t>& buf) {
    return bytes_contain(buf, {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03});
}

std::optional<CertFinding> CertFilter::inspect_file(
    const std::string& local_path,
    const std::string& repo_path,
    const std::vector<uint8_t>& sample_bytes,
    uint64_t full_size_bytes) {

    std::string ext = path_utils::lower_extension(repo_path.empty() ? local_path : repo_path);
    bool by_ext = is_cert_extension(ext);

    std::string as_text(reinterpret_cast<const char*>(sample_bytes.data()), sample_bytes.size());
    bool has_enc_priv_pem =
        as_text.find("-----BEGIN ENCRYPTED PRIVATE KEY-----") != std::string::npos ||
        as_text.find("Proc-Type: 4,ENCRYPTED") != std::string::npos;
    bool has_priv_pem =
        has_enc_priv_pem ||
        as_text.find("-----BEGIN PRIVATE KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN RSA PRIVATE KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN EC PRIVATE KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN DSA PRIVATE KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN OPENSSH PRIVATE KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN PGP PRIVATE KEY BLOCK-----") != std::string::npos;

    bool has_pub_pem =
        as_text.find("-----BEGIN PUBLIC KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN RSA PUBLIC KEY-----") != std::string::npos ||
        as_text.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") != std::string::npos ||
        as_text.find("ssh-rsa ") == 0 ||
        as_text.find("ssh-ed25519 ") == 0 ||
        as_text.find("ecdsa-sha2-nistp") == 0;

    bool has_csr_pem =
        as_text.find("-----BEGIN CERTIFICATE REQUEST-----") != std::string::npos ||
        as_text.find("-----BEGIN NEW CERTIFICATE REQUEST-----") != std::string::npos;

    size_t cert_pem_count = count_substring(as_text, "-----BEGIN CERTIFICATE-----");
    bool has_cert_pem = cert_pem_count > 0;
    bool has_pkcs7_pem = as_text.find("-----BEGIN PKCS7-----") != std::string::npos;
    bool has_cms_pem = as_text.find("-----BEGIN CMS-----") != std::string::npos;

    bool is_jks_magic = sample_bytes.size() >= 4 &&
        sample_bytes[0] == 0xFE && sample_bytes[1] == 0xED &&
        sample_bytes[2] == 0xFE && sample_bytes[3] == 0xED;
    bool is_jceks_magic = sample_bytes.size() >= 4 &&
        sample_bytes[0] == 0xCE && sample_bytes[1] == 0xCE &&
        sample_bytes[2] == 0xCE && sample_bytes[3] == 0xCE;
    bool is_mobileprov_xml = as_text.find("ProvisionedDevices") != std::string::npos &&
                             as_text.find("TeamIdentifier") != std::string::npos;
    bool is_der_seq = !sample_bytes.empty() && sample_bytes[0] == 0x30;
    bool has_cs_oid = contains_code_signing_oid(sample_bytes);
    bool has_pkcs12_oid = is_der_seq && bytes_contain(sample_bytes, {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C});
    bool has_pkcs8_magic = is_der_seq && ext == ".p8";

    bool by_content = has_priv_pem || has_pub_pem || has_csr_pem || has_cert_pem ||
                      has_pkcs7_pem || has_cms_pem || is_jks_magic || is_jceks_magic ||
                      is_mobileprov_xml || has_pkcs12_oid;

    if (!by_ext && !by_content) {
        return std::nullopt;
    }

    CertFinding f;
    f.id = "cert_" + crypto::sha256_hex(repo_path).substr(0, 12);
    f.local_path = local_path;
    f.repo_path = repo_path;
    f.extension = ext;
    f.size_bytes = full_size_bytes;
    f.detected_by_content = by_content;
    f.detected_by_extension = by_ext;
    f.content_readable = !sample_bytes.empty() && (has_priv_pem || has_pub_pem || has_csr_pem || has_cert_pem || has_pkcs7_pem || has_cms_pem || is_mobileprov_xml);
    f.detected_format = "Unknown";
    f.encryption_status = "Undetermined";

    if (has_priv_pem || has_pkcs8_magic) {
        f.category = CertCategory::PrivateKey;
        f.contains_private_key = true;
        f.severity = "critical";
        if (has_priv_pem) {
            f.detected_format = as_text.find("OPENSSH") != std::string::npos ? "OpenSSH Private Key" :
                                as_text.find("PGP") != std::string::npos ? "PGP Private Key" : "PEM Private Key";
            f.encryption_status = has_enc_priv_pem ? "Encrypted" : "Unencrypted";
            f.reason = "PEM-encoded private key block detected by content inspection.";
        } else {
            f.detected_format = "PKCS#8 (.p8)";
            f.encryption_status = "Undetermined";
            f.content_readable = false;
            f.reason = "PKCS#8 private key container (.p8) detected.";
        }
        f.warning = "HIGH-SEVERITY: This file contains private key material. Key contents are redacted and must never be published.";
    } else if (is_jks_magic || is_jceks_magic || has_pkcs12_oid ||
               ext == ".pfx" || ext == ".p12" || ext == ".jks" || ext == ".keystore" || ext == ".p11") {
        f.category = CertCategory::PrivateKeyContainer;
        f.contains_private_key = true;
        f.severity = "critical";
        f.encryption_status = "Password-protected container";
        f.content_readable = false;
        if (has_pkcs12_oid || ext == ".pfx" || ext == ".p12") {
            f.detected_format = "PKCS#12";
            f.reason = "PKCS#12 private-key container (.pfx/.p12) detected.";
        } else if (is_jks_magic || is_jceks_magic || ext == ".jks" || ext == ".keystore") {
            f.detected_format = is_jceks_magic ? "Java KeyStore (JCEKS)" : "Java KeyStore (JKS)";
            f.reason = "Java KeyStore signing container detected.";
        } else {
            f.detected_format = "Key Container";
            f.reason = "Cryptographic key container detected.";
        }
        f.warning = "HIGH-SEVERITY: Keystore/container files commonly hold private signing keys. Contents are not displayed.";
    } else if (ext == ".mobileprovision" || is_mobileprov_xml) {
        f.category = CertCategory::ApplicationSigningMaterial;
        f.contains_private_key = false;
        f.severity = "high";
        f.detected_format = "Apple MobileProvision (CMS/XML)";
        f.encryption_status = "Signed plist";
        f.reason = "Application provisioning/signing profile detected.";
        f.warning = "Application signing material may expose team identifiers, entitlements, or device UDIDs.";
    } else if (has_cs_oid || ext == ".spc" || ext == ".p7s") {
        f.category = CertCategory::CodeSigningCertificate;
        f.contains_private_key = false;
        f.severity = "medium";
        f.detected_format = (ext == ".p7s") ? "PKCS#7 Signature" : (is_der_seq ? "DER / X.509" : "Certificate");
        f.encryption_status = "Not applicable";
        f.reason = has_cs_oid
            ? "Certificate contains Code Signing Extended Key Usage OID (1.3.6.1.5.5.7.3.3)."
            : "Code-signing certificate/signature file detected.";
    } else if (has_csr_pem || ext == ".csr" || ext == ".p10") {
        f.category = CertCategory::CertificateSigningRequest;
        f.contains_private_key = false;
        f.severity = "info";
        f.detected_format = has_csr_pem ? "PEM CSR" : "PKCS#10 CSR";
        f.encryption_status = "Not applicable";
        f.reason = "Certificate Signing Request (CSR) — does not contain a private key.";
    } else if (cert_pem_count > 1 || has_pkcs7_pem || has_cms_pem || ext == ".p7b" || ext == ".p7c" || ext == ".sst") {
        f.category = CertCategory::CertificateChain;
        f.contains_private_key = false;
        f.severity = "info";
        f.detected_format = cert_pem_count > 1 ? "PEM Certificate Bundle" : "PKCS#7 / CMS Bundle";
        f.encryption_status = "Not applicable";
        f.reason = cert_pem_count > 1
            ? ("Certificate bundle/chain containing " + std::to_string(cert_pem_count) + " PEM certificates.")
            : "Certificate chain or store bundle detected.";
    } else if (has_cert_pem || (is_der_seq && (ext == ".cer" || ext == ".crt" || ext == ".der"))) {
        f.category = CertCategory::PublicCertificate;
        f.contains_private_key = false;
        f.severity = "info";
        f.detected_format = has_cert_pem ? "PEM X.509" : "DER X.509";
        f.encryption_status = "Not applicable";
        f.reason = has_cert_pem
            ? "Single public X.509 PEM certificate (no private key block found)."
            : "DER-encoded public X.509 certificate.";
    } else if (has_pub_pem || ext == ".pub") {
        f.category = CertCategory::PublicKey;
        f.contains_private_key = false;
        f.severity = "info";
        f.detected_format = as_text.find("ssh-") == 0 ? "OpenSSH Public Key" : "PEM Public Key";
        f.encryption_status = "Not applicable";
        f.reason = "Public key file (safe to share if intended).";
    } else if (ext == ".key" || ext == ".p8") {
        f.category = CertCategory::PrivateKey;
        f.contains_private_key = true;
        f.severity = "critical";
        f.detected_format = ext == ".p8" ? "PKCS#8" : "Key File";
        f.encryption_status = "Undetermined";
        f.content_readable = false;
        f.reason = "Private key file extension detected; treat as sensitive cryptographic material.";
        f.warning = "HIGH-SEVERITY: Private key extension detected. Contents are never shown in logs or previews.";
    } else {
        f.category = CertCategory::UnknownCryptographicFile;
        f.contains_private_key = false;
        f.severity = "medium";
        f.detected_format = ext.empty() ? "Unknown" : ext.substr(1);
        f.encryption_status = "Undetermined";
        f.content_readable = false;
        f.reason = "Unclassified certificate/cryptographic file — manual review recommended.";
    }

    return f;
}

CertDecision CertFilter::evaluate_decision(
    const CertFinding& finding,
    CertFilterMode mode,
    const std::unordered_map<std::string, CertDecision>& manual_overrides) {

    if (auto it = manual_overrides.find(finding.repo_path); it != manual_overrides.end()) {
        return it->second;
    }

    switch (mode) {
        case CertFilterMode::IncludeAll:
            return CertDecision::Include;
        case CertFilterMode::ExcludeAll:
            return CertDecision::Exclude;
        case CertFilterMode::SelectIndividual:
            return CertDecision::PendingReview;
        case CertFilterMode::ExcludePrivateKeysOnly:
            return finding.contains_private_key ? CertDecision::Exclude : CertDecision::Include;
        case CertFilterMode::ExcludeSigningCerts:
            if (finding.contains_private_key ||
                finding.category == CertCategory::CodeSigningCertificate ||
                finding.category == CertCategory::ApplicationSigningMaterial) {
                return CertDecision::Exclude;
            }
            return CertDecision::Include;
        case CertFilterMode::ExcludeCertBundles:
            if (finding.category == CertCategory::CertificateChain ||
                finding.category == CertCategory::PrivateKeyContainer) {
                return CertDecision::Exclude;
            }
            return CertDecision::Include;
        case CertFilterMode::ManualReview:
        default:
            return CertDecision::PendingReview;
    }
}

CertSummary CertFilter::summarize(const std::vector<CertFinding>& findings) {
    CertSummary s;
    for (const auto& f : findings) {
        s.detected_certificate_files++;
        if (f.contains_private_key ||
            f.category == CertCategory::PrivateKey ||
            f.category == CertCategory::PrivateKeyContainer) {
            s.detected_private_key_files++;
        }
        if (f.category == CertCategory::UnknownCryptographicFile) {
            s.unknown_crypto_files++;
        }
        switch (f.decision) {
            case CertDecision::Include: s.included_files++; break;
            case CertDecision::Exclude: s.excluded_files++; break;
            case CertDecision::ManualApprove: s.manually_approved_files++; break;
            case CertDecision::PendingReview: s.pending_review_files++; break;
        }
    }
    return s;
}

nlohmann::json CertFilter::finding_to_json(const CertFinding& f) {
    return {
        {"id", f.id},
        {"local_path", f.local_path},
        {"repo_path", f.repo_path},
        {"extension", f.extension},
        {"size_bytes", f.size_bytes},
        {"category", category_to_string(f.category)},
        {"contains_private_key", f.contains_private_key},
        {"detected_by_content", f.detected_by_content},
        {"detected_by_extension", f.detected_by_extension},
        {"detected_format", f.detected_format},
        {"encryption_status", f.encryption_status},
        {"content_readable", f.content_readable},
        {"severity", f.severity},
        {"reason", f.reason},
        {"warning", f.warning},
        {"decision", decision_to_string(f.decision)}
    };
}

nlohmann::json CertFilter::summary_to_json(const CertSummary& s) {
    return {
        {"detected_certificate_files", s.detected_certificate_files},
        {"detected_private_key_files", s.detected_private_key_files},
        {"included_files", s.included_files},
        {"excluded_files", s.excluded_files},
        {"manually_approved_files", s.manually_approved_files},
        {"unknown_crypto_files", s.unknown_crypto_files},
        {"pending_review_files", s.pending_review_files}
    };
}

}
