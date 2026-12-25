#include "diff/diff_engine.h"
#include "diagnostics/logger.h"

#include <algorithm>
#include <sstream>
#include <unordered_map>

namespace gitload::diff {

static std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> out;
    if (s.empty()) return out;
    std::istringstream iss(s);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        out.push_back(std::move(line));
    }
    return out;
}

static std::string maybe_redact(const std::string& line, bool redact) {
    if (!redact) return line;
    return diagnostics::Logger::redact_secrets(line);
}

std::vector<DiffLine> DiffEngine::compute_line_diff(const std::string& before,
                                                    const std::string& after,
                                                    bool redact_secrets) {
    auto a = split_lines(before);
    auto b = split_lines(after);
    const int n = static_cast<int>(a.size());
    const int m = static_cast<int>(b.size());

    std::vector<DiffLine> result;
    if (n == 0 && m == 0) return result;

    // Fallback for very large files to keep O(ND) bounded
    if (n + m > 2000) {
        for (int i = 0; i < std::min(n, 200); ++i) {
            result.push_back({'-', i + 1, 0, maybe_redact(a[i], redact_secrets)});
        }
        for (int j = 0; j < std::min(m, 200); ++j) {
            result.push_back({'+', 0, j + 1, b[j]});
        }
        return result;
    }

    // Standard Myers O(ND) shortest edit script
    const int max_d = n + m;
    const int offset = max_d;
    std::vector<int> v(static_cast<size_t>(2 * max_d + 1), 0);
    std::vector<std::vector<int>> trace;

    int found_d = -1;
    for (int d = 0; d <= max_d; ++d) {
        trace.push_back(v);
        for (int k = -d; k <= d; k += 2) {
            int x;
            if (k == -d || (k != d && v[static_cast<size_t>(k - 1 + offset)] < v[static_cast<size_t>(k + 1 + offset)])) {
                x = v[static_cast<size_t>(k + 1 + offset)];
            } else {
                x = v[static_cast<size_t>(k - 1 + offset)] + 1;
            }
            int y = x - k;
            while (x < n && y < m && a[static_cast<size_t>(x)] == b[static_cast<size_t>(y)]) {
                ++x; ++y;
            }
            v[static_cast<size_t>(k + offset)] = x;
            if (x >= n && y >= m) {
                found_d = d;
                break;
            }
        }
        if (found_d >= 0) break;
    }

    if (found_d < 0) return result;

    // Backtrack
    int x = n, y = m;
    for (int d = found_d; d >= 0; --d) {
        const auto& prev = trace[static_cast<size_t>(d)];
        int k = x - y;
        int prev_k;
        if (k == -d || (k != d && prev[static_cast<size_t>(k - 1 + offset)] < prev[static_cast<size_t>(k + 1 + offset)])) {
            prev_k = k + 1;
        } else {
            prev_k = k - 1;
        }
        int prev_x = prev[static_cast<size_t>(prev_k + offset)];
        int prev_y = prev_x - prev_k;

        while (x > prev_x && y > prev_y) {
            result.push_back({' ', x, y, maybe_redact(a[static_cast<size_t>(x - 1)], redact_secrets)});
            --x; --y;
        }
        if (d > 0) {
            if (x == prev_x) {
                result.push_back({'+', 0, y, b[static_cast<size_t>(y - 1)]});
                --y;
            } else {
                result.push_back({'-', x, 0, maybe_redact(a[static_cast<size_t>(x - 1)], redact_secrets)});
                --x;
            }
        }
    }
    std::reverse(result.begin(), result.end());
    return result;
}

std::string DiffEngine::to_unified_text(const std::string& path, const std::vector<DiffLine>& lines) {
    std::ostringstream oss;
    oss << "--- a/" << path << "\n+++ b/" << path << "\n";
    for (const auto& l : lines) {
        oss << l.type << l.text << "\n";
    }
    return oss.str();
}

FullDiffReport DiffEngine::build_report(
    const sanitizer::StagingManager& staging,
    const scanner::ScanReport& scan,
    const std::vector<std::string>& remote_deletes) {

    FullDiffReport report;
    report.cert_summary = scan.cert_summary;

    std::unordered_map<std::string, scanner::FilePurpose> purpose_map;
    for (const auto& fm : scan.files) {
        purpose_map[fm.repo_path] = fm.purpose;
    }

    for (const auto& f : scan.findings) {
        if (f.category == scanner::FindingCategory::Secret ||
            f.category == scanner::FindingCategory::SensitiveFile) {
            report.summary.sensitive_findings++;
        }
    }

    for (const auto& [rp, sf] : staging.files()) {
        report.summary.files_selected++;
        report.summary.total_original_size += sf.original_size;

        FileDiffReport fd;
        fd.original_path = sf.original_local_path;
        fd.destination_path = sf.repo_path;
        fd.original_size = sf.original_size;
        fd.final_size = sf.final_size;
        fd.operation = sanitizer::StagingManager::op_to_string(sf.op);
        fd.reason = sf.reason;
        fd.finding_ref = sf.finding_ref;
        fd.is_binary = sf.is_binary;

        if (sf.op == sanitizer::StagedOp::Excluded) {
            report.summary.files_excluded++;
            fd.status = "Excluded from publishing (original preserved locally).";
            auto pit = purpose_map.find(rp);
            if (pit != purpose_map.end() &&
                (pit->second == scanner::FilePurpose::Temporary ||
                 pit->second == scanner::FilePurpose::BuildArtifact ||
                 pit->second == scanner::FilePurpose::DevelopmentOnly)) {
                report.summary.unnecessary_files_excluded++;
            }
        } else {
            report.summary.files_included++;
            report.summary.final_publishing_size += sf.final_size;

            if (sf.op == sanitizer::StagedOp::Sanitized) {
                report.summary.files_modified++;
                report.summary.secrets_sanitized++;
                fd.status = "Sanitized in isolated staging.";
            } else if (sf.op == sanitizer::StagedOp::Modified) {
                report.summary.files_modified++;
                fd.status = "Modified in isolated staging.";
            } else if (sf.op == sanitizer::StagedOp::KeptDespiteWarning) {
                fd.status = "Kept despite warning (user decision).";
            } else {
                fd.status = "Included unchanged.";
            }

            if (!sf.is_binary && (sf.op == sanitizer::StagedOp::Sanitized || sf.op == sanitizer::StagedOp::Modified)) {
                auto orig = staging.read_original_text(rp);
                auto staged = staging.read_staged_text(rp);
                if (orig && staged && *orig != *staged) {
                    fd.lines = compute_line_diff(*orig, *staged, true);
                    fd.unified_text = to_unified_text(rp, fd.lines);
                }
            }
        }

        report.file_diffs.push_back(std::move(fd));
    }

    for (const auto& del : remote_deletes) {
        report.summary.files_deleted_remotely++;
        FileDiffReport fd;
        fd.destination_path = del;
        fd.operation = "remote_delete";
        fd.reason = "Remote file removed by selected publishing mode.";
        fd.status = "Will be deleted from target branch.";
        report.file_diffs.push_back(std::move(fd));
    }

    return report;
}

nlohmann::json DiffEngine::report_to_json(const FullDiffReport& r) {
    nlohmann::json diffs = nlohmann::json::array();
    for (const auto& fd : r.file_diffs) {
        nlohmann::json lines_arr = nlohmann::json::array();
        for (const auto& l : fd.lines) {
            lines_arr.push_back({
                {"type", std::string(1, l.type)},
                {"old_line", l.old_line},
                {"new_line", l.new_line},
                {"text", l.text}
            });
        }
        diffs.push_back({
            {"original_path", fd.original_path},
            {"destination_path", fd.destination_path},
            {"original_size", fd.original_size},
            {"final_size", fd.final_size},
            {"operation", fd.operation},
            {"reason", fd.reason},
            {"finding_ref", fd.finding_ref},
            {"status", fd.status},
            {"is_binary", fd.is_binary},
            {"lines", lines_arr},
            {"unified_text", fd.unified_text}
        });
    }
    return {
        {"summary", {
            {"files_selected", r.summary.files_selected},
            {"files_included", r.summary.files_included},
            {"files_excluded", r.summary.files_excluded},
            {"files_modified", r.summary.files_modified},
            {"sensitive_findings", r.summary.sensitive_findings},
            {"secrets_sanitized", r.summary.secrets_sanitized},
            {"unnecessary_files_excluded", r.summary.unnecessary_files_excluded},
            {"files_deleted_remotely", r.summary.files_deleted_remotely},
            {"total_original_size", r.summary.total_original_size},
            {"final_publishing_size", r.summary.final_publishing_size}
        }},
        {"certificate_summary", scanner::CertFilter::summary_to_json(r.cert_summary)},
        {"file_diffs", diffs}
    };
}

} // namespace gitload::diff
