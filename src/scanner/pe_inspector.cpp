#include "scanner/pe_inspector.h"
#include "core/path_utils.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>

namespace gitload::scanner {

namespace {

uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

struct SectionRange {
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_pointer = 0;
    uint32_t raw_size = 0;
};

std::string machine_name(uint16_t m) {
    switch (m) {
        case 0x8664: return "x64";
        case 0x014C: return "x86";
        case 0xAA64: return "ARM64";
        case 0x01C0:
        case 0x01C4: return "ARM";
        case 0x0200: return "IA64";
        default: return "Unknown";
    }
}

std::string subsystem_label(uint16_t s) {
    switch (s) {
        case 1: return "Windows Native Driver";
        case 2: return "Windows GUI";
        case 3: return "Windows Console";
        case 5: return "OS/2 Console";
        case 7: return "POSIX Console";
        case 9: return "Windows CE GUI";
        case 10: return "EFI Application";
        case 11: return "EFI Boot Service Driver";
        case 12: return "EFI Runtime Driver";
        case 13: return "EFI ROM";
        case 14: return "Xbox";
        case 16: return "Windows Boot Application";
        default: return "Unknown";
    }
}

std::string format_unix_utc(uint32_t ts) {
    if (ts == 0) return "";
    std::time_t t = static_cast<std::time_t>(ts);
    std::tm tm_buf{};
    if (gmtime_s(&tm_buf, &t) != 0) return "";
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                  tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    return std::string(buf);
}

bool contains_local_user_path(const std::string& p) {
    if (p.empty()) return false;
    std::string l = path_utils::to_lower_ascii(p);
    if (l.find(":\\users\\") != std::string::npos) return true;
    if (l.find(":/users/") != std::string::npos) return true;
    if (l.find("/users/") != std::string::npos) return true;
    if (l.find("/home/") != std::string::npos) return true;
    if (l.find("c:\\documents and settings\\") != std::string::npos) return true;
    return false;
}

bool translate_rva(uint32_t rva,
                   uint32_t size_of_headers,
                   const std::vector<SectionRange>& sections,
                   uint64_t& out_file_off) {
    if (rva < size_of_headers) {
        out_file_off = rva;
        return true;
    }
    for (const auto& s : sections) {
        uint32_t span = std::max(s.virtual_size, s.raw_size);
        if (span == 0) continue;
        uint64_t start = s.virtual_address;
        uint64_t end = start + span;
        if (rva >= start && rva < end) {
            uint64_t delta = static_cast<uint64_t>(rva) - start;
            if (delta < s.raw_size) {
                out_file_off = static_cast<uint64_t>(s.raw_pointer) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

PeInfo parse_pe_impl(uint64_t file_size,
                     const std::function<bool(uint64_t, uint8_t*, size_t)>& read_at) {
    PeInfo info;
    if (file_size < 64) {
        info.parse_error = "File too small for DOS header.";
        return info;
    }

    uint8_t dos[64]{};
    if (!read_at(0, dos, sizeof(dos))) {
        info.parse_error = "Failed to read DOS header.";
        return info;
    }
    if (read_u16_le(dos) != 0x5A4D) {
        info.parse_error = "Missing MZ signature.";
        return info;
    }

    uint32_t e_lfanew = read_u32_le(dos + 0x3C);
    if (e_lfanew < 64 || static_cast<uint64_t>(e_lfanew) + 24 > file_size) {
        info.parse_error = "Invalid PE header offset.";
        return info;
    }

    uint8_t nt_fixed[24]{};
    if (!read_at(e_lfanew, nt_fixed, sizeof(nt_fixed))) {
        info.parse_error = "Failed to read NT headers.";
        return info;
    }
    if (nt_fixed[0] != 'P' || nt_fixed[1] != 'E' || nt_fixed[2] != 0 || nt_fixed[3] != 0) {
        info.parse_error = "Missing PE signature.";
        return info;
    }

    info.is_pe = true;
    info.machine_raw = read_u16_le(nt_fixed + 4);
    info.machine_arch = machine_name(info.machine_raw);
    info.section_count = read_u16_le(nt_fixed + 6);
    info.timestamp = read_u32_le(nt_fixed + 8);
    info.timestamp_iso = format_unix_utc(info.timestamp);
    uint16_t opt_size = read_u16_le(nt_fixed + 20);

    uint64_t opt_off = static_cast<uint64_t>(e_lfanew) + 24;
    if (opt_size < 96 || opt_off + opt_size > file_size) {
        info.parse_error = "Invalid optional header size.";
        return info;
    }

    size_t read_opt = std::min<size_t>(opt_size, 512);
    std::vector<uint8_t> opt(read_opt);
    if (!read_at(opt_off, opt.data(), read_opt)) {
        info.parse_error = "Failed to read optional header.";
        return info;
    }

    uint16_t magic = read_u16_le(opt.data());
    uint32_t size_of_headers = read_u32_le(opt.data() + 60);
    size_t dir_off = 0;
    uint32_t num_dirs = 0;

    if (magic == 0x10B) {
        info.is_64bit = false;
        if (opt.size() < 96) {
            info.parse_error = "Truncated PE32 optional header.";
            return info;
        }
        info.subsystem_raw = read_u16_le(opt.data() + 68);
        num_dirs = read_u32_le(opt.data() + 92);
        dir_off = 96;
    } else if (magic == 0x20B) {
        info.is_64bit = true;
        if (opt.size() < 112) {
            info.parse_error = "Truncated PE32+ optional header.";
            return info;
        }
        info.subsystem_raw = read_u16_le(opt.data() + 68);
        num_dirs = read_u32_le(opt.data() + 108);
        dir_off = 112;
    } else {
        info.parse_error = "Unsupported PE optional header magic.";
        return info;
    }

    info.subsystem_name = subsystem_label(info.subsystem_raw);
    num_dirs = std::min<uint32_t>(num_dirs, 16);

    auto get_dir = [&](uint32_t idx, uint32_t& rva, uint32_t& sz) -> bool {
        if (idx >= num_dirs) return false;
        size_t pos = dir_off + static_cast<size_t>(idx) * 8;
        if (pos + 8 > opt.size()) return false;
        rva = read_u32_le(opt.data() + pos);
        sz = read_u32_le(opt.data() + pos + 4);
        return true;
    };

    uint32_t sec_off_val = 0, sec_size_val = 0;
    if (get_dir(4, sec_off_val, sec_size_val) && sec_off_val > 0 && sec_size_val > 0) {
        if (static_cast<uint64_t>(sec_off_val) + sec_size_val <= file_size) {
            info.has_authenticode = true;
            info.authenticode_size = sec_size_val;
        }
    }

    uint16_t max_sections = std::min<uint16_t>(info.section_count, 96);
    uint64_t sect_table_off = opt_off + opt_size;
    std::vector<SectionRange> sections;
    sections.reserve(max_sections);
    for (uint16_t i = 0; i < max_sections; ++i) {
        uint64_t sh_off = sect_table_off + static_cast<uint64_t>(i) * 40;
        if (sh_off + 40 > file_size) break;
        uint8_t sh[40]{};
        if (!read_at(sh_off, sh, sizeof(sh))) break;
        SectionRange sr;
        sr.virtual_size = read_u32_le(sh + 8);
        sr.virtual_address = read_u32_le(sh + 12);
        sr.raw_size = read_u32_le(sh + 16);
        sr.raw_pointer = read_u32_le(sh + 20);
        sections.push_back(sr);
    }

    uint32_t dbg_rva = 0, dbg_size = 0;
    if (get_dir(6, dbg_rva, dbg_size) && dbg_rva > 0 && dbg_size >= 28) {
        uint64_t dbg_file_off = 0;
        if (translate_rva(dbg_rva, size_of_headers, sections, dbg_file_off)) {
            info.has_debug_directory = true;
            uint32_t entry_count = std::min<uint32_t>(dbg_size / 28, 16);
            for (uint32_t i = 0; i < entry_count; ++i) {
                uint64_t entry_off = dbg_file_off + static_cast<uint64_t>(i) * 28;
                if (entry_off + 28 > file_size) break;
                uint8_t entry[28]{};
                if (!read_at(entry_off, entry, sizeof(entry))) break;
                uint32_t type = read_u32_le(entry + 12);
                uint32_t data_size = read_u32_le(entry + 16);
                uint32_t addr_rva = read_u32_le(entry + 20);
                uint32_t ptr_raw = read_u32_le(entry + 24);
                if (type != 2 || data_size < 16) continue;

                uint64_t cv_off = 0;
                if (ptr_raw > 0 && static_cast<uint64_t>(ptr_raw) + 16 <= file_size) {
                    cv_off = ptr_raw;
                } else if (addr_rva > 0) {
                    if (!translate_rva(addr_rva, size_of_headers, sections, cv_off)) continue;
                } else {
                    continue;
                }

                uint32_t read_len = std::min<uint32_t>(data_size, 1024);
                if (cv_off + read_len > file_size) {
                    if (cv_off >= file_size) continue;
                    read_len = static_cast<uint32_t>(file_size - cv_off);
                }
                if (read_len < 16) continue;

                std::vector<uint8_t> cv(read_len);
                if (!read_at(cv_off, cv.data(), read_len)) continue;

                size_t path_start = 0;
                if (read_len >= 25 && std::memcmp(cv.data(), "RSDS", 4) == 0) {
                    path_start = 24;
                } else if (read_len >= 17 && std::memcmp(cv.data(), "NB10", 4) == 0) {
                    path_start = 16;
                } else {
                    continue;
                }

                std::string pdb;
                for (size_t k = path_start; k < cv.size(); ++k) {
                    if (cv[k] == 0) break;
                    if (cv[k] >= 0x20 && cv[k] < 0x7F) {
                        pdb.push_back(static_cast<char>(cv[k]));
                    } else if (cv[k] >= 0x80) {
                        pdb.push_back(static_cast<char>(cv[k]));
                    } else {
                        break;
                    }
                }
                if (!pdb.empty()) {
                    info.pdb_path = std::move(pdb);
                    info.pdb_leaks_local_path = contains_local_user_path(info.pdb_path);
                    break;
                }
            }
        }
    }

    return info;
}

}

bool PeInspector::is_pe_extension(const std::string& ext_lower) {
    static const std::array<const char*, 6> kExts = {".exe", ".dll", ".sys", ".drv", ".ocx", ".efi"};
    for (const char* e : kExts) {
        if (ext_lower == e) return true;
    }
    return false;
}

PeInfo PeInspector::inspect_file(const std::string& local_path) {
    PeInfo info;
    std::ifstream ifs(path_utils::utf8_to_wide(local_path), std::ios::binary | std::ios::ate);
    if (!ifs) {
        info.parse_error = "Failed to open file for PE inspection.";
        return info;
    }
    std::streamoff sz = ifs.tellg();
    if (sz <= 0) {
        info.parse_error = "Empty file.";
        return info;
    }
    uint64_t file_size = static_cast<uint64_t>(sz);
    auto read_at = [&ifs](uint64_t off, uint8_t* dst, size_t len) -> bool {
        ifs.clear();
        ifs.seekg(static_cast<std::streamoff>(off), std::ios::beg);
        if (!ifs) return false;
        ifs.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
        return static_cast<size_t>(ifs.gcount()) == len;
    };
    return parse_pe_impl(file_size, read_at);
}

PeInfo PeInspector::inspect_bytes(const std::vector<uint8_t>& bytes) {
    uint64_t file_size = bytes.size();
    auto read_at = [&bytes](uint64_t off, uint8_t* dst, size_t len) -> bool {
        if (off > bytes.size() || len > bytes.size() - off) return false;
        std::memcpy(dst, bytes.data() + off, len);
        return true;
    };
    return parse_pe_impl(file_size, read_at);
}

nlohmann::json PeInspector::to_json(const PeInfo& info) {
    return {
        {"is_pe", info.is_pe},
        {"is_64bit", info.is_64bit},
        {"machine_arch", info.machine_arch},
        {"subsystem_name", info.subsystem_name},
        {"timestamp", info.timestamp},
        {"timestamp_iso", info.timestamp_iso},
        {"section_count", info.section_count},
        {"has_authenticode", info.has_authenticode},
        {"authenticode_size", info.authenticode_size},
        {"has_debug_directory", info.has_debug_directory},
        {"pdb_path", info.pdb_path},
        {"pdb_leaks_local_path", info.pdb_leaks_local_path},
        {"parse_error", info.parse_error}
    };
}

}
