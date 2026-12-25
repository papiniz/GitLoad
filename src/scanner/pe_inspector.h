#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace gitload::scanner {

struct PeInfo {
    bool is_pe = false;
    bool is_64bit = false;
    std::string machine_arch;
    uint16_t machine_raw = 0;
    uint16_t subsystem_raw = 0;
    std::string subsystem_name;
    uint32_t timestamp = 0;
    std::string timestamp_iso;
    uint16_t section_count = 0;
    bool has_authenticode = false;
    uint32_t authenticode_size = 0;
    bool has_debug_directory = false;
    std::string pdb_path;
    bool pdb_leaks_local_path = false;
    std::string parse_error;
};

class PeInspector {
public:
    static bool is_pe_extension(const std::string& ext_lower);
    static PeInfo inspect_file(const std::string& local_path);
    static PeInfo inspect_bytes(const std::vector<uint8_t>& bytes);
    static nlohmann::json to_json(const PeInfo& info);
};

}
