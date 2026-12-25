#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace gitload::readme {

struct BadgeDef {
    std::string id;
    std::string label;
    std::string logo;
    std::string color;
    std::string category; // language | framework | platform | tool | database | status | license
    std::string default_url;
};

struct ReadmeTemplate {
    std::string id;
    std::string name;
    std::string description;
    std::string markdown;
};

class ReadmeEngine {
public:
    static std::vector<BadgeDef> get_badge_catalog(const std::string& query = "");
    static std::string build_badge_markdown(const std::string& label,
                                            const std::string& message,
                                            const std::string& color,
                                            const std::string& logo,
                                            const std::string& style = "flat-square",
                                            const std::string& link_url = "");
    static std::vector<ReadmeTemplate> get_templates();
    static nlohmann::json catalog_to_json(const std::string& query = "");
    static nlohmann::json templates_to_json();
};

} // namespace gitload::readme
