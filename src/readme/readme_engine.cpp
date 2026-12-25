#include "readme/readme_engine.h"
#include "core/http_client.h"
#include "core/path_utils.h"

namespace gitload::readme {

static const std::vector<BadgeDef>& all_badges() {
    static const std::vector<BadgeDef> kBadges = {
        {"cpp", "C++20", "cplusplus", "00599C", "language", "https://isocpp.org/"},
        {"c", "C", "c", "A8B9CC", "language", "https://en.cppreference.com/w/c"},
        {"python", "Python", "python", "3776AB", "language", "https://www.python.org/"},
        {"typescript", "TypeScript", "typescript", "3178C6", "language", "https://www.typescriptlang.org/"},
        {"javascript", "JavaScript", "javascript", "F7DF1E", "language", "https://developer.mozilla.org/en-US/docs/Web/JavaScript"},
        {"rust", "Rust", "rust", "000000", "language", "https://www.rust-lang.org/"},
        {"go", "Go", "go", "00ADD8", "language", "https://go.dev/"},
        {"csharp", "C#", "dotnet", "512BD4", "language", "https://dotnet.microsoft.com/"},
        {"java", "Java", "openjdk", "ED8B00", "language", "https://openjdk.org/"},
        {"kotlin", "Kotlin", "kotlin", "7F52FF", "language", "https://kotlinlang.org/"},
        {"swift", "Swift", "swift", "F05138", "language", "https://swift.org/"},
        {"lua", "Lua", "lua", "2C2D72", "language", "https://www.lua.org/"},
        {"react", "React", "react", "61DAFB", "framework", "https://react.dev/"},
        {"nextjs", "Next.js", "nextdotjs", "000000", "framework", "https://nextjs.org/"},
        {"vue", "Vue.js", "vuedotjs", "4FC08D", "framework", "https://vuejs.org/"},
        {"svelte", "Svelte", "svelte", "FF3E00", "framework", "https://svelte.dev/"},
        {"nodejs", "Node.js", "nodedotjs", "339933", "framework", "https://nodejs.org/"},
        {"fastapi", "FastAPI", "fastapi", "009688", "framework", "https://fastapi.tiangolo.com/"},
        {"django", "Django", "django", "092E20", "framework", "https://www.djangoproject.com/"},
        {"qt", "Qt", "qt", "41CD52", "framework", "https://www.qt.io/"},
        {"windows", "Windows 10/11", "windows", "0078D4", "platform", "https://www.microsoft.com/windows"},
        {"linux", "Linux", "linux", "FCC624", "platform", "https://www.kernel.org/"},
        {"macos", "macOS", "apple", "000000", "platform", "https://www.apple.com/macos/"},
        {"android", "Android", "android", "3DDC84", "platform", "https://developer.android.com/"},
        {"docker", "Docker", "docker", "2496ED", "tool", "https://www.docker.com/"},
        {"kubernetes", "Kubernetes", "kubernetes", "326CE5", "tool", "https://kubernetes.io/"},
        {"cmake", "CMake", "cmake", "064F8C", "tool", "https://cmake.org/"},
        {"vite", "Vite", "vite", "646CFF", "tool", "https://vitejs.dev/"},
        {"git", "Git", "git", "F05032", "tool", "https://git-scm.com/"},
        {"github", "GitHub", "github", "181717", "tool", "https://github.com/"},
        {"github-actions", "GitHub Actions", "githubactions", "2088FF", "tool", "https://github.com/features/actions"},
        {"sqlite", "SQLite", "sqlite", "003B57", "database", "https://www.sqlite.org/"},
        {"postgres", "PostgreSQL", "postgresql", "4169E1", "database", "https://www.postgresql.org/"},
        {"redis", "Redis", "redis", "DC382D", "database", "https://redis.io/"},
        {"mongodb", "MongoDB", "mongodb", "47A248", "database", "https://www.mongodb.com/"},
        {"mysql", "MySQL", "mysql", "4479A1", "database", "https://www.mysql.com/"},
        {"build-passing", "build", "githubactions", "238636", "status", ""},
        {"version", "release", "github", "2F81F7", "status", ""},
        {"security", "security", "letsencrypt", "238636", "status", ""},
        {"license-mit", "license", "opensourceinitiative", "2F81F7", "license", "LICENSE"},
        {"license-apache", "license", "apache", "D22128", "license", "LICENSE"},
        {"license-gpl", "license", "gnu", "A42E2B", "license", "LICENSE"}
    };
    return kBadges;
}

std::vector<BadgeDef> ReadmeEngine::get_badge_catalog(const std::string& query) {
    std::string q = path_utils::to_lower_ascii(path_utils::trim(query));
    if (q.empty()) return all_badges();
    std::vector<BadgeDef> out;
    for (const auto& b : all_badges()) {
        if (path_utils::to_lower_ascii(b.label).find(q) != std::string::npos ||
            path_utils::to_lower_ascii(b.id).find(q) != std::string::npos ||
            path_utils::to_lower_ascii(b.category).find(q) != std::string::npos ||
            path_utils::to_lower_ascii(b.logo).find(q) != std::string::npos) {
            out.push_back(b);
        }
    }
    return out;
}

static std::string shields_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '-') out += "--";
        else if (c == '_') out += "__";
        else if (c == ' ') out += "%20";
        else out.push_back(c);
    }
    return out;
}

std::string ReadmeEngine::build_badge_markdown(const std::string& label,
                                               const std::string& message,
                                               const std::string& color,
                                               const std::string& logo,
                                               const std::string& style,
                                               const std::string& link_url) {
    std::string clean_color = color;
    if (!clean_color.empty() && clean_color.front() == '#') clean_color.erase(clean_color.begin());
    std::string spec = shields_escape(label);
    if (!message.empty()) spec += "-" + shields_escape(message);
    spec += "-" + (clean_color.empty() ? "2F81F7" : clean_color);

    std::string url = "https://img.shields.io/badge/" + spec + "?style=" + core::HttpClient::url_encode(style);
    if (!logo.empty()) {
        url += "&logo=" + core::HttpClient::url_encode(logo) + "&logoColor=white";
    }
    std::string img = "![" + label + (message.empty() ? "" : (": " + message)) + "](" + url + ")";
    if (!link_url.empty()) {
        return "[" + img + "](" + link_url + ")";
    }
    return img;
}

std::vector<ReadmeTemplate> ReadmeEngine::get_templates() {
    return {
        {"standard_app", "Desktop / CLI Application", "Structured README with features, install, build, and license.",
         "# Project Name\n\nShort, precise description of what the application does.\n\n## Features\n\n- Feature one\n- Feature two\n\n## Installation\n\nDownload the latest installer from Releases.\n\n## Build from Source\n\n```bash\ncmake -B build -DCMAKE_BUILD_TYPE=Release\ncmake --build build --parallel\n```\n\n## License\n\nMIT\n"},
        {"library", "Library / SDK", "Documentation layout with API usage and tests.",
         "# Library Name\n\n## Overview\n\nWhat problem this library solves.\n\n## Quick Start\n\n```cpp\n// Example usage\n```\n\n## Testing\n\n```bash\nctest --test-dir build --output-on-failure\n```\n\n## License\n\nMIT\n"},
        {"web_service", "Web App / API Service", "Service setup, environment variables, and endpoints.",
         "# Service Name\n\n## Configuration\n\n| Variable | Required | Description |\n|---|---|---|\n| `PORT` | No | Listening port |\n\n## Development\n\n```bash\nnpm install\nnpm run dev\n```\n\n## Security\n\nNever commit `.env` files or API keys.\n"},
        {"release_notes", "Minimal Release Notes", "Compact changelog section template.",
         "# v1.0.0\n\n## Added\n- Initial production release.\n\n## Verification\n- SHA-256 checksums included in `SHA256SUMS.txt`.\n- Cryptographic signature included in `SHA256SUMS.txt.sig`.\n"},
        {"collapsible_faq", "FAQ with Collapsible Sections", "Safe HTML <details> block template.",
         "# Documentation\n\n<details>\n<summary>How do I build locally?</summary>\n\nRun `cmake -B build && cmake --build build`.\n\n</details>\n"}
    };
}

nlohmann::json ReadmeEngine::catalog_to_json(const std::string& query) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& b : get_badge_catalog(query)) {
        arr.push_back({
            {"id", b.id},
            {"label", b.label},
            {"logo", b.logo},
            {"color", b.color},
            {"category", b.category},
            {"default_url", b.default_url}
        });
    }
    return arr;
}

nlohmann::json ReadmeEngine::templates_to_json() {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& t : get_templates()) {
        arr.push_back({
            {"id", t.id},
            {"name", t.name},
            {"description", t.description},
            {"markdown", t.markdown}
        });
    }
    return arr;
}

} // namespace gitload::readme
