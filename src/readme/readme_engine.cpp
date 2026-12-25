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
        {"ruby", "Ruby", "ruby", "CC342D", "language", "https://www.ruby-lang.org/"},
        {"php", "PHP", "php", "777BB4", "language", "https://www.php.net/"},
        {"dart", "Dart", "dart", "0175C2", "language", "https://dart.dev/"},
        {"lua", "Lua", "lua", "2C2D72", "language", "https://www.lua.org/"},
        {"react", "React", "react", "61DAFB", "framework", "https://react.dev/"},
        {"nextjs", "Next.js", "nextdotjs", "000000", "framework", "https://nextjs.org/"},
        {"vue", "Vue.js", "vuedotjs", "4FC08D", "framework", "https://vuejs.org/"},
        {"angular", "Angular", "angular", "DD0031", "framework", "https://angular.dev/"},
        {"svelte", "Svelte", "svelte", "FF3E00", "framework", "https://svelte.dev/"},
        {"nodejs", "Node.js", "nodedotjs", "339933", "framework", "https://nodejs.org/"},
        {"express", "Express", "express", "000000", "framework", "https://expressjs.com/"},
        {"fastapi", "FastAPI", "fastapi", "009688", "framework", "https://fastapi.tiangolo.com/"},
        {"django", "Django", "django", "092E20", "framework", "https://www.djangoproject.com/"},
        {"flask", "Flask", "flask", "000000", "framework", "https://flask.palletsprojects.com/"},
        {"tailwindcss", "Tailwind CSS", "tailwindcss", "06B6D4", "framework", "https://tailwindcss.com/"},
        {"qt", "Qt", "qt", "41CD52", "framework", "https://www.qt.io/"},
        {"electron", "Electron", "electron", "47848F", "framework", "https://www.electronjs.org/"},
        {"flutter", "Flutter", "flutter", "02569B", "framework", "https://flutter.dev/"},
        {"windows", "Windows", "windows", "0078D4", "os", "https://www.microsoft.com/windows"},
        {"linux", "Linux", "linux", "FCC624", "os", "https://www.kernel.org/"},
        {"macos", "macOS", "apple", "000000", "os", "https://www.apple.com/macos/"},
        {"ubuntu", "Ubuntu", "ubuntu", "E95420", "os", "https://ubuntu.com/"},
        {"android", "Android", "android", "3DDC84", "platform", "https://developer.android.com/"},
        {"ios", "iOS", "ios", "000000", "platform", "https://developer.apple.com/ios/"},
        {"web", "Web", "googlechrome", "4285F4", "platform", ""},
        {"docker", "Docker", "docker", "2496ED", "platform", "https://www.docker.com/"},
        {"kubernetes", "Kubernetes", "kubernetes", "326CE5", "platform", "https://kubernetes.io/"},
        {"sqlite", "SQLite", "sqlite", "003B57", "database", "https://www.sqlite.org/"},
        {"postgres", "PostgreSQL", "postgresql", "4169E1", "database", "https://www.postgresql.org/"},
        {"mysql", "MySQL", "mysql", "4479A1", "database", "https://www.mysql.com/"},
        {"redis", "Redis", "redis", "DC382D", "database", "https://redis.io/"},
        {"mongodb", "MongoDB", "mongodb", "47A248", "database", "https://www.mongodb.com/"},
        {"supabase", "Supabase", "supabase", "3ECF8E", "database", "https://supabase.com/"},
        {"aws", "AWS", "amazonwebservices", "232F3E", "cloud", "https://aws.amazon.com/"},
        {"gcp", "Google Cloud", "googlecloud", "4285F4", "cloud", "https://cloud.google.com/"},
        {"azure", "Azure", "microsoftazure", "0078D4", "cloud", "https://azure.microsoft.com/"},
        {"cloudflare", "Cloudflare", "cloudflare", "F38020", "cloud", "https://www.cloudflare.com/"},
        {"vercel", "Vercel", "vercel", "000000", "cloud", "https://vercel.com/"},
        {"firebase", "Firebase", "firebase", "DD2C00", "cloud", "https://firebase.google.com/"},
        {"cmake", "CMake", "cmake", "064F8C", "build", "https://cmake.org/"},
        {"vite", "Vite", "vite", "646CFF", "build", "https://vitejs.dev/"},
        {"webpack", "Webpack", "webpack", "8DD6F9", "build", "https://webpack.js.org/"},
        {"gradle", "Gradle", "gradle", "02303A", "build", "https://gradle.org/"},
        {"github-actions", "GitHub Actions", "githubactions", "2088FF", "build", "https://github.com/features/actions"},
        {"git", "Git", "git", "F05032", "tool", "https://git-scm.com/"},
        {"github", "GitHub", "github", "181717", "tool", "https://github.com/"},
        {"vscode", "VS Code", "visualstudiocode", "007ACC", "tool", "https://code.visualstudio.com/"},
        {"nginx", "NGINX", "nginx", "009639", "tool", "https://nginx.org/"},
        {"graphql", "GraphQL", "graphql", "E10098", "tool", "https://graphql.org/"},
        {"npm", "npm", "npm", "CB3837", "package_manager", "https://www.npmjs.com/"},
        {"pnpm", "pnpm", "pnpm", "F69220", "package_manager", "https://pnpm.io/"},
        {"yarn", "Yarn", "yarn", "2C8EBB", "package_manager", "https://yarnpkg.com/"},
        {"pypi", "PyPI", "pypi", "3775A9", "package_manager", "https://pypi.org/"},
        {"cargo", "Cargo", "rust", "DEA584", "package_manager", "https://crates.io/"},
        {"nuget", "NuGet", "nuget", "004880", "package_manager", "https://www.nuget.org/"},
        {"build-passing", "build", "githubactions", "238636", "status", ""},
        {"version", "release", "github", "2F81F7", "status", ""},
        {"security", "security", "letsencrypt", "238636", "status", ""},
        {"status-active", "status", "", "238636", "status", ""},
        {"license-mit", "license", "opensourceinitiative", "2F81F7", "license", "LICENSE"},
        {"license-apache", "license", "apache", "D22128", "license", "LICENSE"},
        {"license-gpl", "license", "gnu", "A42E2B", "license", "LICENSE"},
        {"license-bsd", "license", "freebsd", "AB2B28", "license", "LICENSE"}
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
        else if (c == '#') out += "%23";
        else if (c == '+') out += "%2B";
        else out.push_back(c);
    }
    return out;
}

static std::string normalize_hex_color(const std::string& raw) {
    std::string c = path_utils::trim(raw);
    if (!c.empty() && c.front() == '#') c.erase(c.begin());
    if (c.size() != 3 && c.size() != 6) return "2F81F7";
    for (char ch : c) {
        bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        if (!ok) return "2F81F7";
    }
    return c;
}

static std::string normalize_style(const std::string& raw) {
    if (raw == "flat" || raw == "flat-square" || raw == "for-the-badge" || raw == "plastic" || raw == "social") {
        return raw;
    }
    return "flat-square";
}

std::string ReadmeEngine::build_badge_markdown(const std::string& label,
                                               const std::string& message,
                                               const std::string& color,
                                               const std::string& logo,
                                               const std::string& style,
                                               const std::string& link_url) {
    std::string clean_label = path_utils::trim(label);
    if (clean_label.empty()) clean_label = "badge";
    std::string clean_msg = path_utils::trim(message);
    std::string clean_color = normalize_hex_color(color);
    std::string clean_style = normalize_style(style);

    std::string spec = shields_escape(clean_label);
    if (!clean_msg.empty()) spec += "-" + shields_escape(clean_msg);
    spec += "-" + clean_color;

    std::string url = "https://img.shields.io/badge/" + spec + "?style=" + core::HttpClient::url_encode(clean_style);
    std::string clean_logo = path_utils::trim(logo);
    if (!clean_logo.empty()) {
        url += "&logo=" + core::HttpClient::url_encode(clean_logo) + "&logoColor=white";
    }
    std::string img = "![" + clean_label + (clean_msg.empty() ? "" : (": " + clean_msg)) + "](" + url + ")";
    std::string clean_link = path_utils::trim(link_url);
    if (!clean_link.empty()) {
        return "[" + img + "](" + clean_link + ")";
    }
    return img;
}

std::vector<ReadmeTemplate> ReadmeEngine::get_templates() {
    return {
        {"standard_app", "Desktop / CLI Application", "Complete structure with overview, features, installation, configuration, and license.",
         "# Project Name\n\nConcise summary of what this application does and who it is built for.\n\n## Features\n\n- Core capability one\n- Core capability two\n- Core capability three\n\n## Requirements\n\n- Windows 10/11 x64\n- Runtime or toolchain prerequisites\n\n## Installation\n\nDownload the latest installer from Releases and run it.\n\n## Usage\n\n```powershell\napp.exe --help\n```\n\n## Configuration\n\n| Variable | Default | Description |\n|---|---|---|\n| `CONFIG_PATH` | `./config.json` | Path to runtime configuration |\n\n## Architecture\n\nBrief overview of modules, storage, and external integrations.\n\n## Contributing\n\nOpen an issue or submit a pull request with tests.\n\n## License\n\nMIT\n"},
        {"library", "Library / SDK", "API overview, quick start, testing, and licensing.",
         "# Library Name\n\n## Introduction\n\nDescribe the problem this library solves.\n\n## Installation\n\n```bash\nnpm install library-name\n```\n\n## Usage\n\n```ts\nimport { createClient } from 'library-name';\n```\n\n## Screenshots\n\nAdd visuals here.\n\n## Testing\n\n```bash\nctest --test-dir build --output-on-failure\n```\n\n## License\n\nMIT\n"},
        {"web_service", "Web App / API Service", "Configuration matrix, deployment, security, and endpoints.",
         "# Service Name\n\n## Introduction\n\nHigh-level purpose of the service.\n\n## Features\n\n- REST API with structured validation\n- Persistent storage\n\n## Configuration\n\n| Variable | Required | Description |\n|---|---|---|\n| `PORT` | No | Listening port |\n| `DATABASE_URL` | Yes | Database connection string |\n\n## Development\n\n```bash\nnpm install\nnpm run dev\n```\n\n## Contributing\n\nFollow the repository coding standards and include tests.\n\n## License\n\nMIT\n"},
        {"release_notes", "Release Notes", "Structured release summary with verification metadata.",
         "# v1.0.0\n\n## Highlights\n- Initial production release.\n\n## Verification\n- SHA-256 checksums published in `SHA256SUMS.txt`.\n- Detached signature published in `SHA256SUMS.txt.sig`.\n"},
        {"collapsible_faq", "FAQ & Troubleshooting", "Collapsible details blocks compatible with GitHub Markdown.",
         "# Documentation\n\n<details>\n<summary>How do I build from source?</summary>\n\nRun `cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel`.\n\n</details>\n\n<details>\n<summary>How do I verify release integrity?</summary>\n\nCompare the artifact SHA-256 digest with the signed `SHA256SUMS.txt` manifest.\n\n</details>\n"}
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
