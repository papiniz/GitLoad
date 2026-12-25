#pragma once
#include <string>

namespace gitload::i18n {

class Localization {
public:
    static void set_language(const std::string& lang);
    static std::string language();
    static std::string tr(const std::string& key);
};

} // namespace gitload::i18n
