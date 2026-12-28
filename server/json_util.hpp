#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

namespace dpi::json {

inline std::string escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 4);
    for (char raw_ch : input) {
        const unsigned char ch = static_cast<unsigned char>(raw_ch);
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buf[7]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

inline std::string quote(const std::string& input) {
    return "\"" + escape(input) + "\"";
}

inline std::string fmt_double(double value, int precision = 2) {
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%.*f", precision, value);
    return std::string(buf);
}

// Minimal flat-string extractor for simple JSON request bodies (e.g., {"mode":"live","interface":"eth0"}).
inline std::string extract_string_field(const std::string& body, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = body.find(needle);
    if (pos == std::string::npos) {
        return "";
    }
    pos = body.find(':', pos + needle.size());
    if (pos == std::string::npos) {
        return "";
    }
    pos = body.find('"', pos + 1);
    if (pos == std::string::npos) {
        return "";
    }
    ++pos;
    std::string out;
    while (pos < body.size()) {
        const char ch = body[pos++];
        if (ch == '\\' && pos < body.size()) {
            out.push_back(body[pos++]);
            continue;
        }
        if (ch == '"') {
            return out;
        }
        out.push_back(ch);
    }
    return "";
}

}  // namespace dpi::json
