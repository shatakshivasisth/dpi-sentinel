#include "fingerprint/signature_db.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

namespace dpi {
namespace {

void skip_ws(const std::string& s, std::size_t& pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
}

bool parse_json_string(const std::string& s, std::size_t& pos, std::string& out) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '"') {
        return false;
    }
    ++pos;
    out.clear();
    while (pos < s.size()) {
        const char ch = s[pos++];
        if (ch == '"') {
            return true;
        }
        if (ch == '\\') {
            if (pos >= s.size()) {
                return false;
            }
            const char esc = s[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: return false;
            }
        } else {
            out.push_back(ch);
        }
    }
    return false;
}

std::string to_lower_copy(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

}  // namespace

bool SignatureDb::load_json_file(const std::string& path, std::string& error_out) {
    std::ifstream in(path);
    if (!in.is_open()) {
        error_out = "Unable to open JA3 signature file: " + path;
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return load_json_string(ss.str(), error_out);
}

bool SignatureDb::load_json_string(const std::string& json_text, std::string& error_out) {
    std::size_t pos = 0;
    skip_ws(json_text, pos);
    if (pos >= json_text.size() || json_text[pos] != '{') {
        error_out = "Expected JSON object starting with '{'";
        return false;
    }
    ++pos;

    std::unordered_map<std::string, std::string> parsed;
    skip_ws(json_text, pos);
    if (pos < json_text.size() && json_text[pos] == '}') {
        map_ = std::move(parsed);
        return true;
    }

    while (pos < json_text.size()) {
        std::string key;
        if (!parse_json_string(json_text, pos, key)) {
            error_out = "Malformed JSON key in JA3 signature DB";
            return false;
        }
        skip_ws(json_text, pos);
        if (pos >= json_text.size() || json_text[pos] != ':') {
            error_out = "Expected ':' after key in JA3 signature DB";
            return false;
        }
        ++pos;

        std::string value;
        if (!parse_json_string(json_text, pos, value)) {
            error_out = "Malformed JSON value in JA3 signature DB";
            return false;
        }

        // Skip metadata keys starting with '_' (e.g., "_comment").
        if (!key.empty() && key[0] != '_') {
            parsed[to_lower_copy(std::move(key))] = std::move(value);
        }

        skip_ws(json_text, pos);
        if (pos < json_text.size() && json_text[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < json_text.size() && json_text[pos] == '}') {
            map_ = std::move(parsed);
            return true;
        }
        error_out = "Expected ',' or '}' in JA3 signature DB";
        return false;
    }

    error_out = "Unterminated JSON object in JA3 signature DB";
    return false;
}

std::string SignatureDb::lookup(const std::string& ja3_hash) const {
    const auto it = map_.find(to_lower_copy(ja3_hash));
    if (it == map_.end()) {
        return "Unknown";
    }
    return it->second;
}

}  // namespace dpi
