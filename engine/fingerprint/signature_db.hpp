#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>

namespace dpi {

class SignatureDb {
public:
    bool load_json_file(const std::string& path, std::string& error_out);
    bool load_json_string(const std::string& json_text, std::string& error_out);

    [[nodiscard]] std::string lookup(const std::string& ja3_hash) const;
    [[nodiscard]] std::size_t size() const noexcept { return map_.size(); }

    void clear() noexcept { map_.clear(); }

private:
    std::unordered_map<std::string, std::string> map_;
};

}  // namespace dpi
