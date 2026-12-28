#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dpi {

enum class TlsParseStatus : uint8_t {
    Ok = 0,
    NotTlsHandshake,
    NotClientHello,
    Truncated,
    Malformed,
};

struct TlsClientHello {
    TlsParseStatus status = TlsParseStatus::Ok;
    uint16_t record_version = 0;
    uint16_t client_version = 0;  // Legacy version in ClientHello body
    std::vector<uint16_t> cipher_suites;
    std::vector<uint16_t> extensions;
    std::vector<uint16_t> supported_groups;       // ext 0x000A (elliptic curves)
    std::vector<uint8_t> ec_point_formats;        // ext 0x000B
    std::vector<uint16_t> signature_algorithms;   // ext 0x000D (wire order)
    std::vector<uint16_t> supported_versions;     // ext 0x002B
    std::vector<std::string> alpn_protocols;      // ext 0x0010
    std::string sni;                              // ext 0x0000

    [[nodiscard]] bool ok() const noexcept { return status == TlsParseStatus::Ok; }

    // RFC 8701 GREASE values match pattern 0x?A?A where both high nibbles equal.
    [[nodiscard]] static constexpr bool is_grease(uint16_t value) noexcept {
        return (value & 0x0F0Fu) == 0x0A0Au &&
               ((value >> 12) & 0x0Fu) == ((value >> 4) & 0x0Fu);
    }

    // Highest non-GREASE version from supported_versions (0x002B), else legacy client_version.
    [[nodiscard]] uint16_t effective_version() const noexcept {
        uint16_t best = 0;
        for (uint16_t v : supported_versions) {
            if (!is_grease(v) && v > best) {
                best = v;
            }
        }
        return best != 0 ? best : client_version;
    }
};

class TlsParser {
public:
    // Parses a TLS Record containing a ClientHello handshake message.
    // Every byte read is strictly bounds-checked against len.
    static TlsClientHello parse_client_hello(const uint8_t* data, std::size_t len);
};

}  // namespace dpi
