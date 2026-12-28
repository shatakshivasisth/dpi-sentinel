#include "parser/tls_parser.hpp"

#include <cstring>

namespace dpi {
namespace {

constexpr uint8_t kTlsContentTypeHandshake = 0x16;
constexpr uint8_t kTlsHandshakeClientHello = 0x01;

constexpr uint16_t kExtServerName = 0x0000;
constexpr uint16_t kExtSupportedGroups = 0x000A;
constexpr uint16_t kExtEcPointFormats = 0x000B;
constexpr uint16_t kExtSignatureAlgorithms = 0x000D;
constexpr uint16_t kExtAlpn = 0x0010;
constexpr uint16_t kExtSupportedVersions = 0x002B;

class TlsReader {
public:
    TlsReader(const uint8_t* data, std::size_t len) noexcept
        : data_(data), len_(len) {}

    [[nodiscard]] std::size_t offset() const noexcept { return offset_; }
    [[nodiscard]] std::size_t remaining() const noexcept {
        return offset_ <= len_ ? (len_ - offset_) : 0;
    }
    [[nodiscard]] bool can_read(std::size_t n) const noexcept { return n <= remaining(); }

    bool read_u8(uint8_t& out) noexcept {
        if (!can_read(1)) return false;
        out = data_[offset_++];
        return true;
    }

    bool read_u16(uint16_t& out) noexcept {
        if (!can_read(2)) return false;
        out = static_cast<uint16_t>(
            (static_cast<uint16_t>(data_[offset_]) << 8) |
            static_cast<uint16_t>(data_[offset_ + 1]));
        offset_ += 2;
        return true;
    }

    bool read_u24(uint32_t& out) noexcept {
        if (!can_read(3)) return false;
        out = (static_cast<uint32_t>(data_[offset_]) << 16) |
              (static_cast<uint32_t>(data_[offset_ + 1]) << 8) |
              static_cast<uint32_t>(data_[offset_ + 2]);
        offset_ += 3;
        return true;
    }

    bool skip(std::size_t n) noexcept {
        if (!can_read(n)) return false;
        offset_ += n;
        return true;
    }

    [[nodiscard]] const uint8_t* ptr() const noexcept { return data_ + offset_; }

private:
    const uint8_t* data_;
    std::size_t len_;
    std::size_t offset_ = 0;
};

void parse_sni_ext(const uint8_t* data, std::size_t len, TlsClientHello& ch) {
    TlsReader r(data, len);
    uint16_t list_len = 0;
    if (!r.read_u16(list_len) || !r.can_read(list_len)) {
        return;
    }
    TlsReader list(r.ptr(), list_len);
    while (list.remaining() > 0) {
        uint8_t name_type = 0;
        uint16_t name_len = 0;
        if (!list.read_u8(name_type) || !list.read_u16(name_len) || !list.can_read(name_len)) {
            return;
        }
        if (name_type == 0x00 && name_len > 0 && ch.sni.empty()) {
            ch.sni.assign(reinterpret_cast<const char*>(list.ptr()), name_len);
        }
        (void)list.skip(name_len);
    }
}

void parse_u16_list_ext(const uint8_t* data, std::size_t len, std::vector<uint16_t>& out) {
    TlsReader r(data, len);
    uint16_t list_len = 0;
    if (!r.read_u16(list_len) || (list_len % 2) != 0 || !r.can_read(list_len)) {
        return;
    }
    const std::size_t count = list_len / 2;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        uint16_t v = 0;
        if (!r.read_u16(v)) return;
        out.push_back(v);
    }
}

void parse_ec_point_formats_ext(const uint8_t* data, std::size_t len, std::vector<uint8_t>& out) {
    TlsReader r(data, len);
    uint8_t list_len = 0;
    if (!r.read_u8(list_len) || !r.can_read(list_len)) {
        return;
    }
    out.reserve(list_len);
    for (uint8_t i = 0; i < list_len; ++i) {
        uint8_t fmt = 0;
        if (!r.read_u8(fmt)) return;
        out.push_back(fmt);
    }
}

void parse_alpn_ext(const uint8_t* data, std::size_t len, std::vector<std::string>& out) {
    TlsReader r(data, len);
    uint16_t list_len = 0;
    if (!r.read_u16(list_len) || !r.can_read(list_len)) {
        return;
    }
    TlsReader list(r.ptr(), list_len);
    while (list.remaining() > 0) {
        uint8_t proto_len = 0;
        if (!list.read_u8(proto_len) || !list.can_read(proto_len)) {
            return;
        }
        if (proto_len > 0) {
            out.emplace_back(reinterpret_cast<const char*>(list.ptr()), proto_len);
        }
        (void)list.skip(proto_len);
    }
}

void parse_supported_versions_ext(const uint8_t* data, std::size_t len, std::vector<uint16_t>& out) {
    TlsReader r(data, len);
    uint8_t list_len = 0;
    if (!r.read_u8(list_len) || (list_len % 2) != 0 || !r.can_read(list_len)) {
        return;
    }
    const std::size_t count = list_len / 2;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        uint16_t v = 0;
        if (!r.read_u16(v)) return;
        out.push_back(v);
    }
}

}  // namespace

TlsClientHello TlsParser::parse_client_hello(const uint8_t* data, std::size_t len) {
    TlsClientHello ch;
    if (data == nullptr || len < 5) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    TlsReader rec(data, len);
    uint8_t content_type = 0;
    uint16_t record_ver = 0;
    uint16_t record_len = 0;
    if (!rec.read_u8(content_type) || !rec.read_u16(record_ver) || !rec.read_u16(record_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    if (content_type != kTlsContentTypeHandshake) {
        ch.status = TlsParseStatus::NotTlsHandshake;
        return ch;
    }
    if (record_ver < 0x0300 || record_ver > 0x0304) {
        ch.status = TlsParseStatus::NotTlsHandshake;
        return ch;
    }
    if (!rec.can_read(record_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    ch.record_version = record_ver;
    TlsReader hs(rec.ptr(), record_len);

    uint8_t msg_type = 0;
    uint32_t hs_len = 0;
    if (!hs.read_u8(msg_type) || !hs.read_u24(hs_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }
    if (msg_type != kTlsHandshakeClientHello) {
        ch.status = TlsParseStatus::NotClientHello;
        return ch;
    }
    if (!hs.can_read(hs_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    TlsReader body(hs.ptr(), hs_len);
    if (!body.read_u16(ch.client_version)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    // 32-byte ClientHello random
    if (!body.skip(32)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    // Session ID
    uint8_t session_id_len = 0;
    if (!body.read_u8(session_id_len) || !body.skip(session_id_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    // Cipher suites
    uint16_t ciphers_len = 0;
    if (!body.read_u16(ciphers_len) || (ciphers_len % 2) != 0 || !body.can_read(ciphers_len)) {
        ch.status = TlsParseStatus::Malformed;
        return ch;
    }
    const std::size_t cipher_count = ciphers_len / 2;
    ch.cipher_suites.reserve(cipher_count);
    for (std::size_t i = 0; i < cipher_count; ++i) {
        uint16_t cs = 0;
        if (!body.read_u16(cs)) {
            ch.status = TlsParseStatus::Truncated;
            return ch;
        }
        ch.cipher_suites.push_back(cs);
    }

    // Compression methods
    uint8_t comp_len = 0;
    if (!body.read_u8(comp_len) || !body.skip(comp_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    // Extensions are optional in legacy ClientHello messages.
    if (body.remaining() == 0) {
        ch.status = TlsParseStatus::Ok;
        return ch;
    }

    uint16_t exts_len = 0;
    if (!body.read_u16(exts_len) || !body.can_read(exts_len)) {
        ch.status = TlsParseStatus::Truncated;
        return ch;
    }

    TlsReader exts(body.ptr(), exts_len);
    while (exts.remaining() > 0) {
        uint16_t ext_type = 0;
        uint16_t ext_len = 0;
        if (!exts.read_u16(ext_type) || !exts.read_u16(ext_len) || !exts.can_read(ext_len)) {
            ch.status = TlsParseStatus::Truncated;
            return ch;
        }

        ch.extensions.push_back(ext_type);
        const uint8_t* ext_data = exts.ptr();

        switch (ext_type) {
            case kExtServerName:
                parse_sni_ext(ext_data, ext_len, ch);
                break;
            case kExtSupportedGroups:
                parse_u16_list_ext(ext_data, ext_len, ch.supported_groups);
                break;
            case kExtEcPointFormats:
                parse_ec_point_formats_ext(ext_data, ext_len, ch.ec_point_formats);
                break;
            case kExtSignatureAlgorithms:
                parse_u16_list_ext(ext_data, ext_len, ch.signature_algorithms);
                break;
            case kExtAlpn:
                parse_alpn_ext(ext_data, ext_len, ch.alpn_protocols);
                break;
            case kExtSupportedVersions:
                parse_supported_versions_ext(ext_data, ext_len, ch.supported_versions);
                break;
            default:
                break;
        }

        (void)exts.skip(ext_len);
    }

    ch.status = TlsParseStatus::Ok;
    return ch;
}

}  // namespace dpi
