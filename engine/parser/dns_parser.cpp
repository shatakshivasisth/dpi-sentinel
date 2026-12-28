#include "parser/dns_parser.hpp"

#include <algorithm>
#include <cctype>

namespace dpi {
namespace {

constexpr std::size_t kDnsHeaderLen = 12;
constexpr std::size_t kMaxDnsNameLen = 255;
constexpr std::size_t kMaxDnsLabelLen = 63;
constexpr int kMaxCompressionJumps = 16;
constexpr uint16_t kMaxQuestionsToParse = 16;

bool read_u16(const uint8_t* data, std::size_t len, std::size_t offset, uint16_t& out) noexcept {
    if (offset + 2 > len || offset + 2 < offset) {
        return false;
    }
    out = static_cast<uint16_t>(
        (static_cast<uint16_t>(data[offset]) << 8) |
        static_cast<uint16_t>(data[offset + 1]));
    return true;
}

DnsParseStatus decode_qname(const uint8_t* data,
                            std::size_t len,
                            std::size_t start_offset,
                            std::string& out_name,
                            std::size_t& out_next_offset) {
    out_name.clear();
    if (start_offset >= len) {
        return DnsParseStatus::Truncated;
    }

    std::size_t pos = start_offset;
    std::size_t end_offset = 0;
    bool jumped = false;
    int jumps = 0;

    while (true) {
        if (pos >= len) {
            return DnsParseStatus::Truncated;
        }
        const uint8_t label_len = data[pos];

        if (label_len == 0) {
            if (!jumped) {
                end_offset = pos + 1;
            }
            break;
        }

        // Compression pointer (top 2 bits == 11)
        if ((label_len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) {
                return DnsParseStatus::Truncated;
            }
            const std::size_t ptr =
                (static_cast<std::size_t>(label_len & 0x3Fu) << 8) |
                static_cast<std::size_t>(data[pos + 1]);
            if (ptr >= len || ptr == pos) {
                return DnsParseStatus::CompressionLoop;
            }
            if (++jumps > kMaxCompressionJumps) {
                return DnsParseStatus::CompressionLoop;
            }
            if (!jumped) {
                end_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }

        // Reserved label types (01 or 10)
        if ((label_len & 0xC0u) != 0) {
            return DnsParseStatus::MalformedLabel;
        }
        if (label_len > kMaxDnsLabelLen) {
            return DnsParseStatus::MalformedLabel;
        }
        if (pos + 1 + label_len > len) {
            return DnsParseStatus::Truncated;
        }

        if (!out_name.empty()) {
            out_name.push_back('.');
        }
        if (out_name.size() + label_len > kMaxDnsNameLen) {
            return DnsParseStatus::MalformedLabel;
        }

        for (std::size_t i = 0; i < label_len; ++i) {
            const unsigned char ch = data[pos + 1 + i];
            out_name.push_back(static_cast<char>(std::tolower(ch)));
        }
        pos += 1 + label_len;
    }

    out_next_offset = jumped ? end_offset : (pos + 1);
    return DnsParseStatus::Ok;
}

}  // namespace

DnsMessage DnsParser::parse(const uint8_t* data, std::size_t len) {
    DnsMessage msg;
    if (data == nullptr || len < kDnsHeaderLen) {
        msg.status = DnsParseStatus::Truncated;
        return msg;
    }

    (void)read_u16(data, len, 0, msg.tx_id);
    (void)read_u16(data, len, 2, msg.flags);
    (void)read_u16(data, len, 4, msg.qd_count);
    (void)read_u16(data, len, 6, msg.an_count);
    (void)read_u16(data, len, 8, msg.ns_count);
    (void)read_u16(data, len, 10, msg.ar_count);

    msg.is_response = (msg.flags & 0x8000u) != 0;
    msg.opcode = static_cast<uint8_t>((msg.flags >> 11) & 0x0Fu);
    msg.rcode = static_cast<uint8_t>(msg.flags & 0x0Fu);

    std::size_t offset = kDnsHeaderLen;
    const uint16_t to_parse = std::min<uint16_t>(msg.qd_count, kMaxQuestionsToParse);
    msg.questions.reserve(to_parse);

    for (uint16_t i = 0; i < to_parse; ++i) {
        DnsQuestion q;
        std::size_t next_offset = 0;
        const DnsParseStatus name_status = decode_qname(data, len, offset, q.qname, next_offset);
        if (name_status != DnsParseStatus::Ok) {
            msg.status = name_status;
            return msg;
        }
        if (!read_u16(data, len, next_offset, q.qtype) ||
            !read_u16(data, len, next_offset + 2, q.qclass)) {
            msg.status = DnsParseStatus::Truncated;
            return msg;
        }
        offset = next_offset + 4;
        msg.questions.push_back(std::move(q));
    }

    msg.status = DnsParseStatus::Ok;
    return msg;
}

std::string DnsParser::extract_base_domain(const std::string& qname) {
    std::string name = qname;
    while (!name.empty() && name.back() == '.') {
        name.pop_back();
    }
    const std::size_t last_dot = name.rfind('.');
    if (last_dot == std::string::npos || last_dot == 0) {
        return name;
    }
    const std::size_t second_last_dot = name.rfind('.', last_dot - 1);
    if (second_last_dot == std::string::npos) {
        return name;
    }
    return name.substr(second_last_dot + 1);
}

std::string DnsParser::extract_subdomain(const std::string& qname) {
    std::string name = qname;
    while (!name.empty() && name.back() == '.') {
        name.pop_back();
    }
    const std::size_t last_dot = name.rfind('.');
    if (last_dot == std::string::npos || last_dot == 0) {
        return "";
    }
    const std::size_t second_last_dot = name.rfind('.', last_dot - 1);
    if (second_last_dot == std::string::npos) {
        return "";
    }
    return name.substr(0, second_last_dot);
}

}  // namespace dpi
