#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dpi {

inline constexpr uint16_t kDnsTypeA = 1;
inline constexpr uint16_t kDnsTypeNs = 2;
inline constexpr uint16_t kDnsTypeCname = 5;
inline constexpr uint16_t kDnsTypeNull = 10;
inline constexpr uint16_t kDnsTypeMx = 15;
inline constexpr uint16_t kDnsTypeTxt = 16;
inline constexpr uint16_t kDnsTypeAaaa = 28;

enum class DnsParseStatus : uint8_t {
    Ok = 0,
    Truncated,
    MalformedLabel,
    CompressionLoop,
    InvalidHeader,
};

struct DnsQuestion {
    std::string qname;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
};

struct DnsMessage {
    DnsParseStatus status = DnsParseStatus::Ok;
    uint16_t tx_id = 0;
    uint16_t flags = 0;
    bool is_response = false;
    uint8_t opcode = 0;
    uint8_t rcode = 0;
    uint16_t qd_count = 0;
    uint16_t an_count = 0;
    uint16_t ns_count = 0;
    uint16_t ar_count = 0;
    std::vector<DnsQuestion> questions;

    [[nodiscard]] bool ok() const noexcept { return status == DnsParseStatus::Ok; }

    [[nodiscard]] const DnsQuestion* primary_question() const noexcept {
        return questions.empty() ? nullptr : &questions.front();
    }

    [[nodiscard]] bool is_txt_query() const noexcept {
        const auto* q = primary_question();
        return !is_response && q != nullptr && q->qtype == kDnsTypeTxt;
    }

    [[nodiscard]] bool is_null_query() const noexcept {
        const auto* q = primary_question();
        return !is_response && q != nullptr && q->qtype == kDnsTypeNull;
    }
};

class DnsParser {
public:
    // Parses a DNS message payload (UDP payload, or TCP payload after stripping the 2-byte length).
    static DnsMessage parse(const uint8_t* data, std::size_t len);

    // Extracts the base domain (last two labels, e.g., "a.b.evil.example" -> "evil.example").
    static std::string extract_base_domain(const std::string& qname);

    // Extracts the subdomain portion before base domain (e.g., "a.b.evil.example" -> "a.b").
    static std::string extract_subdomain(const std::string& qname);
};

}  // namespace dpi
