#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

namespace dpi {

inline constexpr int kDltNull = 0;
inline constexpr int kDltEthernet = 1;  // DLT_EN10MB
inline constexpr int kDltRaw = 101;     // DLT_RAW

inline constexpr uint16_t kEtherTypeIPv4 = 0x0800;
inline constexpr uint16_t kEtherTypeArp = 0x0806;
inline constexpr uint16_t kEtherTypeVlan8021Q = 0x8100;
inline constexpr uint16_t kEtherTypeIPv6 = 0x86DD;
inline constexpr uint16_t kEtherTypeQinQ = 0x88A8;

inline constexpr uint8_t kIpProtoIcmp = 1;
inline constexpr uint8_t kIpProtoTcp = 6;
inline constexpr uint8_t kIpProtoUdp = 17;
inline constexpr uint8_t kIpProtoIcmpv6 = 58;

enum class ParseStatus : uint8_t {
    Ok = 0,
    Truncated,
    UnsupportedLinkType,
    MalformedHeader,
    InvalidLength,
};

enum class L2Type : uint8_t {
    None = 0,
    Ethernet,
    Arp,
};

enum class L3Type : uint8_t {
    None = 0,
    IPv4,
    IPv6,
};

enum class L4Type : uint8_t {
    None = 0,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other,
};

inline const char* parse_status_name(ParseStatus status) noexcept {
    switch (status) {
        case ParseStatus::Ok:
            return "ok";
        case ParseStatus::Truncated:
            return "truncated";
        case ParseStatus::UnsupportedLinkType:
            return "unsupported_link_type";
        case ParseStatus::MalformedHeader:
            return "malformed_header";
        case ParseStatus::InvalidLength:
            return "invalid_length";
    }
    return "unknown";
}

inline const char* l4_type_name(L4Type type) noexcept {
    switch (type) {
        case L4Type::None:
            return "none";
        case L4Type::Tcp:
            return "TCP";
        case L4Type::Udp:
            return "UDP";
        case L4Type::Icmp:
            return "ICMP";
        case L4Type::Icmpv6:
            return "ICMPv6";
        case L4Type::Other:
            return "OTHER";
    }
    return "UNKNOWN";
}

struct MacAddress {
    std::array<uint8_t, 6> bytes{};

    bool operator==(const MacAddress&) const = default;

    [[nodiscard]] std::string to_string() const {
        char buf[18]{};
        std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                      bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
        return std::string(buf);
    }

    [[nodiscard]] bool is_broadcast() const noexcept {
        for (uint8_t b : bytes) {
            if (b != 0xFF) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] bool is_zero() const noexcept {
        for (uint8_t b : bytes) {
            if (b != 0x00) {
                return false;
            }
        }
        return true;
    }
};

struct IpAddress {
    bool is_v6 = false;
    std::array<uint8_t, 16> bytes{};

    bool operator==(const IpAddress&) const = default;

    static IpAddress from_v4(const std::array<uint8_t, 4>& v4) noexcept {
        IpAddress addr;
        addr.is_v6 = false;
        addr.bytes[0] = v4[0];
        addr.bytes[1] = v4[1];
        addr.bytes[2] = v4[2];
        addr.bytes[3] = v4[3];
        return addr;
    }

    static IpAddress from_v6(const std::array<uint8_t, 16>& v6) noexcept {
        IpAddress addr;
        addr.is_v6 = true;
        addr.bytes = v6;
        return addr;
    }

    [[nodiscard]] uint32_t to_v4_u32() const noexcept {
        return (static_cast<uint32_t>(bytes[0]) << 24) |
               (static_cast<uint32_t>(bytes[1]) << 16) |
               (static_cast<uint32_t>(bytes[2]) << 8) |
               static_cast<uint32_t>(bytes[3]);
    }

    [[nodiscard]] std::string to_string() const {
        if (!is_v6) {
            char buf[16]{};
            std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                          bytes[0], bytes[1], bytes[2], bytes[3]);
            return std::string(buf);
        }

        // RFC 5952-inspired compact IPv6 formatting without platform socket headers.
        std::array<uint16_t, 8> groups{};
        for (std::size_t i = 0; i < 8; ++i) {
            groups[i] = static_cast<uint16_t>(
                (static_cast<uint16_t>(bytes[i * 2]) << 8) |
                static_cast<uint16_t>(bytes[i * 2 + 1]));
        }

        std::size_t best_start = 8;
        std::size_t best_len = 0;
        std::size_t cur_start = 8;
        std::size_t cur_len = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            if (groups[i] == 0) {
                if (cur_len == 0) {
                    cur_start = i;
                }
                ++cur_len;
                if (cur_len > best_len) {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
        }
        if (best_len < 2) {
            best_start = 8;
            best_len = 0;
        }

        std::string out;
        out.reserve(39);
        for (std::size_t i = 0; i < 8;) {
            if (i == best_start) {
                out += "::";
                i += best_len;
                continue;
            }
            char group_buf[5]{};
            std::snprintf(group_buf, sizeof(group_buf), "%x", groups[i]);
            out += group_buf;
            ++i;
            if (i < 8 && i != best_start) {
                out.push_back(':');
            }
        }
        return out;
    }
};

struct EthernetInfo {
    MacAddress dst_mac{};
    MacAddress src_mac{};
    uint16_t ether_type = 0;
    uint8_t vlan_count = 0;
    std::array<uint16_t, 2> vlan_ids{};
};

struct ArpInfo {
    uint16_t htype = 0;
    uint16_t ptype = 0;
    uint8_t hlen = 0;
    uint8_t plen = 0;
    uint16_t opcode = 0;  // 1 = request, 2 = reply
    MacAddress sender_mac{};
    IpAddress sender_ip{};
    MacAddress target_mac{};
    IpAddress target_ip{};

    [[nodiscard]] bool is_gratuitous() const noexcept {
        return sender_ip == target_ip && !sender_mac.is_zero();
    }
};

struct IPv4Info {
    uint8_t version = 4;
    uint8_t ihl_bytes = 20;
    uint8_t dscp = 0;
    uint8_t ecn = 0;
    uint16_t total_length = 0;
    uint16_t identification = 0;
    uint8_t flags = 0;
    uint16_t frag_offset = 0;  // in 8-byte units
    uint8_t ttl = 0;
    uint8_t protocol = 0;
    uint16_t checksum = 0;
    IpAddress src_ip{};
    IpAddress dst_ip{};
};

struct IPv6Info {
    uint8_t traffic_class = 0;
    uint32_t flow_label = 0;
    uint16_t payload_length = 0;
    uint8_t next_header = 0;
    uint8_t hop_limit = 0;
    bool fragmented = false;
    IpAddress src_ip{};
    IpAddress dst_ip{};
};

struct TcpInfo {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
    uint32_t ack = 0;
    uint8_t data_offset_bytes = 20;
    uint8_t flags = 0;
    uint16_t window = 0;
    uint16_t checksum = 0;
    uint16_t urgent_ptr = 0;

    [[nodiscard]] bool fin() const noexcept { return (flags & 0x01u) != 0; }
    [[nodiscard]] bool syn() const noexcept { return (flags & 0x02u) != 0; }
    [[nodiscard]] bool rst() const noexcept { return (flags & 0x04u) != 0; }
    [[nodiscard]] bool psh() const noexcept { return (flags & 0x08u) != 0; }
    [[nodiscard]] bool ack_flag() const noexcept { return (flags & 0x10u) != 0; }
    [[nodiscard]] bool urg() const noexcept { return (flags & 0x20u) != 0; }
};

struct UdpInfo {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint16_t length = 0;
    uint16_t checksum = 0;
};

struct IcmpInfo {
    uint8_t type = 0;
    uint8_t code = 0;
    uint16_t checksum = 0;
};

struct ParsedPacket {
    ParseStatus status = ParseStatus::Ok;
    const char* error_detail = "";

    L2Type l2_type = L2Type::None;
    L3Type l3_type = L3Type::None;
    L4Type l4_type = L4Type::None;

    uint64_t timestamp_us = 0;
    uint32_t orig_len = 0;
    uint32_t caplen = 0;

    EthernetInfo ethernet{};
    ArpInfo arp{};
    IPv4Info ipv4{};
    IPv6Info ipv6{};
    TcpInfo tcp{};
    UdpInfo udp{};
    IcmpInfo icmp{};

    std::size_t payload_offset = 0;
    std::size_t payload_len = 0;
    const uint8_t* payload_ptr = nullptr;

    [[nodiscard]] bool ok() const noexcept { return status == ParseStatus::Ok; }

    [[nodiscard]] const IpAddress* src_ip() const noexcept {
        if (l3_type == L3Type::IPv4) return &ipv4.src_ip;
        if (l3_type == L3Type::IPv6) return &ipv6.src_ip;
        return nullptr;
    }

    [[nodiscard]] const IpAddress* dst_ip() const noexcept {
        if (l3_type == L3Type::IPv4) return &ipv4.dst_ip;
        if (l3_type == L3Type::IPv6) return &ipv6.dst_ip;
        return nullptr;
    }

    [[nodiscard]] uint16_t src_port() const noexcept {
        if (l4_type == L4Type::Tcp) return tcp.src_port;
        if (l4_type == L4Type::Udp) return udp.src_port;
        return 0;
    }

    [[nodiscard]] uint16_t dst_port() const noexcept {
        if (l4_type == L4Type::Tcp) return tcp.dst_port;
        if (l4_type == L4Type::Udp) return udp.dst_port;
        return 0;
    }
};

}  // namespace dpi
