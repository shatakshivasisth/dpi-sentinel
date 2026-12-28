#include "parser/packet_parser.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace dpi {
namespace {

class ByteReader {
public:
    ByteReader(const uint8_t* data, std::size_t end) noexcept
        : data_(data), end_(end) {}

    [[nodiscard]] std::size_t offset() const noexcept { return offset_; }
    [[nodiscard]] std::size_t end() const noexcept { return end_; }
    [[nodiscard]] std::size_t remaining() const noexcept {
        return offset_ <= end_ ? (end_ - offset_) : 0;
    }
    [[nodiscard]] bool can_read(std::size_t n) const noexcept {
        return n <= remaining();
    }

    bool read_u8(uint8_t& out) noexcept {
        if (!can_read(1)) return false;
        out = data_[offset_++];
        return true;
    }

    bool read_u16_be(uint16_t& out) noexcept {
        if (!can_read(2)) return false;
        out = static_cast<uint16_t>(
            (static_cast<uint16_t>(data_[offset_]) << 8) |
            static_cast<uint16_t>(data_[offset_ + 1]));
        offset_ += 2;
        return true;
    }

    bool read_u32_be(uint32_t& out) noexcept {
        if (!can_read(4)) return false;
        out = (static_cast<uint32_t>(data_[offset_]) << 24) |
              (static_cast<uint32_t>(data_[offset_ + 1]) << 16) |
              (static_cast<uint32_t>(data_[offset_ + 2]) << 8) |
              static_cast<uint32_t>(data_[offset_ + 3]);
        offset_ += 4;
        return true;
    }

    template <std::size_t N>
    bool read_bytes(std::array<uint8_t, N>& out) noexcept {
        if (!can_read(N)) return false;
        std::memcpy(out.data(), data_ + offset_, N);
        offset_ += N;
        return true;
    }

    bool skip(std::size_t n) noexcept {
        if (!can_read(n)) return false;
        offset_ += n;
        return true;
    }

    // Clamp reader end to shrink the logical frame (e.g., stripping Ethernet trailing padding).
    bool clamp_end(std::size_t new_end) noexcept {
        if (new_end > end_ || new_end < offset_) {
            return false;
        }
        end_ = new_end;
        return true;
    }

    [[nodiscard]] const uint8_t* ptr() const noexcept { return data_ + offset_; }

private:
    const uint8_t* data_;
    std::size_t end_;
    std::size_t offset_ = 0;
};

ParsedPacket fail(ParsedPacket& pkt, ParseStatus status, const char* detail) noexcept {
    pkt.status = status;
    pkt.error_detail = detail;
    return pkt;
}

bool parse_l4(ByteReader& reader, uint8_t proto, ParsedPacket& pkt) noexcept {
    switch (proto) {
        case kIpProtoTcp: {
            if (!reader.can_read(20)) {
                fail(pkt, ParseStatus::Truncated, "truncated TCP header");
                return false;
            }
            const std::size_t tcp_start = reader.offset();
            uint8_t data_off_reserved = 0;
            bool ok = reader.read_u16_be(pkt.tcp.src_port) &&
                      reader.read_u16_be(pkt.tcp.dst_port) &&
                      reader.read_u32_be(pkt.tcp.seq) &&
                      reader.read_u32_be(pkt.tcp.ack) &&
                      reader.read_u8(data_off_reserved) &&
                      reader.read_u8(pkt.tcp.flags) &&
                      reader.read_u16_be(pkt.tcp.window) &&
                      reader.read_u16_be(pkt.tcp.checksum) &&
                      reader.read_u16_be(pkt.tcp.urgent_ptr);
            if (!ok) {
                fail(pkt, ParseStatus::Truncated, "truncated TCP fields");
                return false;
            }

            const uint8_t data_offset_words = static_cast<uint8_t>((data_off_reserved >> 4) & 0x0Fu);
            if (data_offset_words < 5) {
                fail(pkt, ParseStatus::MalformedHeader, "TCP data offset < 5");
                return false;
            }
            const std::size_t header_len = static_cast<std::size_t>(data_offset_words) * 4u;
            const std::size_t options_len = header_len - 20u;
            if (!reader.skip(options_len)) {
                fail(pkt, ParseStatus::Truncated, "TCP options exceed packet bounds");
                return false;
            }
            pkt.tcp.data_offset_bytes = static_cast<uint8_t>(header_len);
            pkt.l4_type = L4Type::Tcp;
            pkt.payload_offset = reader.offset();
            pkt.payload_len = reader.remaining();
            pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
            (void)tcp_start;
            return true;
        }
        case kIpProtoUdp: {
            if (!reader.can_read(8)) {
                fail(pkt, ParseStatus::Truncated, "truncated UDP header");
                return false;
            }
            const std::size_t udp_start = reader.offset();
            bool ok = reader.read_u16_be(pkt.udp.src_port) &&
                      reader.read_u16_be(pkt.udp.dst_port) &&
                      reader.read_u16_be(pkt.udp.length) &&
                      reader.read_u16_be(pkt.udp.checksum);
            if (!ok) {
                fail(pkt, ParseStatus::Truncated, "truncated UDP fields");
                return false;
            }
            if (pkt.udp.length < 8) {
                fail(pkt, ParseStatus::InvalidLength, "UDP length < 8");
                return false;
            }
            const std::size_t udp_payload_len = static_cast<std::size_t>(pkt.udp.length) - 8u;
            if (udp_payload_len > reader.remaining()) {
                fail(pkt, ParseStatus::Truncated, "UDP length exceeds captured packet bounds");
                return false;
            }
            pkt.l4_type = L4Type::Udp;
            pkt.payload_offset = reader.offset();
            pkt.payload_len = udp_payload_len;
            pkt.payload_ptr = udp_payload_len > 0 ? reader.ptr() : nullptr;
            (void)udp_start;
            return true;
        }
        case kIpProtoIcmp:
        case kIpProtoIcmpv6: {
            if (!reader.can_read(4)) {
                fail(pkt, ParseStatus::Truncated, "truncated ICMP header");
                return false;
            }
            bool ok = reader.read_u8(pkt.icmp.type) &&
                      reader.read_u8(pkt.icmp.code) &&
                      reader.read_u16_be(pkt.icmp.checksum);
            if (!ok) {
                fail(pkt, ParseStatus::Truncated, "truncated ICMP fields");
                return false;
            }
            pkt.l4_type = (proto == kIpProtoIcmp) ? L4Type::Icmp : L4Type::Icmpv6;
            pkt.payload_offset = reader.offset();
            pkt.payload_len = reader.remaining();
            pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
            return true;
        }
        default: {
            pkt.l4_type = L4Type::Other;
            pkt.payload_offset = reader.offset();
            pkt.payload_len = reader.remaining();
            pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
            return true;
        }
    }
}

bool parse_arp(ByteReader& reader, ParsedPacket& pkt) noexcept {
    // Standard ARP header for Ethernet (6) + IPv4 (4) is 28 bytes.
    if (!reader.can_read(28)) {
        fail(pkt, ParseStatus::Truncated, "truncated ARP header");
        return false;
    }

    uint16_t htype = 0;
    uint16_t ptype = 0;
    uint8_t hlen = 0;
    uint8_t plen = 0;
    uint16_t opcode = 0;
    if (!(reader.read_u16_be(htype) &&
          reader.read_u16_be(ptype) &&
          reader.read_u8(hlen) &&
          reader.read_u8(plen) &&
          reader.read_u16_be(opcode))) {
        fail(pkt, ParseStatus::Truncated, "truncated ARP fixed fields");
        return false;
    }

    if (hlen != 6 || plen != 4) {
        fail(pkt, ParseStatus::MalformedHeader, "unsupported ARP address lengths");
        return false;
    }

    std::array<uint8_t, 4> sender_ip4{};
    std::array<uint8_t, 4> target_ip4{};
    if (!(reader.read_bytes(pkt.arp.sender_mac.bytes) &&
          reader.read_bytes(sender_ip4) &&
          reader.read_bytes(pkt.arp.target_mac.bytes) &&
          reader.read_bytes(target_ip4))) {
        fail(pkt, ParseStatus::Truncated, "truncated ARP address fields");
        return false;
    }

    pkt.arp.htype = htype;
    pkt.arp.ptype = ptype;
    pkt.arp.hlen = hlen;
    pkt.arp.plen = plen;
    pkt.arp.opcode = opcode;
    pkt.arp.sender_ip = IpAddress::from_v4(sender_ip4);
    pkt.arp.target_ip = IpAddress::from_v4(target_ip4);
    pkt.l2_type = L2Type::Arp;
    return true;
}

bool parse_ipv4(ByteReader& reader, ParsedPacket& pkt) noexcept {
    if (!reader.can_read(20)) {
        fail(pkt, ParseStatus::Truncated, "truncated IPv4 header");
        return false;
    }

    const std::size_t ip_start = reader.offset();
    uint8_t ver_ihl = 0;
    uint8_t tos = 0;
    uint16_t total_length = 0;
    uint16_t identification = 0;
    uint16_t flags_frag = 0;
    uint8_t ttl = 0;
    uint8_t protocol = 0;
    uint16_t checksum = 0;
    std::array<uint8_t, 4> src4{};
    std::array<uint8_t, 4> dst4{};

    bool ok = reader.read_u8(ver_ihl) &&
              reader.read_u8(tos) &&
              reader.read_u16_be(total_length) &&
              reader.read_u16_be(identification) &&
              reader.read_u16_be(flags_frag) &&
              reader.read_u8(ttl) &&
              reader.read_u8(protocol) &&
              reader.read_u16_be(checksum) &&
              reader.read_bytes(src4) &&
              reader.read_bytes(dst4);
    if (!ok) {
        fail(pkt, ParseStatus::Truncated, "truncated IPv4 fields");
        return false;
    }

    const uint8_t version = static_cast<uint8_t>((ver_ihl >> 4) & 0x0Fu);
    const uint8_t ihl_words = static_cast<uint8_t>(ver_ihl & 0x0Fu);
    if (version != 4) {
        fail(pkt, ParseStatus::MalformedHeader, "IPv4 version mismatch");
        return false;
    }
    if (ihl_words < 5) {
        fail(pkt, ParseStatus::MalformedHeader, "IPv4 IHL < 5");
        return false;
    }

    const std::size_t ihl_bytes = static_cast<std::size_t>(ihl_words) * 4u;
    const std::size_t options_len = ihl_bytes - 20u;
    if (!reader.skip(options_len)) {
        fail(pkt, ParseStatus::Truncated, "IPv4 options exceed packet bounds");
        return false;
    }

    if (total_length < ihl_bytes) {
        fail(pkt, ParseStatus::InvalidLength, "IPv4 total_length < IHL");
        return false;
    }

    const std::size_t ip_end = ip_start + static_cast<std::size_t>(total_length);
    if (ip_end > reader.end()) {
        fail(pkt, ParseStatus::Truncated, "IPv4 total_length exceeds captured packet bounds");
        return false;
    }
    // Strip any Ethernet trailing padding below ip_end.
    if (!reader.clamp_end(ip_end)) {
        fail(pkt, ParseStatus::InvalidLength, "IPv4 frame clamp failed");
        return false;
    }

    pkt.ipv4.version = version;
    pkt.ipv4.ihl_bytes = static_cast<uint8_t>(ihl_bytes);
    pkt.ipv4.dscp = static_cast<uint8_t>((tos >> 2) & 0x3Fu);
    pkt.ipv4.ecn = static_cast<uint8_t>(tos & 0x03u);
    pkt.ipv4.total_length = total_length;
    pkt.ipv4.identification = identification;
    pkt.ipv4.flags = static_cast<uint8_t>((flags_frag >> 13) & 0x07u);
    pkt.ipv4.frag_offset = static_cast<uint16_t>(flags_frag & 0x1FFFu);
    pkt.ipv4.ttl = ttl;
    pkt.ipv4.protocol = protocol;
    pkt.ipv4.checksum = checksum;
    pkt.ipv4.src_ip = IpAddress::from_v4(src4);
    pkt.ipv4.dst_ip = IpAddress::from_v4(dst4);
    pkt.l3_type = L3Type::IPv4;

    // Non-first fragments do not carry an L4 header.
    if (pkt.ipv4.frag_offset != 0) {
        pkt.l4_type = L4Type::Other;
        pkt.payload_offset = reader.offset();
        pkt.payload_len = reader.remaining();
        pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
        return true;
    }

    return parse_l4(reader, protocol, pkt);
}

bool parse_ipv6(ByteReader& reader, ParsedPacket& pkt) noexcept {
    if (!reader.can_read(40)) {
        fail(pkt, ParseStatus::Truncated, "truncated IPv6 header");
        return false;
    }

    uint32_t ver_tc_fl = 0;
    uint16_t payload_length = 0;
    uint8_t next_header = 0;
    uint8_t hop_limit = 0;
    std::array<uint8_t, 16> src6{};
    std::array<uint8_t, 16> dst6{};

    bool ok = reader.read_u32_be(ver_tc_fl) &&
              reader.read_u16_be(payload_length) &&
              reader.read_u8(next_header) &&
              reader.read_u8(hop_limit) &&
              reader.read_bytes(src6) &&
              reader.read_bytes(dst6);
    if (!ok) {
        fail(pkt, ParseStatus::Truncated, "truncated IPv6 fields");
        return false;
    }

    const uint8_t version = static_cast<uint8_t>((ver_tc_fl >> 28) & 0x0Fu);
    if (version != 6) {
        fail(pkt, ParseStatus::MalformedHeader, "IPv6 version mismatch");
        return false;
    }

    const std::size_t ip_end = reader.offset() + static_cast<std::size_t>(payload_length);
    if (ip_end > reader.end()) {
        fail(pkt, ParseStatus::Truncated, "IPv6 payload_length exceeds captured packet bounds");
        return false;
    }
    if (!reader.clamp_end(ip_end)) {
        fail(pkt, ParseStatus::InvalidLength, "IPv6 frame clamp failed");
        return false;
    }

    // Safely skip basic IPv6 extension headers (Hop-by-Hop=0, Routing=43, DestOpts=60).
    bool fragmented = false;
    for (int depth = 0; depth < 8; ++depth) {
        if (next_header == 0 || next_header == 43 || next_header == 60) {
            uint8_t nh = 0;
            uint8_t hdr_ext_len = 0;
            if (!reader.read_u8(nh) || !reader.read_u8(hdr_ext_len)) {
                fail(pkt, ParseStatus::Truncated, "truncated IPv6 extension header");
                return false;
            }
            const std::size_t remaining_ext_bytes =
                (static_cast<std::size_t>(hdr_ext_len) + 1u) * 8u - 2u;
            if (!reader.skip(remaining_ext_bytes)) {
                fail(pkt, ParseStatus::Truncated, "IPv6 extension header exceeds packet bounds");
                return false;
            }
            next_header = nh;
        } else if (next_header == 44) {
            // Fragment header (8 bytes)
            uint8_t nh = 0;
            uint8_t reserved = 0;
            uint16_t frag_off_flags = 0;
            uint32_t ident = 0;
            if (!(reader.read_u8(nh) && reader.read_u8(reserved) &&
                  reader.read_u16_be(frag_off_flags) && reader.read_u32_be(ident))) {
                fail(pkt, ParseStatus::Truncated, "truncated IPv6 fragment header");
                return false;
            }
            fragmented = true;
            if ((frag_off_flags & 0xFFF8u) != 0) {
                pkt.ipv6.traffic_class = static_cast<uint8_t>((ver_tc_fl >> 20) & 0xFFu);
                pkt.ipv6.flow_label = ver_tc_fl & 0x000FFFFFu;
                pkt.ipv6.payload_length = payload_length;
                pkt.ipv6.next_header = nh;
                pkt.ipv6.hop_limit = hop_limit;
                pkt.ipv6.fragmented = true;
                pkt.ipv6.src_ip = IpAddress::from_v6(src6);
                pkt.ipv6.dst_ip = IpAddress::from_v6(dst6);
                pkt.l3_type = L3Type::IPv6;
                pkt.l4_type = L4Type::Other;
                pkt.payload_offset = reader.offset();
                pkt.payload_len = reader.remaining();
                pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
                return true;
            }
            next_header = nh;
        } else {
            break;
        }
    }

    pkt.ipv6.traffic_class = static_cast<uint8_t>((ver_tc_fl >> 20) & 0xFFu);
    pkt.ipv6.flow_label = ver_tc_fl & 0x000FFFFFu;
    pkt.ipv6.payload_length = payload_length;
    pkt.ipv6.next_header = next_header;
    pkt.ipv6.hop_limit = hop_limit;
    pkt.ipv6.fragmented = fragmented;
    pkt.ipv6.src_ip = IpAddress::from_v6(src6);
    pkt.ipv6.dst_ip = IpAddress::from_v6(dst6);
    pkt.l3_type = L3Type::IPv6;

    return parse_l4(reader, next_header, pkt);
}

}  // namespace

ParsedPacket PacketParser::parse(const uint8_t* data,
                                 std::size_t caplen,
                                 uint32_t orig_len,
                                 uint64_t timestamp_us,
                                 int datalink_type) noexcept {
    ParsedPacket pkt;
    pkt.timestamp_us = timestamp_us;
    pkt.orig_len = orig_len;
    pkt.caplen = static_cast<uint32_t>(std::min<std::size_t>(caplen, UINT32_MAX));

    if (data == nullptr || caplen == 0) {
        return fail(pkt, ParseStatus::Truncated, "empty packet buffer");
    }

    ByteReader reader(data, caplen);

    if (datalink_type == kDltRaw) {
        uint8_t first = data[0];
        const uint8_t version = static_cast<uint8_t>((first >> 4) & 0x0Fu);
        if (version == 4) {
            parse_ipv4(reader, pkt);
        } else if (version == 6) {
            parse_ipv6(reader, pkt);
        } else {
            fail(pkt, ParseStatus::MalformedHeader, "unknown raw IP version");
        }
        return pkt;
    }

    if (datalink_type != kDltEthernet) {
        return fail(pkt, ParseStatus::UnsupportedLinkType, "unsupported datalink type");
    }

    if (!reader.can_read(14)) {
        return fail(pkt, ParseStatus::Truncated, "truncated Ethernet header");
    }

    uint16_t ether_type = 0;
    if (!(reader.read_bytes(pkt.ethernet.dst_mac.bytes) &&
          reader.read_bytes(pkt.ethernet.src_mac.bytes) &&
          reader.read_u16_be(ether_type))) {
        return fail(pkt, ParseStatus::Truncated, "truncated Ethernet fields");
    }
    pkt.l2_type = L2Type::Ethernet;

    // Skip up to 2 stacked 802.1Q / 802.1ad (QinQ) VLAN tags.
    while (ether_type == kEtherTypeVlan8021Q || ether_type == kEtherTypeQinQ) {
        if (pkt.ethernet.vlan_count >= pkt.ethernet.vlan_ids.size()) {
            return fail(pkt, ParseStatus::MalformedHeader, "excessive VLAN tag stack");
        }
        uint16_t tci = 0;
        uint16_t next_type = 0;
        if (!reader.read_u16_be(tci) || !reader.read_u16_be(next_type)) {
            return fail(pkt, ParseStatus::Truncated, "truncated 802.1Q VLAN tag");
        }
        pkt.ethernet.vlan_ids[pkt.ethernet.vlan_count++] = static_cast<uint16_t>(tci & 0x0FFFu);
        ether_type = next_type;
    }

    pkt.ethernet.ether_type = ether_type;

    switch (ether_type) {
        case kEtherTypeArp:
            parse_arp(reader, pkt);
            break;
        case kEtherTypeIPv4:
            parse_ipv4(reader, pkt);
            break;
        case kEtherTypeIPv6:
            parse_ipv6(reader, pkt);
            break;
        default:
            pkt.payload_offset = reader.offset();
            pkt.payload_len = reader.remaining();
            pkt.payload_ptr = pkt.payload_len > 0 ? reader.ptr() : nullptr;
            break;
    }

    return pkt;
}

}  // namespace dpi
