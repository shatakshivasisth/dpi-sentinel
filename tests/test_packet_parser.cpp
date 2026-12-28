#include "parser/packet_parser.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << msg << "\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(cond) expect((cond), #cond, __LINE__)

void push_u16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_u32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void append_eth(std::vector<uint8_t>& buf, uint16_t ethertype) {
    // dst MAC
    buf.insert(buf.end(), {0x00, 0x11, 0x22, 0x33, 0x44, 0x55});
    // src MAC
    buf.insert(buf.end(), {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff});
    push_u16(buf, ethertype);
}

void append_vlan(std::vector<uint8_t>& buf, uint16_t vlan_id, uint16_t next_ethertype) {
    push_u16(buf, vlan_id);
    push_u16(buf, next_ethertype);
}

void append_ipv4(std::vector<uint8_t>& buf, uint8_t proto, uint16_t total_len,
                 std::array<uint8_t, 4> src, std::array<uint8_t, 4> dst,
                 uint8_t ver_ihl = 0x45, uint16_t flags_frag = 0x4000) {
    buf.push_back(ver_ihl);
    buf.push_back(0x00);
    push_u16(buf, total_len);
    push_u16(buf, 0x1234);
    push_u16(buf, flags_frag);
    buf.push_back(64);
    buf.push_back(proto);
    push_u16(buf, 0x0000);
    buf.insert(buf.end(), src.begin(), src.end());
    buf.insert(buf.end(), dst.begin(), dst.end());
}

void append_tcp(std::vector<uint8_t>& buf, uint16_t sport, uint16_t dport,
                uint32_t seq, uint32_t ack, uint8_t flags, uint8_t data_off_words = 5) {
    push_u16(buf, sport);
    push_u16(buf, dport);
    push_u32(buf, seq);
    push_u32(buf, ack);
    buf.push_back(static_cast<uint8_t>(data_off_words << 4));
    buf.push_back(flags);
    push_u16(buf, 64240);
    push_u16(buf, 0x0000);
    push_u16(buf, 0x0000);
}

void append_udp(std::vector<uint8_t>& buf, uint16_t sport, uint16_t dport, uint16_t len) {
    push_u16(buf, sport);
    push_u16(buf, dport);
    push_u16(buf, len);
    push_u16(buf, 0x0000);
}

void test_ipv4_tcp_with_payload() {
    std::vector<uint8_t> frame;
    append_eth(frame, dpi::kEtherTypeIPv4);
    const std::string payload = "HELLO";
    const uint16_t total_len = static_cast<uint16_t>(20 + 20 + payload.size());
    append_ipv4(frame, dpi::kIpProtoTcp, total_len, {192, 168, 1, 10}, {93, 184, 216, 34});
    append_tcp(frame, 54321, 443, 1001, 2002, 0x18 /* PSH|ACK */);
    frame.insert(frame.end(), payload.begin(), payload.end());
    // Trailing Ethernet padding must be stripped cleanly from payload_len.
    frame.insert(frame.end(), {0x00, 0x00, 0x00, 0x00});

    const auto pkt = dpi::PacketParser::parse(frame.data(), frame.size(),
                                              static_cast<uint32_t>(frame.size()), 42ULL);
    EXPECT_TRUE(pkt.ok());
    EXPECT_TRUE(pkt.l2_type == dpi::L2Type::Ethernet);
    EXPECT_TRUE(pkt.l3_type == dpi::L3Type::IPv4);
    EXPECT_TRUE(pkt.l4_type == dpi::L4Type::Tcp);
    EXPECT_TRUE(pkt.ipv4.src_ip.to_string() == "192.168.1.10");
    EXPECT_TRUE(pkt.ipv4.dst_ip.to_string() == "93.184.216.34");
    EXPECT_TRUE(pkt.tcp.src_port == 54321);
    EXPECT_TRUE(pkt.tcp.dst_port == 443);
    EXPECT_TRUE(pkt.tcp.seq == 1001);
    EXPECT_TRUE(pkt.tcp.ack == 2002);
    EXPECT_TRUE(pkt.tcp.psh() && pkt.tcp.ack_flag() && !pkt.tcp.syn());
    EXPECT_TRUE(pkt.payload_len == 5);
    EXPECT_TRUE(pkt.payload_ptr != nullptr);
    EXPECT_TRUE(std::memcmp(pkt.payload_ptr, "HELLO", 5) == 0);
}

void test_vlan_8021q_udp() {
    std::vector<uint8_t> frame;
    append_eth(frame, dpi::kEtherTypeVlan8021Q);
    append_vlan(frame, 100, dpi::kEtherTypeIPv4);
    append_ipv4(frame, dpi::kIpProtoUdp, 20 + 8 + 4, {10, 0, 0, 5}, {8, 8, 8, 8});
    append_udp(frame, 53000, 53, 8 + 4);
    frame.insert(frame.end(), {0xde, 0xad, 0xbe, 0xef});

    const auto pkt = dpi::PacketParser::parse(frame.data(), frame.size(),
                                              static_cast<uint32_t>(frame.size()), 100ULL);
    EXPECT_TRUE(pkt.ok());
    EXPECT_TRUE(pkt.ethernet.vlan_count == 1);
    EXPECT_TRUE(pkt.ethernet.vlan_ids[0] == 100);
    EXPECT_TRUE(pkt.ethernet.ether_type == dpi::kEtherTypeIPv4);
    EXPECT_TRUE(pkt.l4_type == dpi::L4Type::Udp);
    EXPECT_TRUE(pkt.udp.src_port == 53000);
    EXPECT_TRUE(pkt.udp.dst_port == 53);
    EXPECT_TRUE(pkt.payload_len == 4);
}

void test_arp_packet() {
    std::vector<uint8_t> frame;
    append_eth(frame, dpi::kEtherTypeArp);
    push_u16(frame, 1);       // Ethernet
    push_u16(frame, 0x0800);  // IPv4
    frame.push_back(6);       // hlen
    frame.push_back(4);       // plen
    push_u16(frame, 2);       // reply
    frame.insert(frame.end(), {0x02, 0x00, 0x00, 0x00, 0x00, 0x01});
    frame.insert(frame.end(), {192, 168, 1, 1});
    frame.insert(frame.end(), {0x02, 0x00, 0x00, 0x00, 0x00, 0x02});
    frame.insert(frame.end(), {192, 168, 1, 10});

    const auto pkt = dpi::PacketParser::parse(frame.data(), frame.size(),
                                              static_cast<uint32_t>(frame.size()), 200ULL);
    EXPECT_TRUE(pkt.ok());
    EXPECT_TRUE(pkt.l2_type == dpi::L2Type::Arp);
    EXPECT_TRUE(pkt.arp.opcode == 2);
    EXPECT_TRUE(pkt.arp.sender_mac.to_string() == "02:00:00:00:00:01");
    EXPECT_TRUE(pkt.arp.sender_ip.to_string() == "192.168.1.1");
    EXPECT_TRUE(pkt.arp.target_ip.to_string() == "192.168.1.10");
    EXPECT_TRUE(!pkt.arp.is_gratuitous());
}

void test_ipv6_tcp() {
    std::vector<uint8_t> frame;
    append_eth(frame, dpi::kEtherTypeIPv6);
    push_u32(frame, 0x60000000u);  // v6
    push_u16(frame, 20);           // payload_length (TCP header only)
    frame.push_back(dpi::kIpProtoTcp);
    frame.push_back(64);
    // src: 2001:db8::1
    frame.insert(frame.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    // dst: 2001:db8::2
    frame.insert(frame.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2});
    append_tcp(frame, 40000, 443, 1, 0, 0x02 /* SYN */);

    const auto pkt = dpi::PacketParser::parse(frame.data(), frame.size(),
                                              static_cast<uint32_t>(frame.size()), 300ULL);
    EXPECT_TRUE(pkt.ok());
    EXPECT_TRUE(pkt.l3_type == dpi::L3Type::IPv6);
    EXPECT_TRUE(pkt.l4_type == dpi::L4Type::Tcp);
    EXPECT_TRUE(pkt.ipv6.src_ip.to_string() == "2001:db8::1");
    EXPECT_TRUE(pkt.ipv6.dst_ip.to_string() == "2001:db8::2");
    EXPECT_TRUE(pkt.tcp.syn() && !pkt.tcp.ack_flag());
}

void test_icmp() {
    std::vector<uint8_t> frame;
    append_eth(frame, dpi::kEtherTypeIPv4);
    append_ipv4(frame, dpi::kIpProtoIcmp, 20 + 8, {10, 0, 0, 1}, {10, 0, 0, 2});
    frame.insert(frame.end(), {8, 0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01});

    const auto pkt = dpi::PacketParser::parse(frame.data(), frame.size(),
                                              static_cast<uint32_t>(frame.size()), 400ULL);
    EXPECT_TRUE(pkt.ok());
    EXPECT_TRUE(pkt.l4_type == dpi::L4Type::Icmp);
    EXPECT_TRUE(pkt.icmp.type == 8 && pkt.icmp.code == 0);
}

void test_malformed_and_truncated_safety() {
    // 1. Null / empty
    EXPECT_TRUE(dpi::PacketParser::parse(nullptr, 0, 0, 0).status == dpi::ParseStatus::Truncated);
    uint8_t dummy = 0;
    EXPECT_TRUE(dpi::PacketParser::parse(&dummy, 0, 100, 0).status == dpi::ParseStatus::Truncated);

    // 2. Short Ethernet header (13 bytes)
    std::vector<uint8_t> short_eth(13, 0);
    EXPECT_TRUE(dpi::PacketParser::parse(short_eth.data(), short_eth.size(), 60, 0).status ==
                dpi::ParseStatus::Truncated);

    // 3. Unsupported datalink type
    EXPECT_TRUE(dpi::PacketParser::parse(short_eth.data(), short_eth.size(), 60, 0, 999).status ==
                dpi::ParseStatus::UnsupportedLinkType);

    // 4. Truncated 802.1Q VLAN tag
    std::vector<uint8_t> trunc_vlan;
    append_eth(trunc_vlan, dpi::kEtherTypeVlan8021Q);
    trunc_vlan.push_back(0x00);
    EXPECT_TRUE(dpi::PacketParser::parse(trunc_vlan.data(), trunc_vlan.size(), 60, 0).status ==
                dpi::ParseStatus::Truncated);

    // 5. IPv4 IHL < 5
    std::vector<uint8_t> bad_ihl;
    append_eth(bad_ihl, dpi::kEtherTypeIPv4);
    append_ipv4(bad_ihl, dpi::kIpProtoTcp, 40, {1, 2, 3, 4}, {5, 6, 7, 8}, 0x43);
    EXPECT_TRUE(dpi::PacketParser::parse(bad_ihl.data(), bad_ihl.size(), 60, 0).status ==
                dpi::ParseStatus::MalformedHeader);

    // 6. IPv4 IHL claims 60 bytes but packet only has 20
    std::vector<uint8_t> ihl_oob;
    append_eth(ihl_oob, dpi::kEtherTypeIPv4);
    append_ipv4(ihl_oob, dpi::kIpProtoTcp, 60, {1, 2, 3, 4}, {5, 6, 7, 8}, 0x4F);
    EXPECT_TRUE(dpi::PacketParser::parse(ihl_oob.data(), ihl_oob.size(), 74, 0).status ==
                dpi::ParseStatus::Truncated);

    // 7. IPv4 total_length > caplen
    std::vector<uint8_t> len_oob;
    append_eth(len_oob, dpi::kEtherTypeIPv4);
    append_ipv4(len_oob, dpi::kIpProtoTcp, 1500, {1, 2, 3, 4}, {5, 6, 7, 8});
    EXPECT_TRUE(dpi::PacketParser::parse(len_oob.data(), len_oob.size(), 1514, 0).status ==
                dpi::ParseStatus::Truncated);

    // 8. TCP data offset < 5
    std::vector<uint8_t> bad_tcp_off;
    append_eth(bad_tcp_off, dpi::kEtherTypeIPv4);
    append_ipv4(bad_tcp_off, dpi::kIpProtoTcp, 40, {1, 2, 3, 4}, {5, 6, 7, 8});
    append_tcp(bad_tcp_off, 1234, 80, 0, 0, 0x02, 4);
    EXPECT_TRUE(dpi::PacketParser::parse(bad_tcp_off.data(), bad_tcp_off.size(), 54, 0).status ==
                dpi::ParseStatus::MalformedHeader);

    // 9. TCP data offset exceeds captured buffer
    std::vector<uint8_t> tcp_off_oob;
    append_eth(tcp_off_oob, dpi::kEtherTypeIPv4);
    append_ipv4(tcp_off_oob, dpi::kIpProtoTcp, 40, {1, 2, 3, 4}, {5, 6, 7, 8});
    append_tcp(tcp_off_oob, 1234, 80, 0, 0, 0x02, 15);
    EXPECT_TRUE(dpi::PacketParser::parse(tcp_off_oob.data(), tcp_off_oob.size(), 54, 0).status ==
                dpi::ParseStatus::Truncated);

    // 10. UDP length < 8
    std::vector<uint8_t> bad_udp;
    append_eth(bad_udp, dpi::kEtherTypeIPv4);
    append_ipv4(bad_udp, dpi::kIpProtoUdp, 28, {1, 2, 3, 4}, {5, 6, 7, 8});
    append_udp(bad_udp, 53, 53, 4);
    EXPECT_TRUE(dpi::PacketParser::parse(bad_udp.data(), bad_udp.size(), 42, 0).status ==
                dpi::ParseStatus::InvalidLength);

    // 11. Truncated ARP
    std::vector<uint8_t> short_arp;
    append_eth(short_arp, dpi::kEtherTypeArp);
    short_arp.insert(short_arp.end(), 10, 0x00);
    EXPECT_TRUE(dpi::PacketParser::parse(short_arp.data(), short_arp.size(), 60, 0).status ==
                dpi::ParseStatus::Truncated);

    // 12. Truncated IPv6 header
    std::vector<uint8_t> short_v6;
    append_eth(short_v6, dpi::kEtherTypeIPv6);
    short_v6.insert(short_v6.end(), 20, 0x60);
    EXPECT_TRUE(dpi::PacketParser::parse(short_v6.data(), short_v6.size(), 74, 0).status ==
                dpi::ParseStatus::Truncated);

    // 13. Non-first IPv4 fragment should not parse fake L4 header
    std::vector<uint8_t> frag;
    append_eth(frag, dpi::kEtherTypeIPv4);
    append_ipv4(frag, dpi::kIpProtoTcp, 24, {1, 2, 3, 4}, {5, 6, 7, 8}, 0x45, 0x0010);
    frag.insert(frag.end(), {0x11, 0x22, 0x33, 0x44});
    const auto frag_pkt = dpi::PacketParser::parse(frag.data(), frag.size(), 38, 0);
    EXPECT_TRUE(frag_pkt.ok());
    EXPECT_TRUE(frag_pkt.l4_type == dpi::L4Type::Other);
    EXPECT_TRUE(frag_pkt.payload_len == 4);
}

}  // namespace

int main() {
    test_ipv4_tcp_with_payload();
    test_vlan_8021q_udp();
    test_arp_packet();
    test_ipv6_tcp();
    test_icmp();
    test_malformed_and_truncated_safety();

    if (g_failures > 0) {
        std::cerr << "Packet parser tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All packet parser tests PASSED\n";
    return EXIT_SUCCESS;
}
