#include "flow/flow_table.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << msg << "\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(cond) expect((cond), #cond, __LINE__)

dpi::ParsedPacket make_tcp(const dpi::IpAddress& src, uint16_t sport,
                           const dpi::IpAddress& dst, uint16_t dport,
                           uint32_t seq, uint32_t ack, uint8_t flags,
                           std::size_t payload_len, uint64_t ts_us) {
    dpi::ParsedPacket pkt;
    pkt.status = dpi::ParseStatus::Ok;
    pkt.l2_type = dpi::L2Type::Ethernet;
    pkt.l3_type = dpi::L3Type::IPv4;
    pkt.l4_type = dpi::L4Type::Tcp;
    pkt.timestamp_us = ts_us;
    pkt.orig_len = static_cast<uint32_t>(54 + payload_len);
    pkt.caplen = pkt.orig_len;
    pkt.ipv4.src_ip = src;
    pkt.ipv4.dst_ip = dst;
    pkt.ipv4.protocol = dpi::kIpProtoTcp;
    pkt.tcp.src_port = sport;
    pkt.tcp.dst_port = dport;
    pkt.tcp.seq = seq;
    pkt.tcp.ack = ack;
    pkt.tcp.flags = flags;
    pkt.payload_len = payload_len;
    return pkt;
}

void test_tcp_lifecycle_and_bidirectional_key() {
    dpi::FlowTable table;
    const auto client = dpi::IpAddress::from_v4({10, 0, 0, 10});
    const auto server = dpi::IpAddress::from_v4({93, 184, 216, 34});

    auto* f1 = table.update(make_tcp(client, 50000, server, 443, 100, 0, 0x02 /* SYN */, 0, 1'000'000));
    EXPECT_TRUE(f1 != nullptr);
    EXPECT_TRUE(f1->tcp_state == dpi::TcpState::Syn);
    EXPECT_TRUE(table.active_flows() == 1);

    auto* f2 = table.update(make_tcp(server, 443, client, 50000, 200, 101, 0x12 /* SYN+ACK */, 0, 1'010'000));
    EXPECT_TRUE(f2 == f1);
    EXPECT_TRUE(f1->tcp_state == dpi::TcpState::SynAck);

    auto* f3 = table.update(make_tcp(client, 50000, server, 443, 101, 201, 0x10 /* ACK */, 0, 1'020'000));
    EXPECT_TRUE(f3 == f1);
    EXPECT_TRUE(f1->tcp_state == dpi::TcpState::Established);

    // Normal payload + retransmission + out-of-order
    table.update(make_tcp(client, 50000, server, 443, 101, 201, 0x18, 100, 1'030'000));
    table.update(make_tcp(client, 50000, server, 443, 101, 201, 0x18, 100, 1'040'000));  // retransmit
    table.update(make_tcp(client, 50000, server, 443, 301, 201, 0x18, 50, 1'050'000));   // gap -> OOO
    EXPECT_TRUE(f1->retransmissions == 1);
    EXPECT_TRUE(f1->out_of_order == 1);

    // Graceful close (FIN from both sides)
    table.update(make_tcp(client, 50000, server, 443, 351, 201, 0x11 /* FIN+ACK */, 0, 1'060'000));
    EXPECT_TRUE(f1->tcp_state == dpi::TcpState::Fin);
    table.update(make_tcp(server, 443, client, 50000, 201, 352, 0x11 /* FIN+ACK */, 0, 1'070'000));
    EXPECT_TRUE(f1->tcp_state == dpi::TcpState::Closed);
    EXPECT_TRUE(f1->packets_fwd == 6);
    EXPECT_TRUE(f1->packets_rev == 2);
}

void test_idle_and_max_table_eviction() {
    dpi::FlowTableConfig cfg;
    cfg.max_flows = 3;
    cfg.idle_timeout_us = 10'000'000;   // 10s
    cfg.closed_timeout_us = 2'000'000;  // 2s
    cfg.evict_interval_packets = 0;     // manual eviction checks
    cfg.max_timestamps_per_flow = 4;

    dpi::FlowTable table(cfg);
    const auto dst = dpi::IpAddress::from_v4({8, 8, 8, 8});

    for (uint8_t i = 1; i <= 5; ++i) {
        const auto src = dpi::IpAddress::from_v4({10, 0, 0, i});
        table.update(make_tcp(src, static_cast<uint16_t>(40000 + i), dst, 443, 1, 0, 0x02, 0,
                              static_cast<uint64_t>(i) * 1'000'000));
    }
    EXPECT_TRUE(table.active_flows() == 3);
    EXPECT_TRUE(table.evicted_flows() == 2);

    // Expire remaining flows after idle timeout
    const std::size_t expired = table.evict_expired(20'000'000);
    EXPECT_TRUE(expired == 3);
    EXPECT_TRUE(table.active_flows() == 0);
    EXPECT_TRUE(table.evicted_flows() == 5);
}

void test_rolling_timestamp_cap_and_rst() {
    dpi::FlowTableConfig cfg;
    cfg.max_timestamps_per_flow = 3;
    dpi::FlowTable table(cfg);
    const auto a = dpi::IpAddress::from_v4({192, 168, 1, 2});
    const auto b = dpi::IpAddress::from_v4({192, 168, 1, 3});

    dpi::FlowEntry* f = nullptr;
    for (uint64_t i = 1; i <= 6; ++i) {
        f = table.update(make_tcp(a, 1234, b, 80, static_cast<uint32_t>(i), 0, 0x10, 1, i * 1000));
    }
    EXPECT_TRUE(f != nullptr);
    EXPECT_TRUE(f->timestamps_us.size() == 3);
    EXPECT_TRUE(f->timestamps_us.front() == 4000);
    EXPECT_TRUE(f->timestamps_us.back() == 6000);

    table.update(make_tcp(b, 80, a, 1234, 1, 7, 0x04 /* RST */, 0, 7000));
    EXPECT_TRUE(f->tcp_state == dpi::TcpState::Rst);
}

}  // namespace

int main() {
    test_tcp_lifecycle_and_bidirectional_key();
    test_idle_and_max_table_eviction();
    test_rolling_timestamp_cap_and_rst();

    if (g_failures > 0) {
        std::cerr << "Flow table tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All flow table tests PASSED\n";
    return EXIT_SUCCESS;
}
