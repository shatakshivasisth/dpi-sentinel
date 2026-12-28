#include "detector/anomaly_detectors.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <string>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << msg << "\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(cond) expect((cond), #cond, __LINE__)

dpi::DnsMessage make_dns_query(const std::string& qname, uint16_t qtype) {
    dpi::DnsMessage msg;
    msg.status = dpi::DnsParseStatus::Ok;
    msg.is_response = false;
    msg.qd_count = 1;
    msg.questions.push_back(dpi::DnsQuestion{qname, qtype, 1});
    return msg;
}

void test_dns_entropy_and_tunnel_detection() {
    EXPECT_TRUE(std::fabs(dpi::DnsTunnelDetector::shannon_entropy("aaaa") - 0.0) < 1e-6);
    EXPECT_TRUE(std::fabs(dpi::DnsTunnelDetector::shannon_entropy("ab") - 1.0) < 1e-6);
    EXPECT_TRUE(dpi::DnsTunnelDetector::shannon_entropy("a3f9c8d2e1b47056a9c1f3e5d7b2") > 3.5);

    dpi::DnsTunnelDetector detector;

    // Normal short DNS A queries should NOT alert
    for (int i = 0; i < 6; ++i) {
        const auto res = detector.inspect(
            make_dns_query("www.example.com", dpi::kDnsTypeA),
            "192.168.1.10", "8.8.8.8", static_cast<uint16_t>(50000 + i), 53,
            static_cast<uint64_t>(i + 1) * uint64_t{500'000});
        EXPECT_TRUE(!res.has_value());
    }

    // High-entropy long TXT queries should alert
    bool triggered = false;
    const std::string payloads[] = {
        "mfrggzdfmztwq2lkgnqwmzldn5zwg43fojxgk4dsmfzg633u.tun.evil.example",
        "nrqw4zldmvrxizlsnzqwg33pnzxgk4dsmfzg633uoa2c43lf.tun.evil.example",
        "orqwg33pnzxgk4dsmfzg633uoa2c43lfgezdgnbvgi3tqmbq.tun.evil.example",
        "pjzg633uoa2c43lfgezdgnbvgi3tqmbqha4dqnbtgqztamrr.tun.evil.example",
        "qvrxizlsnzqwg33pnzxgk4dsmfzg633uoa2c43lfgezdgnbv.tun.evil.example",
        "rrqw4zldmvrxizlsnzqwg33pnzxgk4dsmfzg633uoa2c43lf.tun.evil.example",
    };
    for (std::size_t i = 0; i < 6; ++i) {
        const auto res = detector.inspect(
            make_dns_query(payloads[i], dpi::kDnsTypeTxt),
            "192.168.1.10", "8.8.8.8", static_cast<uint16_t>(51000 + i), 53,
            10'000'000ULL + static_cast<uint64_t>(i) * 300'000ULL);
        if (res.has_value()) {
            triggered = true;
            EXPECT_TRUE(res->type == dpi::AlertType::DnsTunneling);
            EXPECT_TRUE(res->score >= 55.0);
        }
    }
    EXPECT_TRUE(triggered);
}

void test_arp_spoof_and_garp_storm() {
    dpi::ArpSpoofDetector detector;

    dpi::ArpInfo legit;
    legit.opcode = 2;
    legit.sender_mac.bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    legit.sender_ip = dpi::IpAddress::from_v4({192, 168, 1, 1});
    legit.target_mac.bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x10};
    legit.target_ip = dpi::IpAddress::from_v4({192, 168, 1, 10});

    EXPECT_TRUE(!detector.inspect(legit, 1'000'000ULL).has_value());
    // Same MAC -> no alert
    EXPECT_TRUE(!detector.inspect(legit, 2'000'000ULL).has_value());

    // Different MAC claiming same IP -> ARP Spoofing alert
    dpi::ArpInfo spoof = legit;
    spoof.sender_mac.bytes = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x66};
    const auto conflict_alert = detector.inspect(spoof, 3'000'000ULL);
    EXPECT_TRUE(conflict_alert.has_value());
    EXPECT_TRUE(conflict_alert->type == dpi::AlertType::ArpSpoofing);
    EXPECT_TRUE(conflict_alert->reason.find("02:00:00:00:00:01") != std::string::npos);
    EXPECT_TRUE(conflict_alert->reason.find("de:ad:be:ef:00:66") != std::string::npos);

    // Gratuitous ARP storm (5 packets inside 10s window)
    dpi::ArpSpoofDetector garp_detector;
    dpi::ArpInfo garp = spoof;
    garp.target_ip = garp.sender_ip;
    garp.target_mac.bytes = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    bool storm_alerted = false;
    for (int i = 0; i < 6; ++i) {
        if (auto a = garp_detector.inspect(garp, uint64_t{10'000'000} + static_cast<uint64_t>(i) * uint64_t{200'000})) {
            storm_alerted = true;
            EXPECT_TRUE(a->type == dpi::AlertType::ArpSpoofing);
        }
    }
    EXPECT_TRUE(storm_alerted);
}

void test_c2_beaconing_iat_cv() {
    // Exact 1s intervals -> CV == 0.0
    const std::deque<uint64_t> exact_ts = {
        1'000'000, 2'000'000, 3'000'000, 4'000'000, 5'000'000, 6'000'000
    };
    const auto exact_stats = dpi::C2BeaconDetector::compute_iat_stats(exact_ts);
    EXPECT_TRUE(exact_stats.intervals == 5);
    EXPECT_TRUE(std::fabs(exact_stats.mean_us - 1'000'000.0) < 1e-3);
    EXPECT_TRUE(std::fabs(exact_stats.cv - 0.0) < 1e-6);

    dpi::C2BeaconDetector detector;
    dpi::FlowEntry beacon_flow;
    beacon_flow.initiator_ip = dpi::IpAddress::from_v4({192, 168, 10, 25});
    beacon_flow.responder_ip = dpi::IpAddress::from_v4({203, 0, 113, 55});
    beacon_flow.initiator_port = 50000;
    beacon_flow.responder_port = 443;
    beacon_flow.protocol = dpi::kIpProtoTcp;
    bool rev = false;
    beacon_flow.key = dpi::FlowKey::make(beacon_flow.initiator_ip, 50000,
                                         beacon_flow.responder_ip, 443, dpi::kIpProtoTcp, rev);
    // ~1.0s with small jitter
    beacon_flow.timestamps_us = {
        1'000'000, 2'020'000, 2'990'000, 4'040'000, 5'010'000, 6'030'000, 7'000'000
    };
    const auto beacon_alert = detector.inspect(beacon_flow, 7'000'000ULL);
    EXPECT_TRUE(beacon_alert.has_value());
    EXPECT_TRUE(beacon_alert->type == dpi::AlertType::C2Beaconing);

    // Bursty / irregular intervals (high CV) should NOT alert
    dpi::FlowEntry normal_flow = beacon_flow;
    normal_flow.responder_port = 8443;
    normal_flow.key = dpi::FlowKey::make(normal_flow.initiator_ip, 50000,
                                         normal_flow.responder_ip, 8443, dpi::kIpProtoTcp, rev);
    normal_flow.timestamps_us = {
        1'000'000, 1'050'000, 1'080'000, 4'500'000, 4'520'000, 12'000'000
    };
    EXPECT_TRUE(!detector.inspect(normal_flow, 12'000'000ULL).has_value());
}

}  // namespace

int main() {
    test_dns_entropy_and_tunnel_detection();
    test_arp_spoof_and_garp_storm();
    test_c2_beaconing_iat_cv();

    if (g_failures > 0) {
        std::cerr << "Detector tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All detector tests PASSED\n";
    return EXIT_SUCCESS;
}
