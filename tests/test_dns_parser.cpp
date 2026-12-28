#include "parser/dns_parser.hpp"

#include <cstdint>
#include <cstdlib>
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

void push_label(std::vector<uint8_t>& buf, const std::string& label) {
    buf.push_back(static_cast<uint8_t>(label.size()));
    buf.insert(buf.end(), label.begin(), label.end());
}

void test_valid_a_and_txt_queries() {
    std::vector<uint8_t> pkt;
    push_u16(pkt, 0x1234);  // tx_id
    push_u16(pkt, 0x0100);  // standard query
    push_u16(pkt, 1);       // qd_count
    push_u16(pkt, 0);
    push_u16(pkt, 0);
    push_u16(pkt, 0);
    push_label(pkt, "aabbcc");
    push_label(pkt, "Evil");
    push_label(pkt, "Example");
    pkt.push_back(0x00);
    push_u16(pkt, dpi::kDnsTypeTxt);
    push_u16(pkt, 1);  // IN

    const auto msg = dpi::DnsParser::parse(pkt.data(), pkt.size());
    EXPECT_TRUE(msg.ok());
    EXPECT_TRUE(msg.tx_id == 0x1234);
    EXPECT_TRUE(!msg.is_response);
    EXPECT_TRUE(msg.qd_count == 1);
    EXPECT_TRUE(msg.is_txt_query());
    EXPECT_TRUE(!msg.is_null_query());
    EXPECT_TRUE(msg.primary_question() != nullptr);
    EXPECT_TRUE(msg.primary_question()->qname == "aabbcc.evil.example");
    EXPECT_TRUE(dpi::DnsParser::extract_base_domain("aabbcc.evil.example") == "evil.example");
    EXPECT_TRUE(dpi::DnsParser::extract_subdomain("aabbcc.evil.example") == "aabbcc");
    EXPECT_TRUE(dpi::DnsParser::extract_subdomain("example.com") == "");
}

void test_compression_pointer_decoding() {
    std::vector<uint8_t> pkt;
    push_u16(pkt, 0xABCD);
    push_u16(pkt, 0x8180);  // response, noerror
    push_u16(pkt, 2);       // 2 questions
    push_u16(pkt, 0);
    push_u16(pkt, 0);
    push_u16(pkt, 0);
    // Question 1 at offset 12: "www.example.com"
    push_label(pkt, "www");
    push_label(pkt, "example");  // offset 16
    push_label(pkt, "com");
    pkt.push_back(0x00);
    push_u16(pkt, dpi::kDnsTypeA);
    push_u16(pkt, 1);
    // Question 2: "api" + pointer to offset 16 ("example.com")
    push_label(pkt, "api");
    pkt.push_back(0xC0);
    pkt.push_back(16);
    push_u16(pkt, dpi::kDnsTypeAaaa);
    push_u16(pkt, 1);

    const auto msg = dpi::DnsParser::parse(pkt.data(), pkt.size());
    EXPECT_TRUE(msg.ok());
    EXPECT_TRUE(msg.is_response);
    EXPECT_TRUE(msg.rcode == 0);
    EXPECT_TRUE(msg.questions.size() == 2);
    EXPECT_TRUE(msg.questions[0].qname == "www.example.com");
    EXPECT_TRUE(msg.questions[1].qname == "api.example.com");
    EXPECT_TRUE(msg.questions[1].qtype == dpi::kDnsTypeAaaa);
}

void test_compression_loop_and_truncation_safety() {
    // Self-referential pointer at offset 12
    std::vector<uint8_t> loop_pkt;
    push_u16(loop_pkt, 1);
    push_u16(loop_pkt, 0x0100);
    push_u16(loop_pkt, 1);
    push_u16(loop_pkt, 0);
    push_u16(loop_pkt, 0);
    push_u16(loop_pkt, 0);
    loop_pkt.push_back(0xC0);
    loop_pkt.push_back(12);
    EXPECT_TRUE(dpi::DnsParser::parse(loop_pkt.data(), loop_pkt.size()).status ==
                dpi::DnsParseStatus::CompressionLoop);

    // 2-node cycle: 12 -> 14 -> 12
    std::vector<uint8_t> cycle_pkt;
    push_u16(cycle_pkt, 2);
    push_u16(cycle_pkt, 0x0100);
    push_u16(cycle_pkt, 1);
    push_u16(cycle_pkt, 0);
    push_u16(cycle_pkt, 0);
    push_u16(cycle_pkt, 0);
    cycle_pkt.push_back(0xC0);
    cycle_pkt.push_back(14);
    cycle_pkt.push_back(0xC0);
    cycle_pkt.push_back(12);
    EXPECT_TRUE(dpi::DnsParser::parse(cycle_pkt.data(), cycle_pkt.size()).status ==
                dpi::DnsParseStatus::CompressionLoop);

    // Truncated header
    std::vector<uint8_t> short_pkt(8, 0);
    EXPECT_TRUE(dpi::DnsParser::parse(short_pkt.data(), short_pkt.size()).status ==
                dpi::DnsParseStatus::Truncated);

    // Label length exceeds packet buffer
    std::vector<uint8_t> bad_len;
    push_u16(bad_len, 3);
    push_u16(bad_len, 0x0100);
    push_u16(bad_len, 1);
    push_u16(bad_len, 0);
    push_u16(bad_len, 0);
    push_u16(bad_len, 0);
    bad_len.push_back(40);
    bad_len.push_back('a');
    bad_len.push_back('b');
    EXPECT_TRUE(dpi::DnsParser::parse(bad_len.data(), bad_len.size()).status ==
                dpi::DnsParseStatus::Truncated);
}

}  // namespace

int main() {
    test_valid_a_and_txt_queries();
    test_compression_pointer_decoding();
    test_compression_loop_and_truncation_safety();

    if (g_failures > 0) {
        std::cerr << "DNS parser tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All DNS parser tests PASSED\n";
    return EXIT_SUCCESS;
}
