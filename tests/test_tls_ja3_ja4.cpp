#include "fingerprint/ja_fingerprint.hpp"
#include "fingerprint/signature_db.hpp"
#include "parser/tls_parser.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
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

void push_u24(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void append_ext(std::vector<uint8_t>& exts, uint16_t type, const std::vector<uint8_t>& body) {
    push_u16(exts, type);
    push_u16(exts, static_cast<uint16_t>(body.size()));
    exts.insert(exts.end(), body.begin(), body.end());
}

std::vector<uint8_t> build_client_hello(bool with_sni, bool with_alpn, bool tls13) {
    std::vector<uint8_t> exts;

    // GREASE extension (must be ignored by JA3 & JA4)
    append_ext(exts, 0x0A0A, {});

    if (with_sni) {
        const std::string host = "example.com";
        std::vector<uint8_t> sni_body;
        push_u16(sni_body, static_cast<uint16_t>(1 + 2 + host.size()));
        sni_body.push_back(0x00);  // host_name
        push_u16(sni_body, static_cast<uint16_t>(host.size()));
        sni_body.insert(sni_body.end(), host.begin(), host.end());
        append_ext(exts, 0x0000, sni_body);
    }

    // Supported groups (0x000A): GREASE 0x1A1A, X25519 (29), secp256r1 (23)
    {
        std::vector<uint8_t> body;
        push_u16(body, 6);
        push_u16(body, 0x1A1A);
        push_u16(body, 0x001D);
        push_u16(body, 0x0017);
        append_ext(exts, 0x000A, body);
    }

    // EC point formats (0x000B): uncompressed (0)
    append_ext(exts, 0x000B, {1, 0});

    if (with_alpn) {
        // ALPN (0x0010): "h2", "http/1.1"
        const std::vector<uint8_t> body = {
            0x00, 0x0C,
            0x02, 'h', '2',
            0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'
        };
        append_ext(exts, 0x0010, body);
    }

    // Signature algorithms (0x000D): 0x0403, 0x0804 (wire order preserved in JA4)
    {
        std::vector<uint8_t> body;
        push_u16(body, 4);
        push_u16(body, 0x0403);
        push_u16(body, 0x0804);
        append_ext(exts, 0x000D, body);
    }

    if (tls13) {
        // Supported versions (0x002B): GREASE 0x2A2A, TLS 1.3 (0x0304), TLS 1.2 (0x0303)
        std::vector<uint8_t> body;
        body.push_back(6);
        push_u16(body, 0x2A2A);
        push_u16(body, 0x0304);
        push_u16(body, 0x0303);
        append_ext(exts, 0x002B, body);
    }

    // Build ClientHello body
    std::vector<uint8_t> ch_body;
    push_u16(ch_body, 0x0303);                  // Legacy version TLS 1.2 (771)
    ch_body.insert(ch_body.end(), 32, 0x11);    // Random
    ch_body.push_back(0x00);                    // Session ID length

    // Cipher suites: GREASE 0x0A0A, 0x1301 (4865), 0xC02F (49199), 0x1302 (4866)
    push_u16(ch_body, 8);
    push_u16(ch_body, 0x0A0A);
    push_u16(ch_body, 0x1301);
    push_u16(ch_body, 0xC02F);
    push_u16(ch_body, 0x1302);

    // Compression methods: null (0)
    ch_body.push_back(1);
    ch_body.push_back(0);

    // Extensions
    push_u16(ch_body, static_cast<uint16_t>(exts.size()));
    ch_body.insert(ch_body.end(), exts.begin(), exts.end());

    // Handshake header
    std::vector<uint8_t> hs;
    hs.push_back(0x01);  // ClientHello
    push_u24(hs, static_cast<uint32_t>(ch_body.size()));
    hs.insert(hs.end(), ch_body.begin(), ch_body.end());

    // TLS Record header
    std::vector<uint8_t> rec;
    rec.push_back(0x16);  // Handshake
    push_u16(rec, 0x0301);
    push_u16(rec, static_cast<uint16_t>(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

void test_tls13_ja3_ja4() {
    const auto bytes = build_client_hello(true, true, true);
    const auto ch = dpi::TlsParser::parse_client_hello(bytes.data(), bytes.size());
    EXPECT_TRUE(ch.ok());
    EXPECT_TRUE(ch.sni == "example.com");
    EXPECT_TRUE(ch.effective_version() == 0x0304);
    EXPECT_TRUE(ch.alpn_protocols.size() == 2 && ch.alpn_protocols[0] == "h2");
    EXPECT_TRUE(dpi::TlsClientHello::is_grease(0x0A0A));
    EXPECT_TRUE(!dpi::TlsClientHello::is_grease(0x0A1A));

    // JA3: GREASE excluded, original wire order, decimal
    const auto ja3 = dpi::JaFingerprinter::compute_ja3(ch);
    const std::string expected_ja3_raw =
        "771,4865-49199-4866,0-10-11-16-13-43,29-23,0";
    EXPECT_TRUE(ja3.raw == expected_ja3_raw);
    EXPECT_TRUE(ja3.hash == dpi::JaFingerprinter::md5_hex(expected_ja3_raw));
    EXPECT_TRUE(ja3.hash.size() == 32);

    // JA4:
    //   ja4_a: t + 13 + d + 03 + 06 (all 6 non-GREASE exts incl. SNI & ALPN) + h2
    //   ja4_b_input: sorted non-GREASE ciphers -> 1301,1302,c02f
    //   ja4_c_input: sorted non-GREASE exts excl. 0000 & 0010 -> 000a,000b,000d,002b
    //                + '_' + wire-order sigalgs -> 0403,0804
    const auto ja4 = dpi::JaFingerprinter::compute_ja4(ch, false);
    EXPECT_TRUE(ja4.ja4_a == "t13d0306h2");
    EXPECT_TRUE(ja4.ja4_b_input == "1301,1302,c02f");
    EXPECT_TRUE(ja4.ja4_c_input == "000a,000b,000d,002b_0403,0804");

    const std::string expected_ja4 =
        "t13d0306h2_" +
        dpi::JaFingerprinter::sha256_hex("1301,1302,c02f").substr(0, 12) + "_" +
        dpi::JaFingerprinter::sha256_hex("000a,000b,000d,002b_0403,0804").substr(0, 12);
    EXPECT_TRUE(ja4.full == expected_ja4);
}

void test_tls12_no_sni_no_alpn() {
    const auto bytes = build_client_hello(false, false, false);
    const auto ch = dpi::TlsParser::parse_client_hello(bytes.data(), bytes.size());
    EXPECT_TRUE(ch.ok());
    EXPECT_TRUE(ch.sni.empty());
    EXPECT_TRUE(ch.effective_version() == 0x0303);

    const auto ja4 = dpi::JaFingerprinter::compute_ja4(ch, false);
    EXPECT_TRUE(ja4.ja4_a == "t12i030300");
    EXPECT_TRUE(ja4.ja4_c_input == "000a,000b,000d_0403,0804");
}

void test_malformed_tls_and_signature_db() {
    // Non-handshake content type (Application Data 0x17)
    const uint8_t app_data[] = {0x17, 0x03, 0x03, 0x00, 0x01, 0x00};
    EXPECT_TRUE(dpi::TlsParser::parse_client_hello(app_data, sizeof(app_data)).status ==
                dpi::TlsParseStatus::NotTlsHandshake);

    // Truncated record
    const uint8_t trunc_rec[] = {0x16, 0x03, 0x01, 0x00, 0x50, 0x01};
    EXPECT_TRUE(dpi::TlsParser::parse_client_hello(trunc_rec, sizeof(trunc_rec)).status ==
                dpi::TlsParseStatus::Truncated);

    // Signature DB load + lookup + Unknown fallback
    dpi::SignatureDb db;
    std::string err;
    const std::string json = R"({"_comment":"test","deadbeef":"Test Client"})";
    EXPECT_TRUE(db.load_json_string(json, err));
    EXPECT_TRUE(db.size() == 1);
    EXPECT_TRUE(db.lookup("DEADBEEF") == "Test Client");
    EXPECT_TRUE(db.lookup("00000000") == "Unknown");

    // Standard known MD5 / SHA-256 sanity vectors
    EXPECT_TRUE(dpi::JaFingerprinter::md5_hex("abc") == "900150983cd24fb0d6963f7d28e17f72");
    EXPECT_TRUE(dpi::JaFingerprinter::sha256_hex("abc") ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

}  // namespace

int main() {
    test_tls13_ja3_ja4();
    test_tls12_no_sni_no_alpn();
    test_malformed_tls_and_signature_db();

    if (g_failures > 0) {
        std::cerr << "TLS/JA3/JA4 tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All TLS/JA3/JA4 tests PASSED\n";
    return EXIT_SUCCESS;
}
