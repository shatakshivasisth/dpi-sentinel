#pragma once

#include "parser/tls_parser.hpp"

#include <string>

namespace dpi {

struct Ja3Result {
    std::string raw;   // SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
    std::string hash;  // 32-char lowercase hex MD5
};

struct Ja4Result {
    std::string ja4_a;
    std::string ja4_b_input;
    std::string ja4_c_input;
    std::string full;  // ja4_a + "_" + sha256_12(ja4_b) + "_" + sha256_12(ja4_c)
};

class JaFingerprinter {
public:
    // Computes JA3 fingerprint (GREASE excluded, MD5 via OpenSSL EVP).
    static Ja3Result compute_ja3(const TlsClientHello& ch);

    // Computes FoxIO JA4 fingerprint (GREASE excluded, SHA-256 via OpenSSL EVP).
    static Ja4Result compute_ja4(const TlsClientHello& ch, bool is_quic = false);

    // Utility hash helpers backed by OpenSSL EVP API.
    static std::string md5_hex(const std::string& input);
    static std::string sha256_hex(const std::string& input);
};

}  // namespace dpi
