#include "fingerprint/ja_fingerprint.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <vector>

namespace dpi {
namespace {

std::string to_hex_lower(const unsigned char* digest, unsigned int len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(static_cast<std::size_t>(len) * 2u);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(kHex[(digest[i] >> 4) & 0x0Fu]);
        out.push_back(kHex[digest[i] & 0x0Fu]);
    }
    return out;
}

std::string evp_digest_hex(const std::string& input, const EVP_MD* md) {
    if (md == nullptr) {
        return "";
    }
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return "";
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;
    const bool ok =
        EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
        EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
        EVP_DigestFinal_ex(ctx, digest.data(), &digest_len) == 1;

    EVP_MD_CTX_free(ctx);
    return ok ? to_hex_lower(digest.data(), digest_len) : "";
}

std::string join_u16_dec_no_grease(const std::vector<uint16_t>& values) {
    std::string out;
    bool first = true;
    for (uint16_t v : values) {
        if (TlsClientHello::is_grease(v)) {
            continue;
        }
        if (!first) {
            out.push_back('-');
        }
        out += std::to_string(v);
        first = false;
    }
    return out;
}

std::string join_u8_dec(const std::vector<uint8_t>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i > 0) {
            out.push_back('-');
        }
        out += std::to_string(values[i]);
    }
    return out;
}

std::string format_u16_hex4(uint16_t v) {
    char buf[5]{};
    std::snprintf(buf, sizeof(buf), "%04x", v);
    return std::string(buf);
}

std::string join_u16_hex4_csv(const std::vector<uint16_t>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out += format_u16_hex4(values[i]);
    }
    return out;
}

const char* ja4_version_code(uint16_t ver) noexcept {
    switch (ver) {
        case 0x0304:
            return "13";
        case 0x0303:
            return "12";
        case 0x0302:
            return "11";
        case 0x0301:
            return "10";
        case 0x0300:
            return "s3";
        case 0x0200:
            return "s2";
        case 0xfeff:
            return "d1";
        case 0xfefd:
            return "d2";
        case 0xfefc:
            return "d3";
        default:
            return "00";
    }
}

std::string ja4_alpn_code(const std::vector<std::string>& alpn_protocols) {
    if (alpn_protocols.empty() || alpn_protocols.front().empty()) {
        return "00";
    }
    const std::string& first = alpn_protocols.front();
    const unsigned char c1 = static_cast<unsigned char>(first.front());
    const unsigned char c2 = static_cast<unsigned char>(first.back());

    auto encode_char = [](unsigned char c, bool first_nibble) -> char {
        if (std::isalnum(c)) {
            return static_cast<char>(c);
        }
        static constexpr char kHex[] = "0123456789abcdef";
        return first_nibble ? kHex[(c >> 4) & 0x0Fu] : kHex[c & 0x0Fu];
    };

    std::string out;
    out.push_back(encode_char(c1, true));
    out.push_back(encode_char(c2, false));
    return out;
}

std::string format_count_2digits(std::size_t count) {
    const std::size_t clamped = std::min<std::size_t>(count, 99);
    char buf[3]{};
    std::snprintf(buf, sizeof(buf), "%02zu", clamped);
    return std::string(buf);
}

}  // namespace

std::string JaFingerprinter::md5_hex(const std::string& input) {
    return evp_digest_hex(input, EVP_md5());
}

std::string JaFingerprinter::sha256_hex(const std::string& input) {
    return evp_digest_hex(input, EVP_sha256());
}

Ja3Result JaFingerprinter::compute_ja3(const TlsClientHello& ch) {
    Ja3Result res;
    res.raw = std::to_string(ch.client_version) + "," +
              join_u16_dec_no_grease(ch.cipher_suites) + "," +
              join_u16_dec_no_grease(ch.extensions) + "," +
              join_u16_dec_no_grease(ch.supported_groups) + "," +
              join_u8_dec(ch.ec_point_formats);
    res.hash = md5_hex(res.raw);
    return res;
}

Ja4Result JaFingerprinter::compute_ja4(const TlsClientHello& ch, bool is_quic) {
    Ja4Result res;

    // Filter non-GREASE cipher suites.
    std::vector<uint16_t> ciphers;
    ciphers.reserve(ch.cipher_suites.size());
    for (uint16_t cs : ch.cipher_suites) {
        if (!TlsClientHello::is_grease(cs)) {
            ciphers.push_back(cs);
        }
    }

    // Filter non-GREASE extensions. Per FoxIO JA4 spec:
    //   - ja4_a counts ALL non-GREASE extensions (including SNI 0x0000 and ALPN 0x0010).
    //   - ja4_c hashes sorted non-GREASE extensions EXCLUDING SNI 0x0000 and ALPN 0x0010.
    std::size_t ext_count_all = 0;
    std::vector<uint16_t> exts_for_hash;
    exts_for_hash.reserve(ch.extensions.size());
    for (uint16_t ext : ch.extensions) {
        if (TlsClientHello::is_grease(ext)) {
            continue;
        }
        ++ext_count_all;
        if (ext != 0x0000 && ext != 0x0010) {
            exts_for_hash.push_back(ext);
        }
    }

    // Non-GREASE signature algorithms keep original wire order.
    std::vector<uint16_t> sigalgs;
    sigalgs.reserve(ch.signature_algorithms.size());
    for (uint16_t sa : ch.signature_algorithms) {
        if (!TlsClientHello::is_grease(sa)) {
            sigalgs.push_back(sa);
        }
    }

    const char transport = is_quic ? 'q' : 't';
    const char* version = ja4_version_code(ch.effective_version());
    const char sni_flag = ch.sni.empty() ? 'i' : 'd';

    res.ja4_a.reserve(10);
    res.ja4_a.push_back(transport);
    res.ja4_a += version;
    res.ja4_a.push_back(sni_flag);
    res.ja4_a += format_count_2digits(ciphers.size());
    res.ja4_a += format_count_2digits(ext_count_all);
    res.ja4_a += ja4_alpn_code(ch.alpn_protocols);

    std::sort(ciphers.begin(), ciphers.end());
    res.ja4_b_input = join_u16_hex4_csv(ciphers);
    const std::string ja4_b = ciphers.empty() ? "000000000000" : sha256_hex(res.ja4_b_input).substr(0, 12);

    std::sort(exts_for_hash.begin(), exts_for_hash.end());
    std::string exts_csv = join_u16_hex4_csv(exts_for_hash);
    std::string sigalgs_csv = join_u16_hex4_csv(sigalgs);

    if (!exts_csv.empty() && !sigalgs_csv.empty()) {
        res.ja4_c_input = exts_csv + "_" + sigalgs_csv;
    } else if (!exts_csv.empty()) {
        res.ja4_c_input = exts_csv;
    } else {
        res.ja4_c_input = sigalgs_csv;
    }

    const std::string ja4_c =
        res.ja4_c_input.empty() ? "000000000000" : sha256_hex(res.ja4_c_input).substr(0, 12);

    res.full = res.ja4_a + "_" + ja4_b + "_" + ja4_c;
    return res;
}

}  // namespace dpi
