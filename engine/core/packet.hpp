#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace dpi {

// Fixed snaplen ceiling per ring slot so the hot path performs zero heap allocations.
inline constexpr std::size_t kMaxPacketBytes = 2048;

struct RawPacket {
    uint64_t timestamp_us = 0;
    uint32_t orig_len = 0;
    uint32_t caplen = 0;
    int datalink_type = 1;  // DLT_EN10MB default
    bool truncated = false;
    std::array<uint8_t, kMaxPacketBytes> data{};

    void copy_from(const uint8_t* src,
                   uint32_t captured_len,
                   uint32_t wire_len,
                   uint64_t ts_us,
                   int dlt = 1) noexcept {
        timestamp_us = ts_us;
        orig_len = wire_len;
        datalink_type = dlt;

        if (src == nullptr || captured_len == 0) {
            caplen = 0;
            truncated = (wire_len > 0);
            return;
        }

        const std::size_t to_copy = std::min<std::size_t>(captured_len, kMaxPacketBytes);
        std::memcpy(data.data(), src, to_copy);
        caplen = static_cast<uint32_t>(to_copy);
        truncated = (captured_len > kMaxPacketBytes) || (caplen < wire_len);
    }
};

struct RingStats {
    uint64_t pushed = 0;
    uint64_t popped = 0;
    uint64_t dropped = 0;
    std::size_t size = 0;
    std::size_t capacity = 0;
    double pps = 0.0;
};

}  // namespace dpi
