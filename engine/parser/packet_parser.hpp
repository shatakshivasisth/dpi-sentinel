#pragma once

#include "core/packet.hpp"
#include "parser/net_types.hpp"

#include <cstddef>
#include <cstdint>

namespace dpi {

// Safe, bounds-checked L2-L4 packet parser. Every byte read is validated against
// caplen (never wire/orig_len) so truncated or malformed packets cannot read OOB.
class PacketParser {
public:
    static ParsedPacket parse(const uint8_t* data,
                              std::size_t caplen,
                              uint32_t orig_len,
                              uint64_t timestamp_us,
                              int datalink_type = kDltEthernet) noexcept;

    static ParsedPacket parse(const RawPacket& raw) noexcept {
        return parse(raw.data.data(), raw.caplen, raw.orig_len, raw.timestamp_us, raw.datalink_type);
    }
};

}  // namespace dpi
