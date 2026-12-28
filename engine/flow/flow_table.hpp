#pragma once

#include "parser/net_types.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace dpi {

enum class TcpState : uint8_t {
    None = 0,
    Syn,
    SynAck,
    Established,
    Fin,
    Rst,
    Closed,
};

inline const char* tcp_state_name(TcpState state) noexcept {
    switch (state) {
        case TcpState::None:
            return "NONE";
        case TcpState::Syn:
            return "SYN";
        case TcpState::SynAck:
            return "SYN_ACK";
        case TcpState::Established:
            return "ESTABLISHED";
        case TcpState::Fin:
            return "FIN";
        case TcpState::Rst:
            return "RST";
        case TcpState::Closed:
            return "CLOSED";
    }
    return "UNKNOWN";
}

// Canonical bidirectional 5-tuple key so both directions map to the same flow entry.
struct FlowKey {
    IpAddress ip_a{};
    IpAddress ip_b{};
    uint16_t port_a = 0;
    uint16_t port_b = 0;
    uint8_t protocol = 0;

    bool operator==(const FlowKey&) const = default;

    // Returns canonical key and sets reversed=true if input endpoints were swapped.
    static FlowKey make(const IpAddress& src_ip,
                        uint16_t src_port,
                        const IpAddress& dst_ip,
                        uint16_t dst_port,
                        uint8_t protocol,
                        bool& reversed) noexcept;
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept;
};

struct DirectionSeqState {
    bool initialized = false;
    uint32_t next_expected_seq = 0;
    bool fin_seen = false;
};

struct FlowEntry {
    FlowKey key{};
    IpAddress initiator_ip{};
    uint16_t initiator_port = 0;
    IpAddress responder_ip{};
    uint16_t responder_port = 0;
    uint8_t protocol = 0;

    TcpState tcp_state = TcpState::None;
    DirectionSeqState fwd_seq{};
    DirectionSeqState rev_seq{};

    uint64_t packets_fwd = 0;
    uint64_t packets_rev = 0;
    uint64_t bytes_fwd = 0;
    uint64_t bytes_rev = 0;
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;

    uint64_t first_seen_us = 0;
    uint64_t last_seen_us = 0;
    std::deque<uint64_t> timestamps_us;         // Rolling packet timestamps
    std::deque<uint64_t> beacon_timestamps_us;  // Outbound payload timestamps (for IAT / C2 analysis)

    // L7 / TLS fingerprint metadata
    bool has_tls_client_hello = false;
    std::string sni;
    std::string ja3_hash;
    std::string ja3_raw;
    std::string ja4;
    std::string client_label = "Unknown";

    uint32_t alert_count = 0;
    std::string slice_id;

    [[nodiscard]] uint64_t total_packets() const noexcept { return packets_fwd + packets_rev; }
    [[nodiscard]] uint64_t total_bytes() const noexcept { return bytes_fwd + bytes_rev; }
};

struct FlowTableConfig {
    std::size_t max_flows = 65536;
    uint64_t idle_timeout_us = 120ULL * 1'000'000ULL;    // 2 minutes
    uint64_t closed_timeout_us = 15ULL * 1'000'000ULL;   // 15 seconds for FIN/RST/CLOSED
    std::size_t max_timestamps_per_flow = 64;
    uint64_t evict_interval_packets = 1024;
};

class FlowTable {
public:
    explicit FlowTable(FlowTableConfig config = {});

    // Inserts or updates the flow entry for a parsed TCP/UDP packet.
    // Returns pointer to the flow entry (valid until next mutation/eviction), or nullptr if non-IP/L4.
    FlowEntry* update(const ParsedPacket& pkt);

    // Removes idle/expired flows and enforces max_flows by evicting oldest-seen entries.
    // Returns number of flows evicted.
    std::size_t evict_expired(uint64_t now_us);

    [[nodiscard]] std::size_t active_flows() const noexcept { return flows_.size(); }
    [[nodiscard]] uint64_t total_flows_seen() const noexcept { return total_flows_seen_; }
    [[nodiscard]] uint64_t evicted_flows() const noexcept { return evicted_flows_; }
    [[nodiscard]] const FlowTableConfig& config() const noexcept { return config_; }

    // Snapshot copy for safe reporting / API serialization.
    [[nodiscard]] std::vector<FlowEntry> snapshot(std::size_t limit = 500) const;

    void clear() noexcept;

private:
    static bool endpoint_less(const IpAddress& ip1, uint16_t p1,
                              const IpAddress& ip2, uint16_t p2) noexcept;
    void update_tcp_state(FlowEntry& flow, const TcpInfo& tcp, std::size_t payload_len, bool is_fwd) noexcept;
    void append_timestamp(FlowEntry& flow, uint64_t ts_us);

    FlowTableConfig config_{};
    std::unordered_map<FlowKey, FlowEntry, FlowKeyHash> flows_;
    uint64_t packets_since_evict_ = 0;
    uint64_t total_flows_seen_ = 0;
    uint64_t evicted_flows_ = 0;
};

}  // namespace dpi
