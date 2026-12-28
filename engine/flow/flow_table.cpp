#include "flow/flow_table.hpp"

#include <algorithm>
#include <cstring>

namespace dpi {
namespace {

int compare_ip(const IpAddress& a, const IpAddress& b) noexcept {
    if (a.is_v6 != b.is_v6) {
        return a.is_v6 ? 1 : -1;
    }
    const std::size_t cmp_len = a.is_v6 ? 16 : 4;
    return std::memcmp(a.bytes.data(), b.bytes.data(), cmp_len);
}

inline void hash_combine(std::size_t& seed, std::size_t value) noexcept {
    seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
}

inline std::size_t hash_ip(const IpAddress& ip) noexcept {
    std::size_t seed = ip.is_v6 ? 1 : 0;
    const std::size_t len = ip.is_v6 ? 16 : 4;
    for (std::size_t i = 0; i < len; ++i) {
        hash_combine(seed, ip.bytes[i]);
    }
    return seed;
}

// Signed TCP sequence comparison handles 32-bit wraparound (RFC 1982).
inline int32_t seq_diff(uint32_t a, uint32_t b) noexcept {
    return static_cast<int32_t>(a - b);
}

}  // namespace

bool FlowTable::endpoint_less(const IpAddress& ip1, uint16_t p1,
                              const IpAddress& ip2, uint16_t p2) noexcept {
    const int cmp = compare_ip(ip1, ip2);
    if (cmp != 0) {
        return cmp < 0;
    }
    return p1 < p2;
}

FlowKey FlowKey::make(const IpAddress& src_ip,
                      uint16_t src_port,
                      const IpAddress& dst_ip,
                      uint16_t dst_port,
                      uint8_t protocol,
                      bool& reversed) noexcept {
    FlowKey key;
    key.protocol = protocol;
    if (compare_ip(src_ip, dst_ip) < 0 ||
        (compare_ip(src_ip, dst_ip) == 0 && src_port <= dst_port)) {
        key.ip_a = src_ip;
        key.port_a = src_port;
        key.ip_b = dst_ip;
        key.port_b = dst_port;
        reversed = false;
    } else {
        key.ip_a = dst_ip;
        key.port_a = dst_port;
        key.ip_b = src_ip;
        key.port_b = src_port;
        reversed = true;
    }
    return key;
}

std::size_t FlowKeyHash::operator()(const FlowKey& k) const noexcept {
    std::size_t seed = hash_ip(k.ip_a);
    hash_combine(seed, hash_ip(k.ip_b));
    hash_combine(seed, static_cast<std::size_t>(k.port_a));
    hash_combine(seed, static_cast<std::size_t>(k.port_b));
    hash_combine(seed, static_cast<std::size_t>(k.protocol));
    return seed;
}

FlowTable::FlowTable(FlowTableConfig config)
    : config_(config) {
    flows_.reserve(std::min<std::size_t>(config_.max_flows, 4096));
}

void FlowTable::append_timestamp(FlowEntry& flow, uint64_t ts_us) {
    if (config_.max_timestamps_per_flow == 0) {
        return;
    }
    if (flow.timestamps_us.size() >= config_.max_timestamps_per_flow) {
        flow.timestamps_us.pop_front();
    }
    flow.timestamps_us.push_back(ts_us);
}

void FlowTable::update_tcp_state(FlowEntry& flow,
                                 const TcpInfo& tcp,
                                 std::size_t payload_len,
                                 bool is_fwd) noexcept {
    DirectionSeqState& dir = is_fwd ? flow.fwd_seq : flow.rev_seq;
    const uint32_t seq_consumed =
        static_cast<uint32_t>(payload_len) + (tcp.syn() ? 1u : 0u) + (tcp.fin() ? 1u : 0u);

    if (!dir.initialized) {
        dir.initialized = true;
        dir.next_expected_seq = tcp.seq + seq_consumed;
    } else if (seq_consumed > 0) {
        const int32_t diff = seq_diff(tcp.seq, dir.next_expected_seq);
        if (diff < 0) {
            // Segment begins before expected next sequence number -> retransmission (or overlap).
            ++flow.retransmissions;
            const uint32_t seg_end = tcp.seq + seq_consumed;
            if (seq_diff(seg_end, dir.next_expected_seq) > 0) {
                dir.next_expected_seq = seg_end;
            }
        } else if (diff > 0) {
            // Gap before this segment -> out-of-order arrival.
            ++flow.out_of_order;
            dir.next_expected_seq = tcp.seq + seq_consumed;
        } else {
            dir.next_expected_seq += seq_consumed;
        }
    }

    if (tcp.rst()) {
        flow.tcp_state = TcpState::Rst;
        return;
    }

    if (tcp.fin()) {
        dir.fin_seen = true;
        if (flow.fwd_seq.fin_seen && flow.rev_seq.fin_seen) {
            flow.tcp_state = TcpState::Closed;
        } else {
            flow.tcp_state = TcpState::Fin;
        }
        return;
    }

    if (flow.tcp_state == TcpState::Rst || flow.tcp_state == TcpState::Closed) {
        return;
    }

    if (tcp.syn() && !tcp.ack_flag()) {
        if (flow.tcp_state == TcpState::None) {
            flow.tcp_state = TcpState::Syn;
        }
    } else if (tcp.syn() && tcp.ack_flag()) {
        if (flow.tcp_state == TcpState::None || flow.tcp_state == TcpState::Syn) {
            flow.tcp_state = TcpState::SynAck;
        }
    } else if (tcp.ack_flag() || payload_len > 0) {
        if (flow.tcp_state == TcpState::SynAck || flow.tcp_state == TcpState::Syn ||
            flow.tcp_state == TcpState::None) {
            flow.tcp_state = TcpState::Established;
        }
    }
}

FlowEntry* FlowTable::update(const ParsedPacket& pkt) {
    if (!pkt.ok()) {
        return nullptr;
    }
    const IpAddress* src_ip = pkt.src_ip();
    const IpAddress* dst_ip = pkt.dst_ip();
    if (src_ip == nullptr || dst_ip == nullptr) {
        return nullptr;
    }
    if (pkt.l4_type != L4Type::Tcp && pkt.l4_type != L4Type::Udp) {
        return nullptr;
    }

    const uint8_t proto = (pkt.l4_type == L4Type::Tcp) ? kIpProtoTcp : kIpProtoUdp;
    const uint16_t src_port = pkt.src_port();
    const uint16_t dst_port = pkt.dst_port();

    bool reversed = false;
    const FlowKey key = FlowKey::make(*src_ip, src_port, *dst_ip, dst_port, proto, reversed);
    (void)reversed;

    if (config_.evict_interval_packets > 0 &&
        ++packets_since_evict_ >= config_.evict_interval_packets) {
        packets_since_evict_ = 0;
        (void)evict_expired(pkt.timestamp_us);
    }

    auto it = flows_.find(key);
    if (it == flows_.end()) {
        if (config_.max_flows > 0 && flows_.size() >= config_.max_flows) {
            (void)evict_expired(pkt.timestamp_us);
            if (flows_.size() >= config_.max_flows) {
                const std::size_t to_evict = flows_.size() - config_.max_flows + 1;
                std::vector<std::pair<uint64_t, FlowKey>> ages;
                ages.reserve(flows_.size());
                for (const auto& [k, f] : flows_) {
                    ages.emplace_back(f.last_seen_us, k);
                }
                std::partial_sort(ages.begin(),
                                  ages.begin() + static_cast<std::ptrdiff_t>(to_evict),
                                  ages.end(),
                                  [](const auto& a, const auto& b) { return a.first < b.first; });
                for (std::size_t i = 0; i < to_evict; ++i) {
                    if (flows_.erase(ages[i].second) > 0) {
                        ++evicted_flows_;
                    }
                }
            }
        }

        FlowEntry entry;
        entry.key = key;
        entry.initiator_ip = *src_ip;
        entry.initiator_port = src_port;
        entry.responder_ip = *dst_ip;
        entry.responder_port = dst_port;
        entry.protocol = proto;
        entry.first_seen_us = pkt.timestamp_us;
        entry.last_seen_us = pkt.timestamp_us;

        auto [inserted_it, ok] = flows_.emplace(key, std::move(entry));
        (void)ok;
        it = inserted_it;
        ++total_flows_seen_;
    }

    FlowEntry& flow = it->second;
    const bool is_fwd = (flow.initiator_ip == *src_ip && flow.initiator_port == src_port);

    if (is_fwd) {
        ++flow.packets_fwd;
        flow.bytes_fwd += pkt.orig_len;
    } else {
        ++flow.packets_rev;
        flow.bytes_rev += pkt.orig_len;
    }

    if (pkt.timestamp_us > flow.last_seen_us || flow.last_seen_us == 0) {
        flow.last_seen_us = pkt.timestamp_us;
    }
    append_timestamp(flow, pkt.timestamp_us);

    if (is_fwd && pkt.payload_len > 0 && config_.max_timestamps_per_flow > 0) {
        if (flow.beacon_timestamps_us.size() >= config_.max_timestamps_per_flow) {
            flow.beacon_timestamps_us.pop_front();
        }
        flow.beacon_timestamps_us.push_back(pkt.timestamp_us);
    }

    if (pkt.l4_type == L4Type::Tcp) {
        update_tcp_state(flow, pkt.tcp, pkt.payload_len, is_fwd);
    }

    return &flow;
}

std::size_t FlowTable::evict_expired(uint64_t now_us) {
    std::size_t evicted = 0;

    for (auto it = flows_.begin(); it != flows_.end();) {
        const FlowEntry& f = it->second;
        const bool is_closed =
            (f.tcp_state == TcpState::Rst || f.tcp_state == TcpState::Closed);
        const uint64_t timeout = is_closed ? config_.closed_timeout_us : config_.idle_timeout_us;
        const uint64_t idle = now_us >= f.last_seen_us ? (now_us - f.last_seen_us) : 0;

        if (idle >= timeout) {
            it = flows_.erase(it);
            ++evicted;
        } else {
            ++it;
        }
    }

    // Hard cap protection: evict oldest-seen flows if table still exceeds max_flows.
    if (config_.max_flows > 0 && flows_.size() > config_.max_flows) {
        const std::size_t excess = flows_.size() - config_.max_flows;
        std::vector<std::pair<uint64_t, FlowKey>> ages;
        ages.reserve(flows_.size());
        for (const auto& [k, f] : flows_) {
            ages.emplace_back(f.last_seen_us, k);
        }
        std::partial_sort(ages.begin(),
                          ages.begin() + static_cast<std::ptrdiff_t>(excess),
                          ages.end(),
                          [](const auto& a, const auto& b) { return a.first < b.first; });
        for (std::size_t i = 0; i < excess; ++i) {
            if (flows_.erase(ages[i].second) > 0) {
                ++evicted;
            }
        }
    }

    evicted_flows_ += evicted;
    return evicted;
}

std::vector<FlowEntry> FlowTable::snapshot(std::size_t limit) const {
    std::vector<FlowEntry> out;
    out.reserve(std::min(flows_.size(), limit));
    for (const auto& [key, entry] : flows_) {
        (void)key;
        out.push_back(entry);
    }
    std::sort(out.begin(), out.end(), [](const FlowEntry& a, const FlowEntry& b) {
        return a.last_seen_us > b.last_seen_us;
    });
    if (out.size() > limit) {
        out.resize(limit);
    }
    return out;
}

void FlowTable::clear() noexcept {
    flows_.clear();
    packets_since_evict_ = 0;
}

}  // namespace dpi
