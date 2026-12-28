#pragma once

#include "detector/alert_types.hpp"
#include "flow/flow_table.hpp"
#include "parser/dns_parser.hpp"
#include "parser/net_types.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace dpi {

// -------- 1. DNS Tunneling Detector --------

struct DnsTunnelConfig {
    double entropy_threshold = 3.5;
    std::size_t min_subdomain_len = 20;
    std::size_t max_label_len = 35;
    std::size_t max_qname_len = 60;
    double txt_null_ratio_threshold = 0.35;
    std::size_t min_domain_queries = 6;
    std::size_t unique_subdomain_threshold = 8;
    uint64_t window_us = 60ULL * 1'000'000ULL;
    uint64_t cooldown_us = 15ULL * 1'000'000ULL;
    std::size_t max_tracked_domains = 4096;
};

class DnsTunnelDetector {
public:
    explicit DnsTunnelDetector(DnsTunnelConfig config = {});

    std::optional<Alert> inspect(const DnsMessage& dns,
                                 const std::string& src_ip,
                                 const std::string& dst_ip,
                                 uint16_t src_port,
                                 uint16_t dst_port,
                                 uint64_t timestamp_us);

    void reset() noexcept;

    [[nodiscard]] static double shannon_entropy(std::string_view text) noexcept;
    [[nodiscard]] static std::size_t max_label_length(std::string_view qname) noexcept;

private:
    struct QueryRecord {
        uint64_t ts_us = 0;
        std::string subdomain;
        bool is_txt_or_null = false;
    };

    struct DomainWindow {
        std::deque<QueryRecord> records;
        uint64_t last_alert_us = 0;
        bool alerted = false;
    };

    DnsTunnelConfig config_{};
    std::unordered_map<std::string, DomainWindow> domains_;
};

// -------- 2. ARP Spoofing Detector --------

struct ArpSpoofConfig {
    std::size_t garp_storm_threshold = 5;
    uint64_t garp_window_us = 10ULL * 1'000'000ULL;
    uint64_t conflict_cooldown_us = 5ULL * 1'000'000ULL;
    std::size_t max_arp_entries = 4096;
};

class ArpSpoofDetector {
public:
    explicit ArpSpoofDetector(ArpSpoofConfig config = {});

    std::optional<Alert> inspect(const ArpInfo& arp, uint64_t timestamp_us);
    void reset() noexcept;

private:
    struct ArpBinding {
        MacAddress mac{};
        uint64_t first_seen_us = 0;
        uint64_t last_seen_us = 0;
        uint64_t last_conflict_alert_us = 0;
        bool conflict_alerted = false;
    };

    struct GarpWindow {
        std::deque<uint64_t> timestamps_us;
        uint64_t last_alert_us = 0;
        bool alerted = false;
    };

    ArpSpoofConfig config_{};
    std::unordered_map<uint32_t, ArpBinding> ip_to_mac_;
    std::unordered_map<uint32_t, GarpWindow> garp_windows_;
};

// -------- 3. Periodic C2 Beaconing Detector --------

struct IatStats {
    std::size_t intervals = 0;
    double mean_us = 0.0;
    double std_dev_us = 0.0;
    double cv = 0.0;  // Coefficient of variation = std_dev / mean
};

struct C2BeaconConfig {
    std::size_t min_samples = 6;                    // At least 6 timestamps -> 5 intervals
    double max_cv = 0.22;                           // Low CV indicates periodic beaconing with jitter
    double min_mean_iat_us = 200'000.0;             // >= 200 ms
    double max_mean_iat_us = 600'000'000.0;         // <= 10 min
    uint64_t cooldown_us = 30ULL * 1'000'000ULL;
    std::size_t max_tracked_flows = 8192;
};

class C2BeaconDetector {
public:
    explicit C2BeaconDetector(C2BeaconConfig config = {});

    std::optional<Alert> inspect(const FlowEntry& flow, uint64_t timestamp_us);
    void reset() noexcept;

    [[nodiscard]] static IatStats compute_iat_stats(const std::deque<uint64_t>& timestamps_us) noexcept;

private:
    C2BeaconConfig config_{};
    std::unordered_map<FlowKey, uint64_t, FlowKeyHash> last_alert_by_flow_;
};

}  // namespace dpi
