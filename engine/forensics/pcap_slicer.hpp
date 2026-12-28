#pragma once

#include "core/packet.hpp"
#include "flow/flow_table.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace dpi {

struct PcapSlicerConfig {
    std::string slice_dir = "slices";
    std::size_t max_packets_per_flow = 64;
    std::size_t max_tracked_flows = 4096;
    std::size_t max_arp_history = 64;
    uint64_t ttl_seconds = 3600;                      // 60 min default
    uint64_t max_storage_bytes = 256ULL * 1024 * 1024;  // 256 MB hard quota
    uint64_t cleanup_interval_seconds = 60;
};

struct SliceStats {
    uint64_t slices_exported = 0;
    uint64_t slices_deleted = 0;
    uint64_t disk_bytes_used = 0;
    std::size_t tracked_flows = 0;
};

// Captures bounded rolling packet rings per active flow and exports flagged sessions
// as Wireshark-compatible .pcap files using pcap_dump_open/pcap_dump with TTL cleanup
// and hard max-disk quota enforcement.
class PcapSlicer {
public:
    explicit PcapSlicer(PcapSlicerConfig config = {});
    ~PcapSlicer();

    PcapSlicer(const PcapSlicer&) = delete;
    PcapSlicer& operator=(const PcapSlicer&) = delete;

    void record_flow_packet(const FlowKey& key, const RawPacket& pkt);
    void record_arp_packet(const RawPacket& pkt);

    // Exports buffered packets for a flow as <slice_dir>/<uuid>.pcap.
    // Returns slice UUID on success, empty string if no packets or write error.
    std::string export_flow_slice(const FlowKey& key, int dlt = kDltEthernet);

    // Exports recent ARP packets as <slice_dir>/<uuid>.pcap.
    std::string export_arp_slice(int dlt = kDltEthernet);

    // Resolves a slice UUID to its filesystem path after strict UUID validation.
    // Returns empty path if invalid or missing.
    [[nodiscard]] std::filesystem::path resolve_slice_path(const std::string& slice_id) const;

    // Enforces TTL expiry and hard disk quota (deletes oldest .pcap slices first).
    std::size_t cleanup_expired();

    void start_cleanup_thread();
    void stop_cleanup_thread();

    [[nodiscard]] SliceStats stats() const;
    [[nodiscard]] const PcapSlicerConfig& config() const noexcept { return config_; }

    // Strict RFC-style UUID v4 format check to prevent path traversal on HTTP downloads.
    [[nodiscard]] static bool is_valid_uuid(const std::string& id) noexcept;
    [[nodiscard]] static std::string generate_uuid();

private:
    std::string write_pcap_file(const std::deque<RawPacket>& packets, int dlt);
    std::size_t enforce_quota_locked(uint64_t extra_bytes);
    uint64_t compute_disk_usage_locked() const;

    PcapSlicerConfig config_{};
    mutable std::mutex mutex_;
    std::unordered_map<FlowKey, std::deque<RawPacket>, FlowKeyHash> flow_rings_;
    std::deque<FlowKey> flow_lru_order_;
    std::deque<RawPacket> arp_ring_;
    uint64_t slices_exported_ = 0;
    uint64_t slices_deleted_ = 0;

    std::atomic<bool> stop_cleanup_{false};
    std::condition_variable cleanup_cv_;
    std::mutex cleanup_mu_;
    std::thread cleanup_thread_;
};

}  // namespace dpi
