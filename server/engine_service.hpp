#pragma once

#include "capture/pcap_capture.hpp"
#include "core/packet.hpp"
#include "core/spsc_ring_buffer.hpp"
#include "detector/anomaly_detectors.hpp"
#include "fingerprint/signature_db.hpp"
#include "flow/flow_table.hpp"
#include "forensics/pcap_slicer.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace dpi {

struct ServerConfig {
    std::string bind_host = "127.0.0.1";
    int bind_port = 8080;
    std::string admin_token;
    std::string initial_mode = "demo";
    std::string demo_pcap_path = "data/samples/combined_demo.pcap";
    std::string capture_interface = "eth0";
    std::string ja3_db_path = "data/ja3_signatures.json";
    std::string web_dir = "web";
    std::string upload_dir = "uploads";
    std::string slice_dir = "slices";
    std::size_t max_upload_bytes = 25ULL * 1024 * 1024;
    uint64_t max_storage_bytes = 256ULL * 1024 * 1024;
    uint64_t slice_ttl_seconds = 3600;
};

struct UploadSummary {
    bool ok = false;
    std::string error;
    std::string filename;
    uint64_t total_packets = 0;
    uint64_t parse_errors = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t arp_packets = 0;
    uint64_t dns_queries = 0;
    uint64_t tls_client_hellos = 0;
    std::size_t flows_seen = 0;
    std::vector<Alert> alerts;
    std::vector<FlowEntry> flows;
};

class EngineService {
public:
    using AlertListener = std::function<void(const Alert&)>;

    explicit EngineService(ServerConfig config);
    ~EngineService();

    EngineService(const EngineService&) = delete;
    EngineService& operator=(const EngineService&) = delete;

    bool start(std::string& error_out);
    void stop();

    // Switches active engine mode ("demo", "live", or "upload" standby).
    bool switch_mode(const std::string& mode, const std::string& iface, std::string& error_out);

    // Runs an isolated offline analysis pass on an uploaded PCAP/PCAPNG file.
    UploadSummary analyze_uploaded_pcap(const std::filesystem::path& file_path,
                                        const std::string& display_name);

    // JSON API serializers (thread-safe snapshots).
    [[nodiscard]] std::string health_json() const;
    [[nodiscard]] std::string stats_json() const;
    [[nodiscard]] std::string flows_json(const std::string& query,
                                         const std::string& state_filter,
                                         const std::string& proto_filter,
                                         std::size_t limit,
                                         std::size_t offset) const;
    [[nodiscard]] std::string alerts_json(const std::string& type_filter,
                                          const std::string& severity_filter,
                                          std::size_t limit) const;
    [[nodiscard]] std::string telemetry_event_json() const;
    [[nodiscard]] static std::string alert_to_json(const Alert& a);

    [[nodiscard]] std::filesystem::path resolve_slice(const std::string& slice_id) const;
    [[nodiscard]] const ServerConfig& config() const noexcept { return config_; }
    [[nodiscard]] uint64_t latest_alert_id() const noexcept {
        return latest_alert_id_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::vector<Alert> alerts_since(uint64_t last_id) const;

    // Validates PCAP / PCAPNG magic bytes (microsecond, nanosecond, and pcapng SHB).
    [[nodiscard]] static bool has_valid_pcap_magic(const uint8_t* data, std::size_t len) noexcept;

    // Constant-time string comparison to avoid token timing leaks.
    [[nodiscard]] static bool constant_time_equals(const std::string& a, const std::string& b) noexcept;

private:
    void run_capture_session(CaptureConfig cap_cfg);
    void stop_active_session();
    void reset_metrics_locked();
    void record_alert_locked(Alert alert);
    static uint64_t read_rss_bytes() noexcept;
    static uint64_t dir_bytes(const std::string& path) noexcept;
    void cleanup_uploads_dir() const;

    ServerConfig config_{};
    SignatureDb sig_db_;
    PcapSlicer slicer_;
    std::chrono::steady_clock::time_point service_start_;

    // Active session threads
    std::mutex session_mu_;
    std::atomic<bool> stop_session_{false};
    std::atomic<bool> running_{false};
    std::thread capture_thread_;
    std::thread consumer_thread_;
    CaptureConfig active_cap_cfg_{};
    PcapCapture* active_capture_ptr_ = nullptr;

    // Protected telemetry state
    mutable std::mutex state_mu_;
    std::string active_mode_ = "demo";
    std::string last_error_;
    std::chrono::steady_clock::time_point session_start_;

    uint64_t total_packets_ = 0;
    uint64_t parse_errors_ = 0;
    uint64_t ring_drops_ = 0;
    uint64_t arp_count_ = 0;
    uint64_t ipv4_count_ = 0;
    uint64_t ipv6_count_ = 0;
    uint64_t tcp_count_ = 0;
    uint64_t udp_count_ = 0;
    uint64_t icmp_count_ = 0;
    uint64_t dns_queries_ = 0;
    uint64_t dns_txt_queries_ = 0;
    uint64_t tls_client_hellos_ = 0;

    // Rolling 1-second PPS calculator
    mutable uint64_t last_pps_packets_ = 0;
    mutable std::chrono::steady_clock::time_point last_pps_time_{};
    mutable double current_pps_ = 0.0;

    FlowTable flow_table_;
    std::unordered_map<std::string, uint64_t> ja3_counts_;
    std::unordered_map<std::string, uint64_t> ja4_counts_;
    std::unordered_map<std::string, std::string> ja3_labels_;
    std::deque<Alert> alerts_;
    static constexpr std::size_t kMaxStoredAlerts = 500;
    std::atomic<uint64_t> next_alert_id_{1};
    std::atomic<uint64_t> latest_alert_id_{0};

    std::atomic<uint64_t> upload_sessions_{0};
};

}  // namespace dpi
