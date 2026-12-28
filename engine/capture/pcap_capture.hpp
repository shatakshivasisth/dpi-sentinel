#pragma once

#include "core/packet.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

struct pcap;
using pcap_t = struct pcap;

namespace dpi {

enum class CaptureMode : uint8_t {
    Offline = 0,
    DemoReplay,
    Live,
};

struct CaptureConfig {
    CaptureMode mode = CaptureMode::Offline;
    std::string file_path;
    std::string interface_name = "eth0";
    std::string bpf_filter;
    int snaplen = static_cast<int>(kMaxPacketBytes);
    bool promisc = true;
    int read_timeout_ms = 200;
    bool demo_loop = true;
    double demo_speed_multiplier = 1.0;
    uint32_t max_demo_delay_ms = 250;
};

struct PcapStats {
    uint64_t received = 0;
    uint64_t dropped = 0;
    uint64_t if_dropped = 0;
};

// RAII wrapper around libpcap supporting offline PCAP/PCAPNG files, paced looping
// Demo Replay mode, and live interface capture with optional BPF filters.
class PcapCapture {
public:
    using PacketCallback =
        std::function<void(const uint8_t* data, uint32_t caplen, uint32_t orig_len, uint64_t ts_us, int dlt)>;

    PcapCapture() = default;
    ~PcapCapture();

    PcapCapture(const PcapCapture&) = delete;
    PcapCapture& operator=(const PcapCapture&) = delete;
    PcapCapture(PcapCapture&& other) noexcept;
    PcapCapture& operator=(PcapCapture&& other) noexcept;

    bool open(const CaptureConfig& config, std::string& error_out);
    void close() noexcept;

    // Runs blocking capture loop until EOF (offline / non-looping demo) or stop_flag is set.
    void run(std::atomic<bool>& stop_flag, const PacketCallback& callback, std::string& error_out);

    void request_stop() noexcept;

    [[nodiscard]] bool is_open() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] int datalink_type() const noexcept { return datalink_type_; }
    [[nodiscard]] uint64_t captured_packets() const noexcept {
        return captured_packets_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] PcapStats live_stats() const noexcept;

private:
    bool open_handle(std::string& error_out);
    bool apply_filter(std::string& error_out);
    static void interruptible_sleep_us(uint64_t delay_us, const std::atomic<bool>& stop_flag);

    CaptureConfig config_{};
    pcap_t* handle_ = nullptr;
    int datalink_type_ = 1;  // DLT_EN10MB
    std::atomic<uint64_t> captured_packets_{0};
};

}  // namespace dpi
