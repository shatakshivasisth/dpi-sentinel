#include "capture/pcap_capture.hpp"

#include <pcap/pcap.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace dpi {

PcapCapture::~PcapCapture() {
    close();
}

PcapCapture::PcapCapture(PcapCapture&& other) noexcept
    : config_(std::move(other.config_)),
      handle_(other.handle_),
      datalink_type_(other.datalink_type_),
      captured_packets_(other.captured_packets_.load(std::memory_order_relaxed)) {
    other.handle_ = nullptr;
}

PcapCapture& PcapCapture::operator=(PcapCapture&& other) noexcept {
    if (this != &other) {
        close();
        config_ = std::move(other.config_);
        handle_ = other.handle_;
        datalink_type_ = other.datalink_type_;
        captured_packets_.store(other.captured_packets_.load(std::memory_order_relaxed),
                                std::memory_order_relaxed);
        other.handle_ = nullptr;
    }
    return *this;
}

void PcapCapture::close() noexcept {
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

bool PcapCapture::open(const CaptureConfig& config, std::string& error_out) {
    close();
    config_ = config;
    captured_packets_.store(0, std::memory_order_relaxed);
    return open_handle(error_out);
}

bool PcapCapture::open_handle(std::string& error_out) {
    char errbuf[PCAP_ERRBUF_SIZE]{};

    if (config_.mode == CaptureMode::Live) {
        if (config_.interface_name.empty()) {
            error_out = "Live capture interface name is empty.";
            return false;
        }
        handle_ = pcap_open_live(config_.interface_name.c_str(),
                                 config_.snaplen,
                                 config_.promisc ? 1 : 0,
                                 config_.read_timeout_ms,
                                 errbuf);
        if (handle_ == nullptr) {
            error_out = std::string("pcap_open_live failed on '") + config_.interface_name +
                        "': " + errbuf +
                        " (for non-root capture grant: sudo setcap cap_net_raw,cap_net_admin=eip <binary>)";
            return false;
        }
    } else {
        if (config_.file_path.empty()) {
            error_out = "PCAP file path is empty.";
            return false;
        }
        handle_ = pcap_open_offline_with_tstamp_precision(
            config_.file_path.c_str(), PCAP_TSTAMP_PRECISION_MICRO, errbuf);
        if (handle_ == nullptr) {
            error_out = std::string("pcap_open_offline failed for '") + config_.file_path +
                        "': " + errbuf;
            return false;
        }
    }

    datalink_type_ = pcap_datalink(handle_);
    if (!apply_filter(error_out)) {
        close();
        return false;
    }
    return true;
}

bool PcapCapture::apply_filter(std::string& error_out) {
    if (config_.bpf_filter.empty()) {
        return true;
    }

    bpf_program program{};
    if (pcap_compile(handle_, &program, config_.bpf_filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
        error_out = std::string("pcap_compile failed for filter '") + config_.bpf_filter +
                    "': " + pcap_geterr(handle_);
        return false;
    }

    const int rc = pcap_setfilter(handle_, &program);
    pcap_freecode(&program);
    if (rc != 0) {
        error_out = std::string("pcap_setfilter failed: ") + pcap_geterr(handle_);
        return false;
    }
    return true;
}

void PcapCapture::interruptible_sleep_us(uint64_t delay_us, const std::atomic<bool>& stop_flag) {
    constexpr uint64_t kSliceUs = 10'000;  // 10 ms slices for fast shutdown
    uint64_t remaining = delay_us;
    while (remaining > 0 && !stop_flag.load(std::memory_order_relaxed)) {
        const uint64_t chunk = std::min(remaining, kSliceUs);
        std::this_thread::sleep_for(std::chrono::microseconds(chunk));
        remaining -= chunk;
    }
}

void PcapCapture::run(std::atomic<bool>& stop_flag,
                      const PacketCallback& callback,
                      std::string& error_out) {
    if (handle_ == nullptr) {
        error_out = "PcapCapture is not open.";
        return;
    }

    uint64_t prev_ts_us = 0;
    bool has_prev_ts = false;

    while (!stop_flag.load(std::memory_order_relaxed)) {
        struct pcap_pkthdr* header = nullptr;
        const u_char* pkt_data = nullptr;
        const int rc = pcap_next_ex(handle_, &header, &pkt_data);

        if (rc == 1 && header != nullptr && pkt_data != nullptr) {
            const uint64_t ts_us =
                static_cast<uint64_t>(header->ts.tv_sec) * 1'000'000ULL +
                static_cast<uint64_t>(header->ts.tv_usec);

            if (config_.mode == CaptureMode::DemoReplay && has_prev_ts && ts_us > prev_ts_us) {
                const double speed = config_.demo_speed_multiplier > 0.0
                                         ? config_.demo_speed_multiplier
                                         : 1.0;
                const uint64_t max_delay_us =
                    static_cast<uint64_t>(config_.max_demo_delay_ms) * 1'000ULL;
                const double scaled = static_cast<double>(ts_us - prev_ts_us) / speed;
                const uint64_t delay_us =
                    std::min(static_cast<uint64_t>(scaled), max_delay_us);
                if (delay_us > 0) {
                    interruptible_sleep_us(delay_us, stop_flag);
                    if (stop_flag.load(std::memory_order_relaxed)) {
                        break;
                    }
                }
            }
            prev_ts_us = ts_us;
            has_prev_ts = true;

            captured_packets_.fetch_add(1, std::memory_order_relaxed);
            callback(pkt_data, header->caplen, header->len, ts_us, datalink_type_);
        } else if (rc == 0) {
            // Read timeout expired on live interface; loop to check stop_flag.
            continue;
        } else if (rc == PCAP_ERROR_BREAK) {
            break;
        } else if (rc == -2) {
            // EOF reached on offline file.
            if (config_.mode == CaptureMode::DemoReplay && config_.demo_loop &&
                !stop_flag.load(std::memory_order_relaxed)) {
                close();
                has_prev_ts = false;
                if (!open_handle(error_out)) {
                    return;
                }
                continue;
            }
            break;
        } else {
            error_out = std::string("pcap_next_ex error: ") + pcap_geterr(handle_);
            break;
        }
    }
}

void PcapCapture::request_stop() noexcept {
    if (handle_ != nullptr) {
        pcap_breakloop(handle_);
    }
}

PcapStats PcapCapture::live_stats() const noexcept {
    PcapStats out{};
    if (handle_ == nullptr || config_.mode != CaptureMode::Live) {
        return out;
    }
    struct pcap_stat ps{};
    if (pcap_stats(handle_, &ps) == 0) {
        out.received = ps.ps_recv;
        out.dropped = ps.ps_drop;
        out.if_dropped = ps.ps_ifdrop;
    }
    return out;
}

}  // namespace dpi
