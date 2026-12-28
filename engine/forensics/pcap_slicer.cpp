#include "forensics/pcap_slicer.hpp"

#include <pcap/pcap.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <random>

namespace dpi {
namespace {

bool is_hex_lower(char ch) noexcept {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
}

struct FileEntryInfo {
    std::filesystem::path path;
    std::filesystem::file_time_type mtime;
    uint64_t size = 0;
};

}  // namespace

PcapSlicer::PcapSlicer(PcapSlicerConfig config)
    : config_(std::move(config)) {
    std::error_code ec;
    std::filesystem::create_directories(config_.slice_dir, ec);
}

PcapSlicer::~PcapSlicer() {
    stop_cleanup_thread();
}

bool PcapSlicer::is_valid_uuid(const std::string& id) noexcept {
    // Expected canonical format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (36 chars, lowercase hex)
    if (id.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (id[i] != '-') {
                return false;
            }
        } else if (!is_hex_lower(id[i])) {
            return false;
        }
    }
    return true;
}

std::string PcapSlicer::generate_uuid() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    std::array<uint8_t, 16> bytes{};
    const uint64_t a = rng();
    const uint64_t b = rng();
    for (std::size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>((a >> (i * 8)) & 0xFFu);
        bytes[8 + i] = static_cast<uint8_t>((b >> (i * 8)) & 0xFFu);
    }
    // Set UUID v4 version & RFC 4122 variant bits.
    bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0Fu) | 0x40u);
    bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3Fu) | 0x80u);

    char buf[37]{};
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5], bytes[6], bytes[7],
                  bytes[8], bytes[9], bytes[10], bytes[11],
                  bytes[12], bytes[13], bytes[14], bytes[15]);
    return std::string(buf);
}

void PcapSlicer::record_flow_packet(const FlowKey& key, const RawPacket& pkt) {
    if (config_.max_packets_per_flow == 0 || config_.max_tracked_flows == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = flow_rings_.find(key);
    if (it == flow_rings_.end()) {
        while (flow_rings_.size() >= config_.max_tracked_flows && !flow_lru_order_.empty()) {
            const FlowKey oldest = flow_lru_order_.front();
            flow_lru_order_.pop_front();
            flow_rings_.erase(oldest);
        }
        auto [inserted, ok] = flow_rings_.emplace(key, std::deque<RawPacket>{});
        (void)ok;
        flow_lru_order_.push_back(key);
        it = inserted;
    }
    auto& ring = it->second;
    if (ring.size() >= config_.max_packets_per_flow) {
        ring.pop_front();
    }
    ring.push_back(pkt);
}

void PcapSlicer::record_arp_packet(const RawPacket& pkt) {
    if (config_.max_arp_history == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (arp_ring_.size() >= config_.max_arp_history) {
        arp_ring_.pop_front();
    }
    arp_ring_.push_back(pkt);
}

std::string PcapSlicer::write_pcap_file(const std::deque<RawPacket>& packets, int dlt) {
    if (packets.empty()) {
        return "";
    }

    std::error_code ec;
    std::filesystem::create_directories(config_.slice_dir, ec);
    if (ec) {
        return "";
    }

    uint64_t est_bytes = 24;  // PCAP global header
    for (const auto& p : packets) {
        est_bytes += 16 + static_cast<uint64_t>(p.caplen);
    }
    (void)enforce_quota_locked(est_bytes);

    const std::string slice_id = generate_uuid();
    const std::filesystem::path out_path =
        std::filesystem::path(config_.slice_dir) / (slice_id + ".pcap");

    pcap_t* dead = pcap_open_dead_with_tstamp_precision(
        dlt, static_cast<int>(kMaxPacketBytes), PCAP_TSTAMP_PRECISION_MICRO);
    if (dead == nullptr) {
        return "";
    }

    pcap_dumper_t* dumper = pcap_dump_open(dead, out_path.string().c_str());
    if (dumper == nullptr) {
        pcap_close(dead);
        return "";
    }

    for (const auto& p : packets) {
        struct pcap_pkthdr hdr{};
        hdr.ts.tv_sec = static_cast<time_t>(p.timestamp_us / 1'000'000ULL);
        hdr.ts.tv_usec = static_cast<suseconds_t>(p.timestamp_us % 1'000'000ULL);
        hdr.caplen = p.caplen;
        hdr.len = p.orig_len >= p.caplen ? p.orig_len : p.caplen;
        pcap_dump(reinterpret_cast<u_char*>(dumper), &hdr, p.data.data());
    }

    const int flush_rc = pcap_dump_flush(dumper);
    pcap_dump_close(dumper);
    pcap_close(dead);

    if (flush_rc != 0) {
        std::filesystem::remove(out_path, ec);
        return "";
    }

    ++slices_exported_;
    return slice_id;
}

std::string PcapSlicer::export_flow_slice(const FlowKey& key, int dlt) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = flow_rings_.find(key);
    if (it == flow_rings_.end() || it->second.empty()) {
        return "";
    }
    return write_pcap_file(it->second, dlt);
}

std::string PcapSlicer::export_arp_slice(int dlt) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (arp_ring_.empty()) {
        return "";
    }
    return write_pcap_file(arp_ring_, dlt);
}

std::filesystem::path PcapSlicer::resolve_slice_path(const std::string& slice_id) const {
    if (!is_valid_uuid(slice_id)) {
        return {};
    }
    std::error_code ec;
    const std::filesystem::path base = std::filesystem::weakly_canonical(config_.slice_dir, ec);
    if (ec) {
        return {};
    }
    const std::filesystem::path target =
        std::filesystem::weakly_canonical(base / (slice_id + ".pcap"), ec);
    if (ec || target.parent_path() != base) {
        return {};
    }
    if (!std::filesystem::is_regular_file(target, ec)) {
        return {};
    }
    return target;
}

uint64_t PcapSlicer::compute_disk_usage_locked() const {
    uint64_t total = 0;
    std::error_code ec;
    if (!std::filesystem::exists(config_.slice_dir, ec)) {
        return 0;
    }
    for (const auto& entry : std::filesystem::directory_iterator(config_.slice_dir, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == ".pcap") {
            total += entry.file_size(ec);
        }
    }
    return total;
}

std::size_t PcapSlicer::enforce_quota_locked(uint64_t extra_bytes) {
    if (config_.max_storage_bytes == 0) {
        return 0;
    }
    std::vector<FileEntryInfo> files;
    uint64_t total = 0;
    std::error_code ec;
    if (!std::filesystem::exists(config_.slice_dir, ec)) {
        return 0;
    }
    for (const auto& entry : std::filesystem::directory_iterator(config_.slice_dir, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == ".pcap") {
            const uint64_t sz = entry.file_size(ec);
            const auto mt = entry.last_write_time(ec);
            files.push_back(FileEntryInfo{entry.path(), mt, sz});
            total += sz;
        }
    }

    if (total + extra_bytes <= config_.max_storage_bytes) {
        return 0;
    }

    std::sort(files.begin(), files.end(),
              [](const FileEntryInfo& a, const FileEntryInfo& b) { return a.mtime < b.mtime; });

    std::size_t deleted = 0;
    for (const auto& f : files) {
        if (total + extra_bytes <= config_.max_storage_bytes) {
            break;
        }
        std::filesystem::remove(f.path, ec);
        if (!ec) {
            total = total >= f.size ? (total - f.size) : 0;
            ++deleted;
            ++slices_deleted_;
        }
    }
    return deleted;
}

std::size_t PcapSlicer::cleanup_expired() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t deleted = 0;
    std::error_code ec;
    if (!std::filesystem::exists(config_.slice_dir, ec)) {
        return 0;
    }

    const auto now = std::filesystem::file_time_type::clock::now();
    const auto ttl = std::chrono::seconds(config_.ttl_seconds);

    for (const auto& entry : std::filesystem::directory_iterator(config_.slice_dir, ec)) {
        if (!entry.is_regular_file(ec) || entry.path().extension() != ".pcap") {
            continue;
        }
        const auto mtime = entry.last_write_time(ec);
        if (ec) {
            continue;
        }
        if (config_.ttl_seconds == 0 || (now > mtime && (now - mtime) >= ttl)) {
            std::filesystem::remove(entry.path(), ec);
            if (!ec) {
                ++deleted;
                ++slices_deleted_;
            }
        }
    }

    deleted += enforce_quota_locked(0);
    return deleted;
}

void PcapSlicer::start_cleanup_thread() {
    if (cleanup_thread_.joinable()) {
        return;
    }
    stop_cleanup_.store(false, std::memory_order_relaxed);
    cleanup_thread_ = std::thread([this]() {
        std::unique_lock<std::mutex> lock(cleanup_mu_);
        while (!stop_cleanup_.load(std::memory_order_relaxed)) {
            const auto wait_dur = std::chrono::seconds(
                std::max<uint64_t>(1, config_.cleanup_interval_seconds));
            cleanup_cv_.wait_for(lock, wait_dur, [this]() {
                return stop_cleanup_.load(std::memory_order_relaxed);
            });
            if (stop_cleanup_.load(std::memory_order_relaxed)) {
                break;
            }
            lock.unlock();
            (void)cleanup_expired();
            lock.lock();
        }
    });
}

void PcapSlicer::stop_cleanup_thread() {
    {
        std::lock_guard<std::mutex> lock(cleanup_mu_);
        stop_cleanup_.store(true, std::memory_order_relaxed);
    }
    cleanup_cv_.notify_all();
    if (cleanup_thread_.joinable()) {
        cleanup_thread_.join();
    }
}

SliceStats PcapSlicer::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return SliceStats{
        slices_exported_,
        slices_deleted_,
        compute_disk_usage_locked(),
        flow_rings_.size(),
    };
}

}  // namespace dpi
