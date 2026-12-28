#include "engine_service.hpp"
#include "fingerprint/ja_fingerprint.hpp"
#include "json_util.hpp"
#include "parser/dns_parser.hpp"
#include "parser/packet_parser.hpp"
#include "parser/tls_parser.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace dpi {
namespace {

std::string to_lower(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

bool contains_ci(const std::string& haystack, const std::string& needle_lower) {
    if (needle_lower.empty()) {
        return true;
    }
    return to_lower(haystack).find(needle_lower) != std::string::npos;
}

std::string proto_name(uint8_t proto) {
    if (proto == kIpProtoTcp) return "TCP";
    if (proto == kIpProtoUdp) return "UDP";
    return std::to_string(proto);
}

std::string flow_to_json(const FlowEntry& f) {
    std::ostringstream os;
    os << "{\"src_ip\":" << json::quote(f.initiator_ip.to_string())
       << ",\"src_port\":" << f.initiator_port
       << ",\"dst_ip\":" << json::quote(f.responder_ip.to_string())
       << ",\"dst_port\":" << f.responder_port
       << ",\"protocol\":" << json::quote(proto_name(f.protocol))
       << ",\"tcp_state\":" << json::quote(tcp_state_name(f.tcp_state))
       << ",\"packets\":" << f.total_packets()
       << ",\"bytes\":" << f.total_bytes()
       << ",\"retransmissions\":" << f.retransmissions
       << ",\"out_of_order\":" << f.out_of_order
       << ",\"sni\":" << json::quote(f.sni)
       << ",\"ja3\":" << json::quote(f.ja3_hash)
       << ",\"ja4\":" << json::quote(f.ja4)
       << ",\"client_label\":" << json::quote(f.client_label)
       << ",\"alert_count\":" << f.alert_count
       << ",\"slice_id\":" << json::quote(f.slice_id)
       << ",\"last_seen_us\":" << f.last_seen_us << "}";
    return os.str();
}

std::string top_map_to_json(const std::unordered_map<std::string, uint64_t>& counts,
                            const std::unordered_map<std::string, std::string>* labels,
                            std::size_t limit) {
    std::vector<std::pair<std::string, uint64_t>> items(counts.begin(), counts.end());
    std::sort(items.begin(), items.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    if (items.size() > limit) {
        items.resize(limit);
    }

    std::ostringstream os;
    os << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) os << ",";
        os << "{\"hash\":" << json::quote(items[i].first)
           << ",\"count\":" << items[i].second;
        if (labels != nullptr) {
            const auto it = labels->find(items[i].first);
            const std::string lbl = (it != labels->end()) ? it->second : "Unknown";
            os << ",\"label\":" << json::quote(lbl);
        }
        os << "}";
    }
    os << "]";
    return os.str();
}

}  // namespace

EngineService::EngineService(ServerConfig config)
    : config_(std::move(config)),
      slicer_(PcapSlicerConfig{
          config_.slice_dir,
          64,
          4096,
          64,
          config_.slice_ttl_seconds,
          config_.max_storage_bytes,
          60,
      }),
      service_start_(std::chrono::steady_clock::now()),
      session_start_(service_start_),
      last_pps_time_(service_start_) {
    std::error_code ec;
    std::filesystem::create_directories(config_.upload_dir, ec);
    std::filesystem::create_directories(config_.slice_dir, ec);

    std::string db_err;
    (void)sig_db_.load_json_file(config_.ja3_db_path, db_err);
}

EngineService::~EngineService() {
    stop();
}

bool EngineService::constant_time_equals(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool EngineService::has_valid_pcap_magic(const uint8_t* data, std::size_t len) noexcept {
    if (data == nullptr || len < 4) {
        return false;
    }
    const uint32_t m_le =
        static_cast<uint32_t>(data[0]) |
        (static_cast<uint32_t>(data[1]) << 8) |
        (static_cast<uint32_t>(data[2]) << 16) |
        (static_cast<uint32_t>(data[3]) << 24);

    // Standard PCAP (usec/nsec, LE/BE) and PCAPNG Section Header Block (0x0A0D0D0A).
    return m_le == 0xa1b2c3d4u ||
           m_le == 0xd4c3b2a1u ||
           m_le == 0xa1b23c4du ||
           m_le == 0x4d3cb2a1u ||
           m_le == 0x0a0d0d0au;
}

uint64_t EngineService::read_rss_bytes() noexcept {
    std::ifstream in("/proc/self/status");
    if (!in.is_open()) {
        return 0;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            std::istringstream ss(line.substr(6));
            uint64_t kb = 0;
            ss >> kb;
            return kb * 1024ULL;
        }
    }
    return 0;
}

uint64_t EngineService::dir_bytes(const std::string& path) noexcept {
    uint64_t total = 0;
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        return 0;
    }
    for (const auto& entry : std::filesystem::directory_iterator(path, ec)) {
        if (entry.is_regular_file(ec)) {
            total += entry.file_size(ec);
        }
    }
    return total;
}

void EngineService::cleanup_uploads_dir() const {
    std::error_code ec;
    if (!std::filesystem::exists(config_.upload_dir, ec)) {
        return;
    }
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto ttl = std::chrono::seconds(config_.slice_ttl_seconds);
    for (const auto& entry : std::filesystem::directory_iterator(config_.upload_dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const auto mt = entry.last_write_time(ec);
        if (!ec && (now > mt && (now - mt) >= ttl)) {
            std::filesystem::remove(entry.path(), ec);
        }
    }
}

void EngineService::reset_metrics_locked() {
    session_start_ = std::chrono::steady_clock::now();
    last_pps_time_ = session_start_;
    last_pps_packets_ = 0;
    current_pps_ = 0.0;
    total_packets_ = 0;
    parse_errors_ = 0;
    ring_drops_ = 0;
    arp_count_ = 0;
    ipv4_count_ = 0;
    ipv6_count_ = 0;
    tcp_count_ = 0;
    udp_count_ = 0;
    icmp_count_ = 0;
    dns_queries_ = 0;
    dns_txt_queries_ = 0;
    tls_client_hellos_ = 0;
    flow_table_.clear();
    ja3_counts_.clear();
    ja4_counts_.clear();
    ja3_labels_.clear();
    alerts_.clear();
}

void EngineService::record_alert_locked(Alert alert) {
    alert.id = next_alert_id_.fetch_add(1, std::memory_order_relaxed);
    if (alerts_.size() >= kMaxStoredAlerts) {
        alerts_.pop_front();
    }
    latest_alert_id_.store(alert.id, std::memory_order_release);
    alerts_.push_back(std::move(alert));
}

bool EngineService::start(std::string& error_out) {
    slicer_.start_cleanup_thread();
    const std::string mode = to_lower(config_.initial_mode);
    if (mode == "upload") {
        std::lock_guard<std::mutex> lock(state_mu_);
        active_mode_ = "upload";
        return true;
    }
    return switch_mode(mode, config_.capture_interface, error_out);
}

void EngineService::stop() {
    stop_active_session();
    slicer_.stop_cleanup_thread();
}

void EngineService::stop_active_session() {
    std::lock_guard<std::mutex> slock(session_mu_);
    stop_session_.store(true, std::memory_order_relaxed);
    if (active_capture_ptr_ != nullptr) {
        active_capture_ptr_->request_stop();
    }
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    if (consumer_thread_.joinable()) {
        consumer_thread_.join();
    }
    active_capture_ptr_ = nullptr;
    running_.store(false, std::memory_order_relaxed);
}

bool EngineService::switch_mode(const std::string& mode,
                                const std::string& iface,
                                std::string& error_out) {
    const std::string lower_mode = to_lower(mode);
    if (lower_mode != "demo" && lower_mode != "live" && lower_mode != "upload") {
        error_out = "Unsupported mode. Use 'demo', 'upload', or 'live'.";
        return false;
    }

    stop_active_session();

    if (lower_mode == "upload") {
        std::lock_guard<std::mutex> lock(state_mu_);
        active_mode_ = "upload";
        last_error_.clear();
        return true;
    }

    CaptureConfig cap_cfg;
    if (lower_mode == "demo") {
        if (!std::filesystem::exists(config_.demo_pcap_path)) {
            error_out = "Demo PCAP file not found: " + config_.demo_pcap_path;
            return false;
        }
        cap_cfg.mode = CaptureMode::DemoReplay;
        cap_cfg.file_path = config_.demo_pcap_path;
        cap_cfg.demo_loop = true;
        cap_cfg.demo_speed_multiplier = 1.5;
        cap_cfg.max_demo_delay_ms = 220;
    } else {
        cap_cfg.mode = CaptureMode::Live;
        cap_cfg.interface_name = iface.empty() ? config_.capture_interface : iface;
        cap_cfg.read_timeout_ms = 200;
    }

    // Validate handle opens BEFORE tearing down visible state.
    {
        PcapCapture probe;
        if (!probe.open(cap_cfg, error_out)) {
            std::lock_guard<std::mutex> lock(state_mu_);
            last_error_ = error_out;
            return false;
        }
    }

    {
        std::lock_guard<std::mutex> lock(state_mu_);
        active_mode_ = lower_mode;
        last_error_.clear();
        if (lower_mode == "live") {
            config_.capture_interface = cap_cfg.interface_name;
        }
        reset_metrics_locked();
    }

    std::lock_guard<std::mutex> slock(session_mu_);
    stop_session_.store(false, std::memory_order_relaxed);
    running_.store(true, std::memory_order_relaxed);
    active_cap_cfg_ = cap_cfg;

    run_capture_session(cap_cfg);
    return true;
}

void EngineService::run_capture_session(CaptureConfig cap_cfg) {
    auto ring = std::make_shared<SpscRingBuffer<RawPacket, 4096>>();
    auto producer_done = std::make_shared<std::atomic<bool>>(false);
    auto capture = std::make_shared<PcapCapture>();

    std::string open_err;
    if (!capture->open(cap_cfg, open_err)) {
        std::lock_guard<std::mutex> lock(state_mu_);
        last_error_ = open_err;
        running_.store(false, std::memory_order_relaxed);
        return;
    }
    active_capture_ptr_ = capture.get();

    consumer_thread_ = std::thread([this, ring, producer_done, cap_cfg]() {
        DnsTunnelDetector dns_detector;
        ArpSpoofDetector arp_detector;
        C2BeaconDetector c2_detector;

        auto process_slot = [&](const RawPacket& raw) {
            const ParsedPacket pkt = PacketParser::parse(raw);

            std::lock_guard<std::mutex> lock(state_mu_);
            ring_drops_ = ring->dropped();

            if (!pkt.ok()) {
                ++parse_errors_;
                return;
            }
            ++total_packets_;

            if (pkt.l2_type == L2Type::Arp) {
                ++arp_count_;
                slicer_.record_arp_packet(raw);
                if (auto alert = arp_detector.inspect(pkt.arp, pkt.timestamp_us)) {
                    alert->slice_id = slicer_.export_arp_slice(raw.datalink_type);
                    record_alert_locked(std::move(*alert));
                }
                return;
            }

            if (pkt.l3_type == L3Type::IPv4) ++ipv4_count_;
            else if (pkt.l3_type == L3Type::IPv6) ++ipv6_count_;

            FlowEntry* flow = flow_table_.update(pkt);
            if (flow != nullptr) {
                slicer_.record_flow_packet(flow->key, raw);
            }

            if (pkt.l4_type == L4Type::Tcp) {
                ++tcp_count_;
                if (pkt.payload_len > 0 && pkt.payload_ptr != nullptr &&
                    flow != nullptr && !flow->has_tls_client_hello) {
                    const TlsClientHello ch =
                        TlsParser::parse_client_hello(pkt.payload_ptr, pkt.payload_len);
                    if (ch.ok()) {
                        const Ja3Result ja3 = JaFingerprinter::compute_ja3(ch);
                        const Ja4Result ja4 = JaFingerprinter::compute_ja4(ch, false);
                        const std::string label = sig_db_.lookup(ja3.hash);
                        flow->has_tls_client_hello = true;
                        flow->sni = ch.sni;
                        flow->ja3_raw = ja3.raw;
                        flow->ja3_hash = ja3.hash;
                        flow->ja4 = ja4.full;
                        flow->client_label = label;
                        ++ja3_counts_[ja3.hash];
                        ++ja4_counts_[ja4.full];
                        ja3_labels_[ja3.hash] = label;
                        ++tls_client_hellos_;
                    }
                }
                if (flow != nullptr) {
                    if (auto alert = c2_detector.inspect(*flow, pkt.timestamp_us)) {
                        alert->slice_id = slicer_.export_flow_slice(flow->key, raw.datalink_type);
                        flow->slice_id = alert->slice_id;
                        ++flow->alert_count;
                        record_alert_locked(std::move(*alert));
                    }
                }
            } else if (pkt.l4_type == L4Type::Udp) {
                ++udp_count_;
                if ((pkt.udp.dst_port == 53 || pkt.udp.src_port == 53) &&
                    pkt.payload_len > 0 && pkt.payload_ptr != nullptr) {
                    const DnsMessage dns = DnsParser::parse(pkt.payload_ptr, pkt.payload_len);
                    if (dns.ok() && !dns.is_response) {
                        ++dns_queries_;
                        if (dns.is_txt_query()) ++dns_txt_queries_;
                        const std::string sip = pkt.src_ip() ? pkt.src_ip()->to_string() : "";
                        const std::string dip = pkt.dst_ip() ? pkt.dst_ip()->to_string() : "";
                        if (auto alert = dns_detector.inspect(
                                dns, sip, dip, pkt.udp.src_port, pkt.udp.dst_port, pkt.timestamp_us)) {
                            if (flow != nullptr) {
                                alert->slice_id = slicer_.export_flow_slice(flow->key, raw.datalink_type);
                                flow->slice_id = alert->slice_id;
                                ++flow->alert_count;
                            }
                            record_alert_locked(std::move(*alert));
                        }
                    }
                }
            } else if (pkt.l4_type == L4Type::Icmp || pkt.l4_type == L4Type::Icmpv6) {
                ++icmp_count_;
            }
        };

        while (!producer_done->load(std::memory_order_acquire) || !ring->empty()) {
            if (!ring->try_consume_with(process_slot)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    });

    capture_thread_ = std::thread([this, capture, ring, producer_done]() {
        std::string err;
        capture->run(
            stop_session_,
            [&](const uint8_t* data, uint32_t caplen, uint32_t orig_len, uint64_t ts_us, int dlt) {
                (void)ring->try_emplace_with([&](RawPacket& slot) noexcept {
                    slot.copy_from(data, caplen, orig_len, ts_us, dlt);
                });
            },
            err);
        producer_done->store(true, std::memory_order_release);
        if (!err.empty()) {
            std::lock_guard<std::mutex> lock(state_mu_);
            last_error_ = err;
        }
    });
}

UploadSummary EngineService::analyze_uploaded_pcap(const std::filesystem::path& file_path,
                                                   const std::string& display_name) {
    UploadSummary summary;
    summary.filename = display_name;

    cleanup_uploads_dir();

    CaptureConfig cfg;
    cfg.mode = CaptureMode::Offline;
    cfg.file_path = file_path.string();
    PcapCapture cap;
    if (!cap.open(cfg, summary.error)) {
        return summary;
    }

    FlowTable local_flows;
    DnsTunnelDetector dns_det;
    ArpSpoofDetector arp_det;
    C2BeaconDetector c2_det;
    std::atomic<bool> stop_local{false};

    cap.run(
        stop_local,
        [&](const uint8_t* data, uint32_t caplen, uint32_t orig_len, uint64_t ts_us, int dlt) {
            RawPacket raw;
            raw.copy_from(data, caplen, orig_len, ts_us, dlt);
            const ParsedPacket pkt = PacketParser::parse(raw);
            if (!pkt.ok()) {
                ++summary.parse_errors;
                return;
            }
            ++summary.total_packets;

            if (pkt.l2_type == L2Type::Arp) {
                ++summary.arp_packets;
                slicer_.record_arp_packet(raw);
                if (auto alert = arp_det.inspect(pkt.arp, pkt.timestamp_us)) {
                    alert->slice_id = slicer_.export_arp_slice(dlt);
                    alert->id = next_alert_id_.fetch_add(1, std::memory_order_relaxed);
                    summary.alerts.push_back(*alert);
                    std::lock_guard<std::mutex> lock(state_mu_);
                    record_alert_locked(std::move(*alert));
                }
                return;
            }

            FlowEntry* flow = local_flows.update(pkt);
            if (flow != nullptr) {
                slicer_.record_flow_packet(flow->key, raw);
            }

            if (pkt.l4_type == L4Type::Tcp) {
                ++summary.tcp_packets;
                if (pkt.payload_len > 0 && pkt.payload_ptr != nullptr &&
                    flow != nullptr && !flow->has_tls_client_hello) {
                    const TlsClientHello ch =
                        TlsParser::parse_client_hello(pkt.payload_ptr, pkt.payload_len);
                    if (ch.ok()) {
                        const Ja3Result ja3 = JaFingerprinter::compute_ja3(ch);
                        const Ja4Result ja4 = JaFingerprinter::compute_ja4(ch, false);
                        flow->has_tls_client_hello = true;
                        flow->sni = ch.sni;
                        flow->ja3_hash = ja3.hash;
                        flow->ja4 = ja4.full;
                        flow->client_label = sig_db_.lookup(ja3.hash);
                        ++summary.tls_client_hellos;
                    }
                }
                if (flow != nullptr) {
                    if (auto alert = c2_det.inspect(*flow, pkt.timestamp_us)) {
                        alert->slice_id = slicer_.export_flow_slice(flow->key, dlt);
                        alert->id = next_alert_id_.fetch_add(1, std::memory_order_relaxed);
                        flow->slice_id = alert->slice_id;
                        ++flow->alert_count;
                        summary.alerts.push_back(*alert);
                        std::lock_guard<std::mutex> lock(state_mu_);
                        record_alert_locked(std::move(*alert));
                    }
                }
            } else if (pkt.l4_type == L4Type::Udp) {
                ++summary.udp_packets;
                if ((pkt.udp.dst_port == 53 || pkt.udp.src_port == 53) &&
                    pkt.payload_len > 0 && pkt.payload_ptr != nullptr) {
                    const DnsMessage dns = DnsParser::parse(pkt.payload_ptr, pkt.payload_len);
                    if (dns.ok() && !dns.is_response) {
                        ++summary.dns_queries;
                        const std::string sip = pkt.src_ip() ? pkt.src_ip()->to_string() : "";
                        const std::string dip = pkt.dst_ip() ? pkt.dst_ip()->to_string() : "";
                        if (auto alert = dns_det.inspect(
                                dns, sip, dip, pkt.udp.src_port, pkt.udp.dst_port, pkt.timestamp_us)) {
                            if (flow != nullptr) {
                                alert->slice_id = slicer_.export_flow_slice(flow->key, dlt);
                                flow->slice_id = alert->slice_id;
                                ++flow->alert_count;
                            }
                            alert->id = next_alert_id_.fetch_add(1, std::memory_order_relaxed);
                            summary.alerts.push_back(*alert);
                            std::lock_guard<std::mutex> lock(state_mu_);
                            record_alert_locked(std::move(*alert));
                        }
                    }
                }
            }
        },
        summary.error);

    if (!summary.error.empty()) {
        return summary;
    }

    summary.flows_seen = local_flows.total_flows_seen();
    summary.flows = local_flows.snapshot(100);
    summary.ok = true;
    upload_sessions_.fetch_add(1, std::memory_order_relaxed);
    return summary;
}

std::string EngineService::alert_to_json(const Alert& a) {
    std::ostringstream os;
    os << "{\"id\":" << a.id
       << ",\"type\":" << json::quote(alert_type_name(a.type))
       << ",\"severity\":" << json::quote(alert_severity_name(a.severity))
       << ",\"score\":" << json::fmt_double(a.score, 1)
       << ",\"title\":" << json::quote(a.title)
       << ",\"reason\":" << json::quote(a.reason)
       << ",\"evidence\":" << (a.evidence_json.empty() ? "{}" : a.evidence_json)
       << ",\"src_ip\":" << json::quote(a.src_ip)
       << ",\"dst_ip\":" << json::quote(a.dst_ip)
       << ",\"src_port\":" << a.src_port
       << ",\"dst_port\":" << a.dst_port
       << ",\"timestamp_us\":" << a.timestamp_us
       << ",\"slice_id\":" << json::quote(a.slice_id) << "}";
    return os.str();
}

std::string EngineService::health_json() const {
    std::lock_guard<std::mutex> lock(state_mu_);
    const auto now = std::chrono::steady_clock::now();
    const double uptime_s = std::chrono::duration<double>(now - service_start_).count();

    const double dt = std::chrono::duration<double>(now - last_pps_time_).count();
    if (dt >= 0.5) {
        const uint64_t delta = total_packets_ >= last_pps_packets_ ? (total_packets_ - last_pps_packets_) : 0;
        current_pps_ = static_cast<double>(delta) / dt;
        last_pps_packets_ = total_packets_;
        last_pps_time_ = now;
    }

    const SliceStats sstats = slicer_.stats();
    const uint64_t upload_bytes = dir_bytes(config_.upload_dir);
    const uint64_t rss_bytes = read_rss_bytes();

    std::ostringstream os;
    os << "{\"status\":\"ok\""
       << ",\"mode\":" << json::quote(active_mode_)
       << ",\"uptime_s\":" << json::fmt_double(uptime_s, 1)
       << ",\"pps\":" << json::fmt_double(current_pps_, 1)
       << ",\"total_packets\":" << total_packets_
       << ",\"ring_drops\":" << ring_drops_
       << ",\"active_flows\":" << flow_table_.active_flows()
       << ",\"alerts_count\":" << alerts_.size()
       << ",\"memory_rss_mb\":" << json::fmt_double(static_cast<double>(rss_bytes) / (1024.0 * 1024.0), 2)
       << ",\"disk_slices_mb\":" << json::fmt_double(static_cast<double>(sstats.disk_bytes_used) / (1024.0 * 1024.0), 2)
       << ",\"disk_uploads_mb\":" << json::fmt_double(static_cast<double>(upload_bytes) / (1024.0 * 1024.0), 2)
       << ",\"upload_sessions\":" << upload_sessions_.load(std::memory_order_relaxed)
       << ",\"last_error\":" << json::quote(last_error_) << "}";
    return os.str();
}

std::string EngineService::stats_json() const {
    std::lock_guard<std::mutex> lock(state_mu_);
    const auto now = std::chrono::steady_clock::now();
    const double uptime_s = std::chrono::duration<double>(now - service_start_).count();

    uint64_t dns_alerts = 0;
    uint64_t arp_alerts = 0;
    uint64_t c2_alerts = 0;
    for (const auto& a : alerts_) {
        if (a.type == AlertType::DnsTunneling) ++dns_alerts;
        else if (a.type == AlertType::ArpSpoofing) ++arp_alerts;
        else if (a.type == AlertType::C2Beaconing) ++c2_alerts;
    }

    std::ostringstream os;
    os << "{\"mode\":" << json::quote(active_mode_)
       << ",\"uptime_s\":" << json::fmt_double(uptime_s, 1)
       << ",\"pps\":" << json::fmt_double(current_pps_, 1)
       << ",\"total_packets\":" << total_packets_
       << ",\"parse_errors\":" << parse_errors_
       << ",\"ring_drops\":" << ring_drops_
       << ",\"active_flows\":" << flow_table_.active_flows()
       << ",\"evicted_flows\":" << flow_table_.evicted_flows()
       << ",\"dns_queries\":" << dns_queries_
       << ",\"dns_txt_queries\":" << dns_txt_queries_
       << ",\"tls_client_hellos\":" << tls_client_hellos_
       << ",\"unique_ja3\":" << ja3_counts_.size()
       << ",\"unique_ja4\":" << ja4_counts_.size()
       << ",\"alerts_total\":" << alerts_.size()
       << ",\"alerts_by_type\":{\"dns_tunneling\":" << dns_alerts
       << ",\"arp_spoofing\":" << arp_alerts
       << ",\"c2_beaconing\":" << c2_alerts << "}"
       << ",\"protocols\":{\"tcp\":" << tcp_count_
       << ",\"udp\":" << udp_count_
       << ",\"arp\":" << arp_count_
       << ",\"icmp\":" << icmp_count_
       << ",\"ipv4\":" << ipv4_count_
       << ",\"ipv6\":" << ipv6_count_ << "}"
       << ",\"top_ja3\":" << top_map_to_json(ja3_counts_, &ja3_labels_, 8)
       << ",\"top_ja4\":" << top_map_to_json(ja4_counts_, nullptr, 8) << "}";
    return os.str();
}

std::string EngineService::flows_json(const std::string& query,
                                      const std::string& state_filter,
                                      const std::string& proto_filter,
                                      std::size_t limit,
                                      std::size_t offset) const {
    const std::string q_low = to_lower(query);
    const std::string st_low = to_lower(state_filter);
    const std::string pr_low = to_lower(proto_filter);

    std::vector<FlowEntry> all;
    {
        std::lock_guard<std::mutex> lock(state_mu_);
        all = flow_table_.snapshot(1000);
    }

    std::vector<FlowEntry> filtered;
    filtered.reserve(all.size());
    for (const auto& f : all) {
        if (!st_low.empty() && st_low != "all" &&
            to_lower(tcp_state_name(f.tcp_state)) != st_low) {
            continue;
        }
        if (!pr_low.empty() && pr_low != "all" &&
            to_lower(proto_name(f.protocol)) != pr_low) {
            continue;
        }
        if (!q_low.empty()) {
            const bool match =
                contains_ci(f.initiator_ip.to_string(), q_low) ||
                contains_ci(f.responder_ip.to_string(), q_low) ||
                contains_ci(std::to_string(f.initiator_port), q_low) ||
                contains_ci(std::to_string(f.responder_port), q_low) ||
                contains_ci(f.sni, q_low) ||
                contains_ci(f.ja3_hash, q_low) ||
                contains_ci(f.ja4, q_low) ||
                contains_ci(f.client_label, q_low) ||
                contains_ci(tcp_state_name(f.tcp_state), q_low);
            if (!match) continue;
        }
        filtered.push_back(f);
    }

    const std::size_t total = filtered.size();
    const std::size_t start = std::min(offset, total);
    const std::size_t end = std::min(start + std::min<std::size_t>(limit, 250), total);

    std::ostringstream os;
    os << "{\"total\":" << total << ",\"offset\":" << start << ",\"flows\":[";
    for (std::size_t i = start; i < end; ++i) {
        if (i > start) os << ",";
        os << flow_to_json(filtered[i]);
    }
    os << "]}";
    return os.str();
}

std::string EngineService::alerts_json(const std::string& type_filter,
                                       const std::string& severity_filter,
                                       std::size_t limit) const {
    const std::string t_low = to_lower(type_filter);
    const std::string s_low = to_lower(severity_filter);

    std::lock_guard<std::mutex> lock(state_mu_);
    std::ostringstream os;
    os << "{\"alerts\":[";
    std::size_t emitted = 0;
    const std::size_t cap = std::min<std::size_t>(limit, 250);
    for (auto it = alerts_.rbegin(); it != alerts_.rend() && emitted < cap; ++it) {
        const Alert& a = *it;
        if (!t_low.empty() && t_low != "all" &&
            to_lower(alert_type_name(a.type)).find(t_low) == std::string::npos) {
            continue;
        }
        if (!s_low.empty() && s_low != "all" &&
            to_lower(alert_severity_name(a.severity)) != s_low) {
            continue;
        }
        if (emitted > 0) os << ",";
        os << alert_to_json(a);
        ++emitted;
    }
    os << "],\"total\":" << alerts_.size() << "}";
    return os.str();
}

std::vector<Alert> EngineService::alerts_since(uint64_t last_id) const {
    std::lock_guard<std::mutex> lock(state_mu_);
    std::vector<Alert> out;
    for (const auto& a : alerts_) {
        if (a.id > last_id) {
            out.push_back(a);
        }
    }
    return out;
}

std::string EngineService::telemetry_event_json() const {
    std::lock_guard<std::mutex> lock(state_mu_);
    const auto now = std::chrono::steady_clock::now();
    const double uptime_s = std::chrono::duration<double>(now - service_start_).count();
    const double dt = std::chrono::duration<double>(now - last_pps_time_).count();
    if (dt >= 0.5) {
        const uint64_t delta = total_packets_ >= last_pps_packets_ ? (total_packets_ - last_pps_packets_) : 0;
        current_pps_ = static_cast<double>(delta) / dt;
        last_pps_packets_ = total_packets_;
        last_pps_time_ = now;
    }

    std::ostringstream os;
    os << "{\"mode\":" << json::quote(active_mode_)
       << ",\"uptime_s\":" << json::fmt_double(uptime_s, 1)
       << ",\"pps\":" << json::fmt_double(current_pps_, 1)
       << ",\"total_packets\":" << total_packets_
       << ",\"ring_drops\":" << ring_drops_
       << ",\"active_flows\":" << flow_table_.active_flows()
       << ",\"unique_ja3\":" << ja3_counts_.size()
       << ",\"unique_ja4\":" << ja4_counts_.size()
       << ",\"alerts_total\":" << alerts_.size()
       << ",\"protocols\":{\"tcp\":" << tcp_count_
       << ",\"udp\":" << udp_count_
       << ",\"arp\":" << arp_count_
       << ",\"icmp\":" << icmp_count_ << "}}";
    return os.str();
}

std::filesystem::path EngineService::resolve_slice(const std::string& slice_id) const {
    return slicer_.resolve_slice_path(slice_id);
}

}  // namespace dpi
