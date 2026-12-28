#include "capture/pcap_capture.hpp"
#include "core/packet.hpp"
#include "core/spsc_ring_buffer.hpp"
#include "detector/anomaly_detectors.hpp"
#include "fingerprint/ja_fingerprint.hpp"
#include "fingerprint/signature_db.hpp"
#include "flow/flow_table.hpp"
#include "forensics/pcap_slicer.hpp"
#include "parser/dns_parser.hpp"
#include "parser/packet_parser.hpp"
#include "parser/tls_parser.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

std::atomic<bool> g_stop_requested{false};

void handle_signal(int) noexcept {
    g_stop_requested.store(true, std::memory_order_relaxed);
}

struct EngineCounters {
    uint64_t parsed_ok = 0;
    uint64_t parse_errors = 0;
    uint64_t arp_count = 0;
    uint64_t ipv4_count = 0;
    uint64_t ipv6_count = 0;
    uint64_t tcp_count = 0;
    uint64_t udp_count = 0;
    uint64_t icmp_count = 0;
    uint64_t vlan_count = 0;
    uint64_t dns_queries = 0;
    uint64_t dns_txt_queries = 0;
    uint64_t tls_client_hellos = 0;
};

void print_usage(const char* argv0) {
    std::cerr << "Usage:\n"
              << "  " << argv0 << " --pcap <file.pcap> [--filter <bpf>] [--ja3-db <path>] [--slice-dir <dir>]\n"
              << "  " << argv0 << " --demo <file.pcap> [--speed <mult>] [--filter <bpf>] [--ja3-db <path>] [--slice-dir <dir>]\n"
              << "  " << argv0 << " --iface <eth0> [--filter <bpf>] [--ja3-db <path>] [--slice-dir <dir>]\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    dpi::CaptureConfig config;
    std::string ja3_db_path = "data/ja3_signatures.json";
    std::string slice_dir = "slices";
    bool mode_selected = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--pcap" && i + 1 < argc) {
            config.mode = dpi::CaptureMode::Offline;
            config.file_path = argv[++i];
            mode_selected = true;
        } else if (arg == "--demo" && i + 1 < argc) {
            config.mode = dpi::CaptureMode::DemoReplay;
            config.file_path = argv[++i];
            config.demo_loop = true;
            mode_selected = true;
        } else if (arg == "--iface" && i + 1 < argc) {
            config.mode = dpi::CaptureMode::Live;
            config.interface_name = argv[++i];
            mode_selected = true;
        } else if (arg == "--filter" && i + 1 < argc) {
            config.bpf_filter = argv[++i];
        } else if (arg == "--speed" && i + 1 < argc) {
            config.demo_speed_multiplier = std::stod(argv[++i]);
        } else if (arg == "--ja3-db" && i + 1 < argc) {
            ja3_db_path = argv[++i];
        } else if (arg == "--slice-dir" && i + 1 < argc) {
            slice_dir = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!mode_selected) {
        print_usage(argv[0]);
        return 2;
    }

    dpi::SignatureDb sig_db;
    std::string db_error;
    if (!sig_db.load_json_file(ja3_db_path, db_error)) {
        std::cerr << "Warning: " << db_error << " (all JA3 hashes will be labeled Unknown)\n";
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    dpi::PcapCapture capture;
    std::string error;
    if (!capture.open(config, error)) {
        std::cerr << "Failed to open capture: " << error << "\n";
        return 1;
    }

    constexpr std::size_t kRingCapacity = 4096;
    static dpi::SpscRingBuffer<dpi::RawPacket, kRingCapacity> ring;
    ring.reset();

    dpi::FlowTable flow_table;
    dpi::DnsTunnelDetector dns_detector;
    dpi::ArpSpoofDetector arp_detector;
    dpi::C2BeaconDetector c2_detector;

    dpi::PcapSlicerConfig slicer_cfg;
    slicer_cfg.slice_dir = slice_dir;
    dpi::PcapSlicer slicer(slicer_cfg);
    slicer.start_cleanup_thread();

    std::unordered_set<std::string> unique_ja3;
    std::unordered_set<std::string> unique_ja4;
    std::vector<dpi::Alert> alerts;
    uint64_t next_alert_id = 1;
    std::atomic<bool> producer_done{false};
    EngineCounters counters{};
    const auto start_time = std::chrono::steady_clock::now();

    std::thread consumer([&]() {
        auto process_slot = [&](const dpi::RawPacket& raw) {
            const dpi::ParsedPacket pkt = dpi::PacketParser::parse(raw);
            if (!pkt.ok()) {
                ++counters.parse_errors;
                return;
            }
            ++counters.parsed_ok;
            if (pkt.l2_type == dpi::L2Type::Ethernet && pkt.ethernet.vlan_count > 0) {
                ++counters.vlan_count;
            }
            if (pkt.l2_type == dpi::L2Type::Arp) {
                ++counters.arp_count;
                slicer.record_arp_packet(raw);
                if (auto alert = arp_detector.inspect(pkt.arp, pkt.timestamp_us)) {
                    alert->id = next_alert_id++;
                    alert->slice_id = slicer.export_arp_slice(raw.datalink_type);
                    alerts.push_back(std::move(*alert));
                }
                return;
            }
            if (pkt.l3_type == dpi::L3Type::IPv4) {
                ++counters.ipv4_count;
            } else if (pkt.l3_type == dpi::L3Type::IPv6) {
                ++counters.ipv6_count;
            }

            dpi::FlowEntry* flow = flow_table.update(pkt);
            if (flow != nullptr) {
                slicer.record_flow_packet(flow->key, raw);
            }

            if (pkt.l4_type == dpi::L4Type::Tcp) {
                ++counters.tcp_count;
                if (pkt.payload_len > 0 && pkt.payload_ptr != nullptr &&
                    flow != nullptr && !flow->has_tls_client_hello) {
                    const dpi::TlsClientHello ch =
                        dpi::TlsParser::parse_client_hello(pkt.payload_ptr, pkt.payload_len);
                    if (ch.ok()) {
                        const dpi::Ja3Result ja3 = dpi::JaFingerprinter::compute_ja3(ch);
                        const dpi::Ja4Result ja4 = dpi::JaFingerprinter::compute_ja4(ch, false);
                        flow->has_tls_client_hello = true;
                        flow->sni = ch.sni;
                        flow->ja3_raw = ja3.raw;
                        flow->ja3_hash = ja3.hash;
                        flow->ja4 = ja4.full;
                        flow->client_label = sig_db.lookup(ja3.hash);
                        unique_ja3.insert(ja3.hash);
                        unique_ja4.insert(ja4.full);
                        ++counters.tls_client_hellos;
                    }
                }
                if (flow != nullptr) {
                    if (auto alert = c2_detector.inspect(*flow, pkt.timestamp_us)) {
                        alert->id = next_alert_id++;
                        alert->slice_id = slicer.export_flow_slice(flow->key, raw.datalink_type);
                        flow->slice_id = alert->slice_id;
                        ++flow->alert_count;
                        alerts.push_back(std::move(*alert));
                    }
                }
            } else if (pkt.l4_type == dpi::L4Type::Udp) {
                ++counters.udp_count;
                if ((pkt.udp.dst_port == 53 || pkt.udp.src_port == 53) &&
                    pkt.payload_len > 0 && pkt.payload_ptr != nullptr) {
                    const dpi::DnsMessage dns =
                        dpi::DnsParser::parse(pkt.payload_ptr, pkt.payload_len);
                    if (dns.ok() && !dns.is_response) {
                        ++counters.dns_queries;
                        if (dns.is_txt_query()) {
                            ++counters.dns_txt_queries;
                        }
                        const std::string sip = pkt.src_ip() ? pkt.src_ip()->to_string() : "";
                        const std::string dip = pkt.dst_ip() ? pkt.dst_ip()->to_string() : "";
                        if (auto alert = dns_detector.inspect(
                                dns, sip, dip, pkt.udp.src_port, pkt.udp.dst_port, pkt.timestamp_us)) {
                            alert->id = next_alert_id++;
                            if (flow != nullptr) {
                                alert->slice_id = slicer.export_flow_slice(flow->key, raw.datalink_type);
                                flow->slice_id = alert->slice_id;
                                ++flow->alert_count;
                            }
                            alerts.push_back(std::move(*alert));
                        }
                    }
                }
            } else if (pkt.l4_type == dpi::L4Type::Icmp || pkt.l4_type == dpi::L4Type::Icmpv6) {
                ++counters.icmp_count;
            }
        };

        while (!producer_done.load(std::memory_order_acquire) || !ring.empty()) {
            if (!ring.try_consume_with(process_slot)) {
                std::this_thread::yield();
            }
        }
    });

    std::string run_error;
    capture.run(
        g_stop_requested,
        [&](const uint8_t* data, uint32_t caplen, uint32_t orig_len, uint64_t ts_us, int dlt) {
            ring.try_emplace_with([&](dpi::RawPacket& slot) noexcept {
                slot.copy_from(data, caplen, orig_len, ts_us, dlt);
            });
        },
        run_error);

    producer_done.store(true, std::memory_order_release);
    consumer.join();
    slicer.stop_cleanup_thread();

    const auto end_time = std::chrono::steady_clock::now();
    const double elapsed_s = std::chrono::duration<double>(end_time - start_time).count();
    const dpi::RingStats ring_stats = ring.snapshot(elapsed_s);
    const dpi::SliceStats slice_stats = slicer.stats();

    if (!run_error.empty()) {
        std::cerr << "Capture error: " << run_error << "\n";
        return 1;
    }

    std::cout << "dpi-sentinel summary:\n"
              << "  elapsed_s:         " << elapsed_s << "\n"
              << "  pushed:            " << ring_stats.pushed << "\n"
              << "  popped:            " << ring_stats.popped << "\n"
              << "  ring_drops:        " << ring_stats.dropped << "\n"
              << "  pps:               " << ring_stats.pps << "\n"
              << "  parsed_ok:         " << counters.parsed_ok << "\n"
              << "  parse_errors:      " << counters.parse_errors << "\n"
              << "  vlan_frames:       " << counters.vlan_count << "\n"
              << "  arp:               " << counters.arp_count << "\n"
              << "  ipv4:              " << counters.ipv4_count << "\n"
              << "  ipv6:              " << counters.ipv6_count << "\n"
              << "  tcp:               " << counters.tcp_count << "\n"
              << "  udp:               " << counters.udp_count << "\n"
              << "  icmp:              " << counters.icmp_count << "\n"
              << "  active_flows:      " << flow_table.active_flows() << "\n"
              << "  total_flows_seen:  " << flow_table.total_flows_seen() << "\n"
              << "  evicted_flows:     " << flow_table.evicted_flows() << "\n"
              << "  dns_queries:       " << counters.dns_queries << "\n"
              << "  dns_txt_queries:   " << counters.dns_txt_queries << "\n"
              << "  tls_client_hellos: " << counters.tls_client_hellos << "\n"
              << "  unique_ja3:        " << unique_ja3.size() << "\n"
              << "  unique_ja4:        " << unique_ja4.size() << "\n"
              << "  alerts_total:      " << alerts.size() << "\n"
              << "  slices_exported:   " << slice_stats.slices_exported << "\n";

    for (const auto& a : alerts) {
        std::cout << "  ALERT [" << dpi::alert_severity_name(a.severity) << "] "
                  << dpi::alert_type_name(a.type) << " | score=" << a.score
                  << " | " << a.title << " | " << a.reason
                  << " | slice=" << a.slice_id << "\n";
    }
    return 0;
}
