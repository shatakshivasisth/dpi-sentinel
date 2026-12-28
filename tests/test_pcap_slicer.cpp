#include "forensics/pcap_slicer.hpp"

#include <pcap/pcap.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << msg << "\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(cond) expect((cond), #cond, __LINE__)

int count_pcap_packets(const std::filesystem::path& path) {
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_offline(path.string().c_str(), errbuf);
    if (handle == nullptr) {
        return -1;
    }
    int count = 0;
    struct pcap_pkthdr* hdr = nullptr;
    const u_char* data = nullptr;
    while (pcap_next_ex(handle, &hdr, &data) == 1) {
        ++count;
    }
    pcap_close(handle);
    return count;
}

void test_uuid_validation() {
    const std::string uuid = dpi::PcapSlicer::generate_uuid();
    EXPECT_TRUE(dpi::PcapSlicer::is_valid_uuid(uuid));
    EXPECT_TRUE(!dpi::PcapSlicer::is_valid_uuid("../etc/passwd"));
    EXPECT_TRUE(!dpi::PcapSlicer::is_valid_uuid(""));
    EXPECT_TRUE(!dpi::PcapSlicer::is_valid_uuid("01234567-89ab-cdef-0123-456789abcdeZ"));
    EXPECT_TRUE(!dpi::PcapSlicer::is_valid_uuid("01234567-89AB-CDEF-0123-456789ABCDEF"));
}

void test_export_and_quota_cleanup() {
    const std::filesystem::path temp_dir =
        std::filesystem::temp_directory_path() / ("dpi_slicer_test_" + dpi::PcapSlicer::generate_uuid());
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    dpi::PcapSlicerConfig cfg;
    cfg.slice_dir = temp_dir.string();
    cfg.max_packets_per_flow = 4;
    cfg.max_storage_bytes = 350;  // Small quota to verify oldest-slice eviction
    cfg.ttl_seconds = 3600;
    dpi::PcapSlicer slicer(cfg);

    bool rev = false;
    const dpi::FlowKey key = dpi::FlowKey::make(
        dpi::IpAddress::from_v4({10, 0, 0, 1}), 12345,
        dpi::IpAddress::from_v4({10, 0, 0, 2}), 443, dpi::kIpProtoTcp, rev);

    std::vector<uint8_t> dummy_eth(60, 0xAB);
    for (int i = 0; i < 6; ++i) {
        dpi::RawPacket pkt;
        pkt.copy_from(dummy_eth.data(), static_cast<uint32_t>(dummy_eth.size()),
                      static_cast<uint32_t>(dummy_eth.size()),
                      uint64_t{1'700'000'000'000'000} + static_cast<uint64_t>(i) * uint64_t{1000},
                      dpi::kDltEthernet);
        slicer.record_flow_packet(key, pkt);
    }

    const std::string slice1 = slicer.export_flow_slice(key, dpi::kDltEthernet);
    EXPECT_TRUE(dpi::PcapSlicer::is_valid_uuid(slice1));
    const auto path1 = slicer.resolve_slice_path(slice1);
    EXPECT_TRUE(!path1.empty());
    // Ring cap of 4 packets should export exactly 4 readable packets.
    EXPECT_TRUE(count_pcap_packets(path1) == 4);
    EXPECT_TRUE(slicer.resolve_slice_path("../../etc/passwd").empty());

    // Sleep slightly so mtime differs for quota eviction ordering.
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const std::string slice2 = slicer.export_flow_slice(key, dpi::kDltEthernet);
    EXPECT_TRUE(dpi::PcapSlicer::is_valid_uuid(slice2));
    // Quota should have evicted the older slice1.
    EXPECT_TRUE(slicer.resolve_slice_path(slice1).empty());
    EXPECT_TRUE(!slicer.resolve_slice_path(slice2).empty());

    std::filesystem::remove_all(temp_dir, ec);
}

}  // namespace

int main() {
    test_uuid_validation();
    test_export_and_quota_cleanup();

    if (g_failures > 0) {
        std::cerr << "PCAP slicer tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All PCAP slicer tests PASSED\n";
    return EXIT_SUCCESS;
}
