#include "core/spsc_ring_buffer.hpp"
#include "parser/net_types.hpp"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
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

void test_fifo_and_overflow() {
    dpi::SpscRingBuffer<uint64_t, 8> ring;
    EXPECT_TRUE(ring.empty());
    EXPECT_TRUE(ring.size() == 0);
    EXPECT_TRUE(ring.capacity() == 8);

    uint64_t value = 0;
    EXPECT_TRUE(!ring.pop(value));

    for (uint64_t i = 1; i <= 8; ++i) {
        EXPECT_TRUE(ring.push(i));
    }
    EXPECT_TRUE(ring.size() == 8);
    EXPECT_TRUE(!ring.push(9));
    EXPECT_TRUE(!ring.push(10));
    EXPECT_TRUE(ring.pushed() == 8);
    EXPECT_TRUE(ring.dropped() == 2);

    for (uint64_t i = 1; i <= 8; ++i) {
        EXPECT_TRUE(ring.pop(value));
        EXPECT_TRUE(value == i);
    }
    EXPECT_TRUE(ring.empty());
    EXPECT_TRUE(ring.popped() == 8);

    // Wraparound check
    for (uint64_t round = 0; round < 5; ++round) {
        const uint64_t base = round * 100;
        for (uint64_t i = 0; i < 6; ++i) {
            EXPECT_TRUE(ring.push(base + i));
        }
        for (uint64_t i = 0; i < 6; ++i) {
            EXPECT_TRUE(ring.pop(value));
            EXPECT_TRUE(value == base + i);
        }
    }
    EXPECT_TRUE(ring.empty());
    EXPECT_TRUE(ring.dropped() == 2);
}

void test_multithreaded_integrity() {
    constexpr std::size_t kCapacity = 1024;
    constexpr uint64_t kTotalItems = 200'000;
    dpi::SpscRingBuffer<uint64_t, kCapacity> ring;

    std::atomic<bool> producer_done{false};
    uint64_t last_seen = 0;
    uint64_t received = 0;
    bool order_ok = true;

    std::thread consumer([&]() {
        uint64_t val = 0;
        while (!producer_done.load(std::memory_order_acquire) || !ring.empty()) {
            if (ring.pop(val)) {
                if (val <= last_seen) {
                    order_ok = false;
                }
                last_seen = val;
                ++received;
            } else {
                std::this_thread::yield();
            }
        }
    });

    std::thread producer([&]() {
        for (uint64_t i = 1; i <= kTotalItems; ++i) {
            // Exercise bounded non-blocking drop semantics under pressure.
            ring.push(i);
        }
        producer_done.store(true, std::memory_order_release);
    });

    producer.join();
    consumer.join();

    const dpi::RingStats stats = ring.snapshot(1.0);
    EXPECT_TRUE(order_ok);
    EXPECT_TRUE(stats.pushed + stats.dropped == kTotalItems);
    EXPECT_TRUE(stats.popped == received);
    EXPECT_TRUE(stats.pushed == received);
    EXPECT_TRUE(stats.size == 0);
}

void test_zero_copy_raw_packet_slot() {
    dpi::SpscRingBuffer<dpi::RawPacket, 4> ring;
    const uint8_t sample[] = {0xaa, 0xbb, 0xcc, 0xdd};
    const bool pushed = ring.try_emplace_with([&](dpi::RawPacket& slot) noexcept {
        slot.copy_from(sample, 4, 60, 123456789ULL, dpi::kDltEthernet);
    });
    EXPECT_TRUE(pushed);

    bool consumed = false;
    const bool popped = ring.try_consume_with([&](const dpi::RawPacket& slot) noexcept {
        consumed = (slot.caplen == 4 && slot.orig_len == 60 && slot.truncated &&
                    slot.timestamp_us == 123456789ULL && slot.data[0] == 0xaa &&
                    slot.data[3] == 0xdd);
    });
    EXPECT_TRUE(popped);
    EXPECT_TRUE(consumed);
}

void test_oversized_packet_clamps_safely() {
    std::vector<uint8_t> huge(dpi::kMaxPacketBytes + 500, 0x42);
    dpi::RawPacket slot;
    slot.copy_from(huge.data(), static_cast<uint32_t>(huge.size()),
                   static_cast<uint32_t>(huge.size()), 99ULL, dpi::kDltEthernet);
    EXPECT_TRUE(slot.caplen == dpi::kMaxPacketBytes);
    EXPECT_TRUE(slot.truncated);
}

}  // namespace

int main() {
    test_fifo_and_overflow();
    test_multithreaded_integrity();
    test_zero_copy_raw_packet_slot();
    test_oversized_packet_clamps_safely();

    if (g_failures > 0) {
        std::cerr << "SPSC ring buffer tests FAILED (" << g_failures << " assertions)\n";
        return EXIT_FAILURE;
    }
    std::cout << "All SPSC ring buffer tests PASSED\n";
    return EXIT_SUCCESS;
}
