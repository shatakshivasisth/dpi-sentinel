#pragma once

#include "core/packet.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <utility>

namespace dpi {

// Bounded lock-free Single-Producer Single-Consumer (SPSC) ring buffer.
// Capacity must be a power of two >= 2. All usable slots hold elements without
// wasting a sentinel slot by tracking monotonically increasing 64-bit indices.
template <typename T, std::size_t Capacity>
class SpscRingBuffer {
    static_assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0,
                  "SpscRingBuffer Capacity must be a power of two >= 2");

public:
    static constexpr std::size_t kMask = Capacity - 1;
    // Fixed 64-byte cache-line alignment avoids GCC's -Winterference-size ABI warning.
    static constexpr std::size_t kCacheLine = 64;

    SpscRingBuffer() = default;
    SpscRingBuffer(const SpscRingBuffer&) = delete;
    SpscRingBuffer& operator=(const SpscRingBuffer&) = delete;
    SpscRingBuffer(SpscRingBuffer&&) = delete;
    SpscRingBuffer& operator=(SpscRingBuffer&&) = delete;

    // Producer-only: copy item into the ring. Returns false and increments dropped on full.
    bool push(const T& item) noexcept {
        return try_emplace_with([&item](T& slot) noexcept { slot = item; });
    }

    // Producer-only: move item into the ring. Returns false and increments dropped on full.
    bool push(T&& item) noexcept {
        return try_emplace_with([&item](T& slot) noexcept { slot = std::move(item); });
    }

    // Producer-only: write directly into the ring slot (avoids extra copy for large slots).
    template <typename WriterFn>
    bool try_emplace_with(WriterFn&& writer) noexcept(noexcept(writer(std::declval<T&>()))) {
        const uint64_t head = head_.load(std::memory_order_relaxed);
        const uint64_t tail = tail_.load(std::memory_order_acquire);

        if ((head - tail) >= Capacity) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        writer(buffer_[static_cast<std::size_t>(head & kMask)]);
        head_.store(head + 1, std::memory_order_release);
        pushed_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    // Consumer-only: copy/move oldest item out. Returns false when empty.
    bool pop(T& out) noexcept {
        return try_consume_with([&out](const T& slot) noexcept { out = slot; });
    }

    // Consumer-only: inspect oldest item in-place before advancing tail.
    template <typename ReaderFn>
    bool try_consume_with(ReaderFn&& reader) noexcept(noexcept(reader(std::declval<const T&>()))) {
        const uint64_t tail = tail_.load(std::memory_order_relaxed);
        const uint64_t head = head_.load(std::memory_order_acquire);

        if (tail == head) {
            return false;
        }

        reader(buffer_[static_cast<std::size_t>(tail & kMask)]);
        tail_.store(tail + 1, std::memory_order_release);
        popped_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    [[nodiscard]] bool empty() const noexcept {
        return tail_.load(std::memory_order_acquire) == head_.load(std::memory_order_acquire);
    }

    [[nodiscard]] std::size_t size() const noexcept {
        const uint64_t head = head_.load(std::memory_order_acquire);
        const uint64_t tail = tail_.load(std::memory_order_acquire);
        return head >= tail ? static_cast<std::size_t>(head - tail) : 0;
    }

    [[nodiscard]] static constexpr std::size_t capacity() noexcept {
        return Capacity;
    }

    [[nodiscard]] uint64_t pushed() const noexcept {
        return pushed_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] uint64_t popped() const noexcept {
        return popped_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] uint64_t dropped() const noexcept {
        return dropped_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] RingStats snapshot(double elapsed_seconds) const noexcept {
        const uint64_t total_pushed = pushed();
        const uint64_t total_popped = popped();
        const uint64_t total_dropped = dropped();
        const double pps = elapsed_seconds > 0.0
                               ? static_cast<double>(total_popped) / elapsed_seconds
                               : 0.0;
        return RingStats{
            total_pushed,
            total_popped,
            total_dropped,
            size(),
            Capacity,
            pps,
        };
    }

    // Call only when no producer or consumer thread is actively accessing the buffer.
    void reset() noexcept {
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_relaxed);
        pushed_.store(0, std::memory_order_relaxed);
        popped_.store(0, std::memory_order_relaxed);
        dropped_.store(0, std::memory_order_relaxed);
    }

private:
    std::array<T, Capacity> buffer_{};

    alignas(kCacheLine) std::atomic<uint64_t> head_{0};
    alignas(kCacheLine) std::atomic<uint64_t> pushed_{0};
    alignas(kCacheLine) std::atomic<uint64_t> dropped_{0};

    alignas(kCacheLine) std::atomic<uint64_t> tail_{0};
    alignas(kCacheLine) std::atomic<uint64_t> popped_{0};
};

}  // namespace dpi
