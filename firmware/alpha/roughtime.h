#pragma once

#include <cstddef>
#include <cstdint>

namespace nodus {
namespace roughtime {

constexpr size_t kPacketSize = 1036; // RFC 10049: 12-byte frame and 1024-byte message.
constexpr size_t kOperators = 3;
constexpr size_t kSamples = kOperators * 2;
constexpr uint64_t kMaxRttMs = 3000;
constexpr uint64_t kLifetimeMs = 15 * 60 * 1000;

struct Packet { uint8_t bytes[kPacketSize]; };
struct Interval { int64_t lo, hi; };
struct Sample {
    Interval signedUtc;
    uint64_t sentMs, receivedMs;
    size_t operatorId;
};

bool request(Packet& out, const uint8_t key[32], const uint8_t random[32],
             const Packet& previous, size_t previousBytes);
bool verify(const Packet& query, const Packet& response, size_t bytes,
            const uint8_t key[32], Interval& signedUtc);
bool consensus(const Sample (&samples)[kSamples], uint64_t nowMs, Interval& utc);
bool advance(Interval measured, uint64_t elapsedMs, Interval& utc);

// Network measurement runs on the OTA worker, once per attempt.
bool measure(Interval& utc, uint64_t& referenceMs, bool (*cancelled)());

} // namespace roughtime
} // namespace nodus
