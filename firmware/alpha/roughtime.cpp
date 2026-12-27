#include "roughtime.h"

#include <algorithm>
#include <cstring>
#include <mbedtls/sha512.h>
#include <sodium/crypto_sign_ed25519.h>

namespace nodus {
namespace roughtime {
namespace {

struct Bytes { const uint8_t* p; size_t n; };
uint32_t u32(const uint8_t* p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
uint64_t u64(const uint8_t* p) { return u32(p) | uint64_t(u32(p + 4)) << 32; }
void put32(uint8_t* p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(value >> (8 * i));
}

class Message {
public:
    bool parse(Bytes bytes) {
        if (bytes.n < 8 || bytes.n % 4) return false;
        const auto count = u32(bytes.p);
        if (!count || count > bytes.n / 8) return false;
        size_t lastEnd = 0;
        uint32_t lastTag = 0;
        const size_t content = bytes.n - 8 * count;
        for (size_t i = 0; i < count; ++i) {
            const uint32_t tag = u32(bytes.p + 4 * (count + i));
            const size_t end = i + 1 == count ? content : u32(bytes.p + 4 * (i + 1));
            if ((i && tag <= lastTag) || end < lastEnd || end > content || end % 4) return false;
            lastTag = tag;
            lastEnd = end;
        }
        data = bytes;
        tags = count;
        return true;
    }
    Bytes get(const char (&tag)[5]) const {
        for (size_t i = 0; i < tags; ++i) {
            if (memcmp(data.p + 4 * (tags + i), tag, 4)) continue;
            const size_t base = 8 * tags;
            const size_t start = i ? u32(data.p + 4 * i) : 0;
            const size_t end = i + 1 == tags ? data.n - base : u32(data.p + 4 * (i + 1));
            return {data.p + base + start, end - start};
        }
        return {nullptr, 0};
    }
private:
    Bytes data{};
    size_t tags = 0;
};

bool hash(Bytes a, Bytes b, Bytes c, uint8_t out[32]) {
    uint8_t digest[64];
    mbedtls_sha512_context ctx;
    mbedtls_sha512_init(&ctx);
    bool ok = mbedtls_sha512_starts_ret(&ctx, 0) == 0;
    for (const Bytes input : {a, b, c}) {
        if (input.n && mbedtls_sha512_update_ret(&ctx, input.p, input.n)) ok = false;
    }
    if (mbedtls_sha512_finish_ret(&ctx, digest)) ok = false;
    mbedtls_sha512_free(&ctx);
    if (ok) memcpy(out, digest, 32);
    return ok;
}

template<size_t N>
bool signature(const char (&context)[N], Bytes value, Bytes sig, const uint8_t key[32]) {
    uint8_t signedBytes[kPacketSize + N];
    if (!value.n || value.n > kPacketSize || sig.n != 64) return false;
    memcpy(signedBytes, context, N); // Ed25519 signs the terminating NUL too.
    memcpy(signedBytes + N, value.p, value.n);
    return crypto_sign_ed25519_verify_detached(sig.p, signedBytes, N + value.n, key) == 0;
}

bool versionOne(const Message& srep) {
    const auto selected = srep.get("VER\0"), versions = srep.get("VERS");
    if (selected.n != 4 || u32(selected.p) != 1 || !versions.n || versions.n > 128) return false;
    bool found = false;
    for (size_t i = 0; i < versions.n; i += 4) {
        const auto v = u32(versions.p + i);
        if (i && u32(versions.p + i - 4) >= v) return false;
        if (v == 1) found = true;
    }
    return found;
}

bool merkle(const Packet& query, Bytes path, Bytes index, Bytes root) {
    if (!path.p || path.n % 32 || path.n > 32 * 32 || index.n != 4 || root.n != 32) return false;
    const uint8_t leaf = 0, parent = 1;
    uint8_t h[32];
    if (!hash({&leaf, 1}, {query.bytes, kPacketSize}, {}, h)) return false;
    uint32_t bits = u32(index.p);
    for (size_t i = 0; i < path.n; i += 32, bits >>= 1) {
        const Bytes sibling{path.p + i, 32}, child{h, 32};
        if (!hash({&parent, 1}, bits & 1 ? sibling : child, bits & 1 ? child : sibling, h)) return false;
    }
    return !bits && !memcmp(h, root.p, 32);
}

constexpr size_t kNonceOffset = 12 + 40 + 4 + 32;
constexpr int64_t kTimeLimit = INT32_MAX; // The pinned SDK uses signed 32-bit time_t.
}

bool request(Packet& out, const uint8_t key[32], const uint8_t random[32],
             const Packet& previous, size_t previousBytes) {
    if (previousBytes > kPacketSize) return false;
    memset(out.bytes, 0, kPacketSize);
    memcpy(out.bytes, "ROUGHTIM", 8);
    put32(out.bytes + 8, kPacketSize - 12);
    auto* msg = out.bytes + 12;
    const uint32_t header[] = {5, 4, 36, 68, 72};
    for (size_t i = 0; i < 5; ++i) put32(msg + 4 * i, header[i]);
    memcpy(msg + 20, "VER\0SRV\0NONCTYPEZZZZ", 20);
    put32(msg + 40, 1);
    const uint8_t prefix = 0xff;
    if (!hash({&prefix, 1}, {key, 32}, {}, msg + 44)) return false;
    auto* nonce = out.bytes + kNonceOffset;
    if (previousBytes) return hash({previous.bytes, previousBytes}, {random, 32}, {}, nonce);
    memcpy(nonce, random, 32);
    return true;
}

bool verify(const Packet& query, const Packet& response, size_t bytes,
            const uint8_t key[32], Interval& signedUtc) {
    if (bytes < 20 || bytes > kPacketSize || memcmp(response.bytes, "ROUGHTIM", 8)
        || u32(response.bytes + 8) != bytes - 12) return false;
    Message msg, cert, delegate, srep;
    if (!msg.parse({response.bytes + 12, bytes - 12}) || !cert.parse(msg.get("CERT"))
        || !delegate.parse(cert.get("DELE")) || !srep.parse(msg.get("SREP"))) return false;
    const auto type = msg.get("TYPE"), nonce = msg.get("NONC"), pub = delegate.get("PUBK");
    const auto min = delegate.get("MINT"), max = delegate.get("MAXT");
    const auto midpoint = srep.get("MIDP"), radius = srep.get("RADI");
    if (type.n != 4 || u32(type.p) != 1 || nonce.n != 32 || memcmp(nonce.p, query.bytes + kNonceOffset, 32)
        || pub.n != 32 || min.n != 8 || max.n != 8 || midpoint.n != 8 || radius.n != 4 || !versionOne(srep)) return false;
    const auto mid = u64(midpoint.p);
    const auto rad = u32(radius.p);
    if (!rad || rad > 10 || mid < rad || mid > static_cast<uint64_t>(kTimeLimit) - rad
        || mid < u64(min.p) || mid > u64(max.p)) return false;
    if (!signature("Roughtime v1 delegation signature", cert.get("DELE"), cert.get("SIG\0"), key)
        || !signature("Roughtime v1 response signature", msg.get("SREP"), msg.get("SIG\0"), pub.p)
        || !merkle(query, msg.get("PATH"), msg.get("INDX"), srep.get("ROOT"))) return false;
    signedUtc = {static_cast<int64_t>(mid - rad), static_cast<int64_t>(mid + rad)};
    return true;
}

bool advance(Interval measured, uint64_t elapsedMs, Interval& utc) {
    if (elapsedMs > kLifetimeMs || measured.lo <= 0 || measured.hi < measured.lo || measured.hi > kTimeLimit) return false;
    // Outward whole-second rounding, including a conservative 1% monotonic frequency error.
    // Two truncated monotonic timestamps add up to one millisecond of uncertainty.
    const auto lo = measured.lo + static_cast<int64_t>((elapsedMs ? elapsedMs - 1 : 0) / 1010);
    const auto hi = measured.hi + static_cast<int64_t>((elapsedMs + 1 + 989) / 990);
    if (hi > kTimeLimit) return false;
    utc = {lo, hi};
    return true;
}

bool consensus(const Sample (&samples)[kSamples], uint64_t nowMs, Interval& utc) {
    int64_t lower[kOperators]{}, upper[kOperators]{};
    bool seen[kOperators]{};
    for (size_t i = 0; i < kSamples; ++i) {
        const Sample& s = samples[i];
        if (s.operatorId >= kOperators || s.sentMs > s.receivedMs || s.receivedMs > nowMs
            || s.receivedMs - s.sentMs > kMaxRttMs || nowMs - s.sentMs > 45000
            || (i && s.sentMs < samples[i - 1].receivedMs)) return false;
        for (size_t j = 0; j < i; ++j) if (samples[j].signedUtc.lo > s.signedUtc.hi) return false;
        Interval recent{}, oldest{};
        if (!advance(s.signedUtc, nowMs - s.receivedMs, recent)
            || !advance(s.signedUtc, nowMs - s.sentMs, oldest)) return false;
        const size_t id = s.operatorId;
        if (i < kOperators) {
            if (seen[id]) return false;
            seen[id] = true;
            lower[id] = recent.lo;
            upper[id] = oldest.hi;
        } else {
            if (id != samples[i - kOperators].operatorId) return false;
            lower[id] = std::max(lower[id], recent.lo);
            upper[id] = std::min(upper[id], oldest.hi);
        }
    }
    std::sort(lower, lower + kOperators);
    std::sort(upper, upper + kOperators);
    if (lower[2] > upper[0] || upper[1] - lower[1] > 30) return false;
    utc = {lower[1], upper[1]};
    return true;
}

} // namespace roughtime
} // namespace nodus
