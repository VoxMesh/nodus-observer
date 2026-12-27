#pragma once

#include "../storage/storage.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace nodus {
namespace ota {

constexpr size_t kMaxImage = 5 * 1024 * 1024;
constexpr size_t kMaxTargets = 8;
constexpr size_t kDigest = 32;

struct Target {
    char version[32];
    uint8_t hash[kDigest], descriptor[kDigest];
    uint32_t bytes, order;
    bool preview, available, revoked;
};

struct Catalog {
    Target targets[kMaxTargets];
    size_t count;
    struct Edge { uint8_t from[kDigest], to[kDigest]; int64_t expires; } edges[kMaxTargets];
    size_t edgeCount;
    storage::Trust floors;
    int64_t expires;
    uint8_t roleHashes[4][kDigest];
};

struct Board {
    const char* pcb;
    uint16_t schema;
    uint32_t psram;
};

// Fetch one relative path; the caller owns the buffer and the byte limit.
using Read = bool (*)(void*, const char*, uint8_t*, size_t, size_t&);
const char* readCatalog(const uint8_t* root, size_t rootBytes, Read read, void* context,
                        const storage::Trust& floor, int64_t latestUtc, const Board& board, Catalog& out);
inline bool fromHex(const char* text, uint8_t* out, size_t bytes) {
    if (!text || strlen(text) != bytes * 2) return false;
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < bytes; ++i) {
        const int hi = digit(text[2 * i]), lo = digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

inline void toHex(const uint8_t* data, size_t size, char* out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; ++i) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    out[2 * size] = 0;
}
int precedence(const char* lhs, const char* rhs);

} // namespace ota
} // namespace nodus
