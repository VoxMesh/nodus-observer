#pragma once

#include <stddef.h>
#include <stdint.h>

namespace nodus {
namespace ota {

constexpr size_t kSourceBytes = 120;
bool validSource(const char* url);
using Sink = bool (*)(void*, const uint8_t*, size_t);
using Cancelled = bool (*)();
struct TransferTrace {
    const char* stage = "request";
    int code = 0;
    size_t minimumRam = SIZE_MAX;
    int64_t nextSampleUs = 0;
    void sample(bool force = false);
    bool fail(const char* at, int status = 0);
};
bool download(const char* base, const char* relative, size_t maxBytes, size_t expected,
              Sink sink, void* context, Cancelled cancelled, size_t& received, TransferTrace& trace);

} // namespace ota
} // namespace nodus
