#pragma once

#include "ota_catalog.h"

namespace nodus {
namespace ota {

// Only authenticated owner paths may submit a change. A null key identifies the local WebUI.
bool command(const char* line, const uint8_t* key, uint64_t request, char* reply, size_t capacity, bool replayOnly = false);
bool previousResult(const char* line, const uint8_t* key, uint64_t request, char* reply, size_t capacity);
bool operationActive();
void start(bool fsMounted);
void networkHeartbeat();
void transferProgress(uint32_t& written, uint32_t& total, uint32_t& minimumRam);
void ownerTime(uint64_t utc, uint64_t monotonicMs);
bool latestTime(int64_t& utc);
bool beginTlsHandshake(uint32_t timeoutMs);
bool handshakeTime(bool upper, int64_t& utc);
bool endTlsHandshake();
bool onUpdateWorker();
bool pendingNotice(uint8_t (&key)[32], char (&text)[96], uint64_t& request);
void noticeResult(const uint8_t (&key)[32], uint64_t request, bool queued);

// Called by the OTA worker through the existing owner of identity, Config and trust banks.
struct Device {
    Board board;
    storage::Trust floors;
    uint64_t trustRevision;
    uint8_t identity[32];
};
} // namespace ota
namespace alpha {
bool otaDevice(ota::Device& device);
bool otaTrust(const storage::Trust& floors, uint64_t revision);
} // namespace alpha
} // namespace nodus
