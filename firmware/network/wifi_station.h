#pragma once

#include <stdint.h>
#include <stddef.h>

namespace nodus {
namespace network {

struct WifiCredentials {
    const char* ssid;
    const char* passphrase;
};

enum class WifiPhase : uint8_t { Disabled, Scheduled, Connecting, Connected, Waiting };
enum class WifiFault : uint8_t { None, DriverInit, Rejected, Timeout, LinkLost, Cleanup };

struct WifiSnapshot {
    WifiPhase phase;
    WifiFault fault;
    int driverStatus;
    uint32_t attempts;
    uint32_t connections;
    uint32_t failures;
    uint32_t retryDelayMs;
};

// Exclusive owner of the global Arduino WiFi station. Every method runs in one
// separate network-owner task, outside the radio loop, Observer hooks and ISR.
// Transfer snapshots to other tasks through their message queue. Construction
// and configure perform no SDK calls. No MQTT or TLS connection is started here.
// Retry delays are deterministic 0.5..30 seconds. Timing jitter is pending.
class WifiStation {
public:
    WifiStation() = default;
    ~WifiStation();
    WifiStation(const WifiStation&) = delete;
    WifiStation& operator=(const WifiStation&) = delete;

    // Copy up to three ordered SSIDs (1..32 bytes, no control bytes) and WPA2 passphrases
    // (8..63 printable ASCII bytes). Inputs are borrowed only for this call.
    // Invalid inputs preserve the previous configuration and driver state.
    bool configure(const char* ssid, const char* passphrase, const WifiCredentials* backups = nullptr, size_t count = 0);
    uint8_t activeProfile() const { return count_ ? active_ + 1 : 0; }
    void tick(uint64_t monotonicMs);
    bool stop();
    WifiSnapshot snapshot() const { return state_; }

private:
    void attempt(uint64_t now);
    void beginConnection();
    void failed(uint64_t now, WifiFault fault);
    void clearCredentials();

    struct Profile { char ssid[33]; char passphrase[64]; };
    Profile profiles_[3]{};
    uint8_t count_ = 0, active_ = 0;
    WifiSnapshot state_{WifiPhase::Disabled, WifiFault::None, 0, 0, 0, 0, 0};
    uint64_t changedAt_ = 0;
    uint32_t nextRetryMs_ = 500;
    bool driverActive_ = false;
    bool awaitingDisconnect_ = false;
    uint8_t stalledAttempts_ = 0;
};

}  // namespace network
}  // namespace nodus
