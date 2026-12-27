#include "wifi_station.h"

#include <WiFi.h>
#include <stddef.h>
#include <string.h>

namespace nodus {
namespace network {
namespace {

constexpr uint32_t kConnectTimeoutMs = 15000;
constexpr uint32_t kMaxRetryMs = 30000;

bool hasCachedLink(int status) {
    return status == WL_CONNECTED || status == WL_IDLE_STATUS;
}

bool validText(const char* text, size_t minimum, size_t maximum, bool asciiOnly) {
    if (!text) return false;
    size_t length = 0;
    for (; length <= maximum && text[length] != 0; ++length) {
        const auto byte = static_cast<unsigned char>(text[length]);
        if (byte < 0x20 || byte == 0x7f || (asciiOnly && byte > 0x7e)) return false;
    }
    return length >= minimum && length <= maximum;
}

void clear(void* bytes, size_t size) {
    volatile char* destination = static_cast<volatile char*>(bytes);
    for (size_t i = 0; i < size; ++i) destination[i] = 0;
}

}  // namespace

WifiStation::~WifiStation() {
    // Driver shutdown is explicit through stop() while the owner task exists.
    clearCredentials();
}

void WifiStation::clearCredentials() {
    clear(profiles_, sizeof(profiles_));
    count_ = active_ = 0;
}

bool WifiStation::configure(const char* ssid, const char* passphrase, const WifiCredentials* backups, size_t count) {
    if (count > 2 || (count && !backups)) return false;
    WifiCredentials next[3] = {{ssid, passphrase}, {}, {}};
    for (size_t i = 0; i < count; ++i) next[i + 1] = backups[i];
    const size_t total = count + 1;
    bool identical = total == count_;
    int connected = -1;
    for (size_t i = 0; i < total; ++i) {
        const auto& entry = next[i];
        if (!validText(entry.ssid, 1, 32, false) || !validText(entry.passphrase, 8, 63, true)) return false;
        for (size_t j = 0; j < i; ++j) if (!strcmp(next[j].ssid, entry.ssid)) return false;
        if (strcmp(profiles_[i].ssid, entry.ssid) || strcmp(profiles_[i].passphrase, entry.passphrase)) identical = false;
        if (state_.phase == WifiPhase::Connected && !strcmp(profiles_[active_].ssid, entry.ssid)
            && !strcmp(profiles_[active_].passphrase, entry.passphrase)) connected = int(i);
    }
    if (identical) return true;
    const bool newPrimary = strcmp(profiles_[0].ssid, ssid) || strcmp(profiles_[0].passphrase, passphrase);
    clearCredentials();
    count_ = static_cast<uint8_t>(total);
    for (size_t i = 0; i < total; ++i) {
        strcpy(profiles_[i].ssid, next[i].ssid);
        strcpy(profiles_[i].passphrase, next[i].passphrase);
    }
    if (connected >= 0 && (!newPrimary || connected == 0)) {
        active_ = static_cast<uint8_t>(connected);
        return true;
    }
    state_.phase = WifiPhase::Scheduled;
    state_.fault = WifiFault::None;
    state_.retryDelayMs = 0;
    nextRetryMs_ = 500;
    stalledAttempts_ = 0;
    return true;
}

bool WifiStation::stop() {
    const bool stopped = !driverActive_ || WiFi.disconnect(true, false);
    if (stopped) driverActive_ = false;
    clearCredentials();
    state_.phase = WifiPhase::Disabled;
    state_.fault = stopped ? WifiFault::None : WifiFault::Cleanup;
    state_.retryDelayMs = 0;
    return stopped;
}

void WifiStation::failed(uint64_t now, WifiFault fault) {
    if (driverActive_) {
        if (WiFi.disconnect(false, false)) driverActive_ = false;
        else fault = WifiFault::Cleanup;
    }
    // Arduino can retain GOT_IP/IDLE after DHCP loss. A new begin() on that
    // cached link never starts an association. Cycle only STA after two
    // stalled attempts, then use the normal backoff before re-enabling it.
    if (fault == WifiFault::Cleanup || fault == WifiFault::Timeout) {
        if (stalledAttempts_ < 2) ++stalledAttempts_;
        if (stalledAttempts_ == 2 && WiFi.mode(WIFI_OFF)) {
            driverActive_ = false;
            awaitingDisconnect_ = false;
            stalledAttempts_ = 0;
        }
    } else stalledAttempts_ = 0;
    if (fault == WifiFault::LinkLost) active_ = 0;
    else if (count_ > 1 && (fault == WifiFault::Rejected || fault == WifiFault::Timeout)) active_ = (active_ + 1) % count_;
    ++state_.failures;
    state_.phase = WifiPhase::Waiting;
    state_.fault = fault;
    state_.retryDelayMs = nextRetryMs_;
    nextRetryMs_ = nextRetryMs_ < kMaxRetryMs / 2 ? nextRetryMs_ * 2 : kMaxRetryMs;
    changedAt_ = now;
}

void WifiStation::attempt(uint64_t now) {
    ++state_.attempts;
    WiFi.persistent(false);
    if (!WiFi.setAutoReconnect(false) || !WiFi.mode(WIFI_STA)) {
        failed(now, WifiFault::DriverInit);
        return;
    }
    if (driverActive_ && !WiFi.disconnect(false, false)) {
        failed(now, WifiFault::Cleanup);
        return;
    }
    state_.phase = WifiPhase::Connecting;
    state_.fault = WifiFault::None;
    state_.retryDelayMs = 0;
    changedAt_ = now;
    // The disconnect request succeeds before Arduino's event task clears the
    // previous link status. begin() can even skip connecting on a stale status.
    state_.driverStatus = WiFi.status();
    awaitingDisconnect_ = hasCachedLink(state_.driverStatus);
    if (!awaitingDisconnect_) beginConnection();
}

void WifiStation::beginConnection() {
    awaitingDisconnect_ = false;
    driverActive_ = true;
    state_.driverStatus = WiFi.begin(profiles_[active_].ssid, profiles_[active_].passphrase);
    // Arduino 2.0.17 begin() requests esp_wifi_connect(), then returns the
    // current async status, which may still be the previous attempt's failure.
    // Its native first_connect handler also retries once even with automatic
    // reconnect disabled. Both await GOT_IP within this same fixed deadline.
}

void WifiStation::tick(uint64_t now) {
    if (state_.phase == WifiPhase::Disabled) return;
    if (state_.phase == WifiPhase::Scheduled ||
        (state_.phase == WifiPhase::Waiting && now - changedAt_ >= state_.retryDelayMs)) {
        attempt(now);
        return;
    }
    if (state_.phase == WifiPhase::Waiting) return;

    state_.driverStatus = WiFi.status();
    if (awaitingDisconnect_) {
        if (now - changedAt_ >= kConnectTimeoutMs) failed(now, WifiFault::Cleanup);
        else if (!hasCachedLink(state_.driverStatus)) beginConnection();
        return;
    }
    // The cached driver status can lag the loss of the local address.
    if (state_.driverStatus == WL_CONNECTED && static_cast<uint32_t>(WiFi.localIP()) != 0) {
        if (state_.phase != WifiPhase::Connected) {
            ++state_.connections;
            nextRetryMs_ = 500;
            stalledAttempts_ = 0;
        }
        state_.phase = WifiPhase::Connected;
        state_.fault = WifiFault::None;
    } else if (state_.phase == WifiPhase::Connected) {
        failed(now, WifiFault::LinkLost);
    } else if (now - changedAt_ >= kConnectTimeoutMs) {
        const bool rejected = state_.driverStatus == WL_CONNECT_FAILED || state_.driverStatus == WL_NO_SSID_AVAIL;
        failed(now, rejected ? WifiFault::Rejected : WifiFault::Timeout);
    }
}

}  // namespace network
}  // namespace nodus
