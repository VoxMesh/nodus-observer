#pragma once

#include "web_access.h"

#include "settings.h"
#include "mesh_settings.h"

#include <esp_http_server.h>
#include <atomic>

namespace nodus {
namespace alpha {

struct PulseMark {
    uint64_t sequence;
    uint64_t atMs;
    uint8_t hash[8];
    uint8_t pathCount, lastHop[3], hopBytes;
    bool tx, forwarded, decoded;
    uint32_t utcSeconds;
    uint8_t type;
    bool hasRssi, hasSnr;
    float rssi, snr;
};

struct PulseHistory {
    static constexpr size_t capacity = 24;
    PulseMark marks[capacity];
    uint64_t count, lastRxMs, lastTxMs;
};

struct WebBrokerStatus {
    uint64_t retryAtMs, lastAckMs, lastFailureMs;
    const char* error;
    int code;
    const char* transport;
    uint8_t directions;
    uint8_t service;
    uint8_t stage, lastFailureStage;
    uint64_t lastPacketAckMs, lastStatusAckMs;
    char region[4];
    bool analyzer;
};

struct CrashSummary {
    char task[16], elf[17];
    uint32_t pc, cause;
};

struct WebStatus {
    const char* version;
    const char* sha;
    const char* bootId;
    const char* wifi;
    const char* mqtt;
    uint64_t uptimeMs;
    uint64_t radioSampleMs;
    uint64_t rx;
    uint64_t tx;
    uint64_t queueDrops;
    uint64_t heapFreeBytes;
    uint64_t heapMinFreeBytes;
    uint64_t radioQueueDepth;
    int resetReason;
    bool radio;
    bool txArmed;
    bool repeater;
    PulseHistory history;
    uint64_t rxErrors, txErrors, observerDrops, handoffDrops;
    uint64_t rxCrcErrors, rxRejected;
    int romResetReason = -1;
    CrashSummary lastCrash{};
    uint64_t customDiscarded, publicDiscarded, customUnknown, publicUnknown, publicAcks;
    uint64_t ntpSyncMs, utcSeconds;
    uint32_t ntpPeer, psramFreeBytes, psramTotalBytes;
    int16_t utcOffsetMinutes, wifiRssi;
    const char* meshcoretel;
    const char* custom;
    bool utcValid;
    const char* calendarSource = nullptr;
    bool noiseKnown;
    int noiseDbm;
    uint32_t otaWritten = 0, otaTotal = 0, otaMinimumRam = UINT32_MAX;
    uint32_t firstOledFrameMs;
    const char* oledState = nullptr;
    int chipTempC;
    uint64_t chipTempSampleMs;
    uint32_t heapLargestBlock = 0;
    uint8_t wifiProfile = 0;
    uint32_t wifiIp = 0;
    int16_t temperatureWarn = 60, temperatureHot = 75, noiseWarn = 0, noiseHot = 0;
    bool noiseThresholds = false;
    char nodeName[32]{};
    char publicKey[65]{};
    char customName[storage::kCustomNameCapacity]{};
    const char* model = nullptr;
    uint64_t savedRevision = 0, appliedRevision = 0;
    bool configKnown = false, profileKnown = false, boostedGain = false;
    uint8_t frontEnd = 0, sf = 0, cr = 0;
    float frequencyMhz = 0, bandwidthKhz = 0;
    int8_t powerDbm = 0;
    bool powerKnown = false;
    bool airKnown = false;
    uint32_t txAirMs = 0, rxAirMs = 0, txBudgetMs = 0, txWindowMs = 0;
    int lastRxDriverCode = 0;
    uint64_t lastRxErrorMs = 0;
    WebBrokerStatus publicBroker{}, customBroker{};
    AccessMode accessMode = AccessMode::Unavailable;
    bool ownerSession{};
    char nodeLanguage[3]{};
};

struct SettingsView {
    PublicSettings values;
    const char* bootId;
    const char* applyState;
    char lastWriteId[33];
    const char* wifiChangeState;
    char wifiChangeId[33];
    char mqttCaFingerprint[65]{};
};

struct WebChangeResult {
    storage::Status status;
    bool unauthorized;
};

// Callbacks run on the HTTPS task. The application supplies bounded access to
// its state and serializes settings operations with the storage owner.
class WebOwner {
public:
    virtual ~WebOwner() = default;
    virtual bool httpsReady() const { return true; }
    virtual void webActivity() {}
    virtual bool accepts(const char* authorization, size_t length) = 0;
    virtual AccessResult updateTime(const char*, size_t, const char*, uint64_t, char (&)[33]) {
        return AccessResult::Unavailable;
    }
    virtual AccessResult access(AccessAction, const char*, const char*, size_t, AccessReply&) {
        return AccessResult::Unavailable;
    }
    virtual bool status(WebStatus& out, const char* auth, size_t length) = 0;
    virtual storage::Status settings(SettingsView& out) = 0;
    virtual WebChangeResult mesh(const MeshRequest&, MeshView&, const char*, size_t) {
        return {storage::Status::Unavailable, false};
    }
    virtual WebChangeResult saveCustomCa(const char*, const char*, const char*, const char*, size_t, char (&)[65]) {
        return {storage::Status::Unavailable, false};
    }
    virtual WebChangeResult change(const SettingsDraft& draft, uint64_t revision, bool save,
                                  SettingsView& out, const char* authorization, size_t length) = 0;
};

struct ServerIdentity {
    const uint8_t* certificate;
    size_t certificateBytes;
    const uint8_t* privateKey;
    size_t privateKeyBytes;
};

bool parseSettingsDraft(const char* json, size_t length, SettingsDraft& draft, uint64_t& revision);
bool parseWifiRecoveryDraft(const char* json, size_t length, WifiRecoveryDraft& draft, uint64_t& revision);

struct HttpsWriteEvent {
    uint64_t startedMs = 0;
    uint32_t sequence = 0, bodyBytes = 0, acceptedBytes = 0, bodyAcceptedBytes = 0;
    uint32_t readWaits = 0, writeWaits = 0, durationMs = 0, lastBodyProgressMs = 0;
    int tlsResult = 0, waitResult = 0, httpResult = 0;
    bool bodyStarted = false;
};

class HttpsSettings {
public:
    explicit HttpsSettings(WebOwner& owner) : owner_(owner) {}
    // Set while stopped. The certificate and key buffers live through every start.
    bool setIdentity(const ServerIdentity& identity);
    const char* localName() const;
    bool start(const char* authority);
    bool stop();
    // Only the HTTPD task sends replies and reads the last transport event.
    esp_err_t sendResponse(httpd_req_t* request, const char* body, size_t length);
    const HttpsWriteEvent& lastWriteEvent() const { return lastWrite_; }
    // UINT32_MAX until the HTTP task has handled a status request.
    uint32_t httpdStackLowWaterBytes() const {
        return httpdStackLowWaterBytes_.load(std::memory_order_relaxed);
    }

    HttpsSettings(const HttpsSettings&) = delete;
    HttpsSettings& operator=(const HttpsSettings&) = delete;

private:
    static int sendTls(httpd_handle_t server, int socket, const char* data, size_t length, int flags);
    int responseSocket_ = -1;
    const char* responseBody_ = nullptr;
    int64_t responseStartedUs_ = 0;
    HttpsWriteEvent write_{}, lastWrite_{};
    static constexpr size_t kDnsAuthorityCount = 4;
    static constexpr size_t kDnsAuthorityBytes = 254;

    static esp_err_t dispatch(httpd_req_t* request);
    esp_err_t handle(httpd_req_t* request);
    void loadDnsAuthorities(const ServerIdentity& identity);
    bool acceptsAuthority(const char* host) const;

    WebOwner& owner_;
    ServerIdentity identity_{};
    std::atomic<uint32_t> httpdStackLowWaterBytes_{UINT32_MAX};
    httpd_handle_t server_ = nullptr;
    int stopQueued_ = 0;
    bool unsafeStartFailed_ = false;
#ifdef ESP_PLATFORM
    bool mdnsStarted_ = false;
#endif
    char authority_[80]{};
    char dnsAuthorities_[kDnsAuthorityCount][kDnsAuthorityBytes]{};
};

} // namespace alpha
} // namespace nodus
