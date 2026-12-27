#include "alpha.h"
#include "first_access.h"

#include "https_settings.h"
#include "thermal_probe.h"
#include "manual_ota.h"
#if NODUS_ALPHA_OLED
#include "oled_pages.h"
#endif
#include "../network/broker_presets.h"
#include "../network/mqtt_uplink.h"
#include "../network/meshcoretel_frames.h"
#include "../network/observer_mqtt.h"
#include "../network/wifi_station.h"
#include "../network/utf8.h"
#include "../storage/esp_partition_flash.h"

#include <Arduino.h>
#include <Identity.h>
#include <SHA256.h>
#include <SPIFFS.h>
#include <WiFi.h>
#include <helpers/CommonCLI.h>
#include <esp_heap_caps.h>
#include <esp_mac.h>
#include <esp_system.h>
#include <esp_timer.h>
#ifdef ESP_PLATFORM
#include <esp_core_dump.h>
#include <nvs.h>
#include <esp_rom_sys.h>
#include <esp_rom_crc.h>
#include <esp_attr.h>
#include <soc/esp32s3/rtc.h>
#include <esp_sntp.h>
#include "ntp_dns.h"
#include <soc/esp32s3/spiram.h>
#include <lwip/apps/sntp.h>
#include <lwip/ip.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/platform.h>
#endif
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <sys/time.h>

#include <atomic>
#include <limits>
#include <memory>
#include <new>
#include <string.h>

#if defined(NODUS_ALPHA) && NODUS_ALPHA
#ifdef NODUS_ALPHA_SHA
#error "The alpha build ID must come from the staged build_info.h"
#endif
#include "build_info.h"
#endif
#ifndef NODUS_ALPHA_SHA
#error "Missing Nodus alpha build ID"
#endif

namespace nodus {
namespace alpha {

// Both Runtime interfaces use the same symbol audited in the linked image.
extern const char kBuildId[] = NODUS_ALPHA_SHA;

namespace {

using namespace storage;
using network::MqttMessageKind;
using network::MqttPhase;
using network::MqttRejection;
using network::WifiPhase;

constexpr char kVersion[] = "0.1.0-alpha.10.pc.3+mc.1.19.0";
static_assert(sizeof(kVersion) <= 32, "Application descriptor version overflow");
static_assert(sizeof(kBuildId) <= 87, "USB build identifier overflow");
constexpr size_t kHandoffSlots = 16;
std::atomic<uint32_t> firstOledFrameMs{0};
enum class PanelState : uint8_t { Unknown, NotDetected, Fault, On, Off };
std::atomic<PanelState> panelState{PanelState::Unknown};

#if defined(ESP_PLATFORM) && NODUS_ALPHA_OLED
void reconcilePanelHistory() {
    // At this point the existing boot probe has finished. Remember a successful
    // display once so a damaged/disconnected known panel can be distinguished.
    const auto current = panelState.load();
    nvs_handle_t handle;
    const bool present = current == PanelState::On || current == PanelState::Off;
    if (nvs_open("nodus-hw", present ? NVS_READWRITE : NVS_READONLY, &handle) != ESP_OK) return;
    uint8_t seen = 0;
    const auto result = nvs_get_u8(handle, "oled-seen", &seen);
    if (result == ESP_OK && seen && !present) panelState.store(PanelState::Fault);
    else if (present && result == ESP_ERR_NVS_NOT_FOUND && nvs_set_u8(handle, "oled-seen", 1) == ESP_OK) nvs_commit(handle);
    nvs_close(handle);
}
#endif
constexpr uint32_t kInternalHeapCaps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
constexpr uint64_t kTimeWindowMs = 24 * 60 * 60 * 1000;
constexpr uint64_t kEarliestUtc = 1767225600; // 1 January 2026.
constexpr uint64_t kSystemUtcLimit = static_cast<uint64_t>(std::numeric_limits<time_t>::max());
constexpr uint64_t kCalendarUtcLimit = 4102444799; // End of 2099.
constexpr uint64_t kLatestUtc = kSystemUtcLimit < kCalendarUtcLimit ? kSystemUtcLimit : kCalendarUtcLimit;
constexpr uint64_t kWebStartRetryMs = 1000;
constexpr uint64_t kNetworkStateAgeMs = 1000;
constexpr uint64_t kTimeRequestTimeoutMs = 3000;

#ifdef ESP_PLATFORM
// Warm-reset calendar evidence only. OTA establishes its own signed time bound.
struct CalendarEvidence {
    uint64_t utcMs, rtcUs;
    uint32_t magic, checksum;
};
RTC_NOINIT_ATTR CalendarEvidence retainedCalendar;
constexpr uint32_t kCalendarMagic = 0x4e434131;

uint32_t calendarChecksum(const CalendarEvidence& evidence) {
    return esp_rom_crc32_le(UINT32_MAX, reinterpret_cast<const uint8_t*>(&evidence),
                            offsetof(CalendarEvidence, checksum));
}

void rememberCalendar(uint64_t utcMs, uint64_t rtcUs) {
    CalendarEvidence next{utcMs, rtcUs, kCalendarMagic, 0};
    next.checksum = calendarChecksum(next);
    retainedCalendar = next;
}
#endif

// Network-task copies of radio observations and their wire representation.
// Credentials, task stacks and the radio handoff stay internal.
struct DeliveryBuffers {
    mqtt::RawQueue raw;
    mqtt::PacketQueue packets;
    mqtt::PacketQueue meshcoretel;
    mqtt::RawQueue primaryRaw;
    mqtt::RawMessage wire{};
};

struct DeliveryBuffersFree {
    void operator()(DeliveryBuffers* buffers) const {
        buffers->~DeliveryBuffers();
        heap_caps_free(buffers);
    }
};

struct RadioState {
    bool active;
    bool txArmed;
    bool repeater;
    uint64_t sampleMs;
    uint64_t revision;
    uint64_t rx;
    uint64_t tx;
    uint64_t dropped;
    uint64_t observerDrops, rxErrors, rxCrcErrors, rxRejected, txErrors;
    uint64_t lastRxErrorMs;
    int lastRxDriverCode;
    char name[32];
    uint8_t frontEnd;
    bool boostedGain;
    bool telemetryKnown;
    mqtt::RadioTelemetry telemetry;
    bool noiseKnown;
    int noiseDbm;
#if NODUS_ALPHA_OLED
    bool rssiKnown;
    bool snrKnown;
    float rssiDbm;
    float snrDb;
#endif
};

struct RadioSettings {
    bool repeater;
    uint64_t revision;
    bool txAllowed;
    storage::RadioFrontEnd frontEnd;
};

struct NetworkState {
    uint64_t sampleMs;
    uint32_t ipv4;
    unsigned raw;
    unsigned packets;
    WifiPhase wifi;
    MqttPhase mqtt;
    uint64_t mqttAttempts;
    uint64_t mqttRejectedAttempt;
    MqttRejection mqttRejection;
    MqttPhase meshcoretel, custom;
    uint64_t customDiscarded, publicDiscarded, customUnknown, publicUnknown, publicAcks;
    int16_t rssi;
#if NODUS_ALPHA_OLED
    bool mqttPending;
    bool mqttInFlight;
    OledStorageState storage;
#endif
    WebBrokerStatus publicBroker, customBroker;
    uint8_t wifiProfile;
};

enum class TimeResult : uint8_t { Pending, Applied, Failed };
enum class ConsoleFrameWrite : uint8_t { Full, Zero, Short, FormatRejected, Count };

struct TimeRequest {
    uint64_t seconds;
    uint64_t deadlineMs;
    TimeResult result;
};

void wipe(void* memory, size_t size) {
    auto* bytes = static_cast<volatile uint8_t*>(memory);
    for (size_t i = 0; i < size; ++i) bytes[i] = 0;
}

static_assert(PUB_KEY_SIZE == 32 && SHA256::HASH_SIZE == 32, "USB identity and MeshCore keys use 32-byte hex input");
void hexText(const uint8_t* bytes, char (&out)[65], bool lowercase = false) {
    const char* hex = lowercase ? "0123456789abcdef" : "0123456789ABCDEF";
    for (size_t i = 0; i < (sizeof(out) - 1) / 2; ++i) {
        out[2 * i] = hex[bytes[i] >> 4];
        out[2 * i + 1] = hex[bytes[i] & 15];
    }
    out[sizeof(out) - 1] = '\0';
}

bool matchingIdentity(const mesh::LocalIdentity& identity) {
    static constexpr uint8_t challenge[] = "Nodus alpha identity check";
    uint8_t signature[SIGNATURE_SIZE];
    identity.sign(signature, challenge, sizeof(challenge) - 1);
    return identity.verify(signature, challenge, sizeof(challenge) - 1);
}

uint64_t nowMs() { return static_cast<uint64_t>(esp_timer_get_time()) / 1000; }

uint64_t parseUtcSeconds(const char* text) {
    uint64_t seconds = 0;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9' || seconds > (kLatestUtc - (*text - '0')) / 10) return 0;
        seconds = seconds * 10 + (*text - '0');
    }
    return seconds >= kEarliestUtc ? seconds : 0;
}

const char* wifiLabel(WifiPhase phase) {
    switch (phase) {
        case WifiPhase::Disabled: return "disabled";
        case WifiPhase::Scheduled: return "scheduled";
        case WifiPhase::Connecting: return "connecting";
        case WifiPhase::Connected: return "connected";
        default: return "waiting";
    }
}

const char* mqttLabel(MqttPhase phase) {
    switch (phase) {
        case MqttPhase::Disabled: return "disabled";
        case MqttPhase::Blocked: return "waiting";
        case MqttPhase::Connecting: return "connecting";
        case MqttPhase::Connected: return "connected";
        default: return "backoff";
    }
}

const char* mqttRejectionLabel(MqttRejection rejection) {
    switch (rejection) {
        case MqttRejection::None: return "none";
        case MqttRejection::Transport: return "transport";
        case MqttRejection::Certificate: return "certificate";
        case MqttRejection::UntrustedChain: return "untrusted-chain";
        case MqttRejection::PeerName: return "peer-name";
        case MqttRejection::ChainAndName: return "chain-and-name";
        case MqttRejection::BrokerAuthorization: return "broker-auth";
        case MqttRejection::BrokerRefused: return "broker-refused";
        default: return "unknown";
    }
}

WebBrokerStatus brokerStatus(const network::MqttSnapshot& snapshot, const char* transport, uint8_t directions, bool configFault, storage::BrokerService service) {
    const char* error = mqttRejectionLabel(snapshot.lastFailureReason);
    if (configFault) error = "configuration";
    else if (snapshot.lastFailureReason == MqttRejection::None && snapshot.lastFault != network::MqttFault::None) {
        switch (snapshot.lastFault) {
            case network::MqttFault::Timeout: error = "timeout"; break;
            case network::MqttFault::LinkLost: error = "link-lost"; break;
            case network::MqttFault::Outbox: case network::MqttFault::Enqueue: error = "outbox"; break;
            default: error = "driver"; break;
        }
    }
    return {snapshot.retryAtMs, snapshot.lastAckMs, snapshot.lastFailureMs, error, snapshot.lastFailureCode,
            transport, directions, static_cast<uint8_t>(service), static_cast<uint8_t>(snapshot.stage),
            static_cast<uint8_t>(snapshot.lastFailureStage), snapshot.lastPacketAckMs, snapshot.lastStatusAckMs, {}, true};
}

template <size_t Capacity>
size_t readPem(const char* path, char (&data)[Capacity]) {
    File file = SPIFFS.open(path, FILE_READ);
    if (!file || file.size() == 0 || file.size() >= Capacity) return 0;
    const size_t length = file.size();
    if (file.read(reinterpret_cast<uint8_t*>(data), length) != length
        || memchr(data, '\0', length)) {
        wipe(data, sizeof(data));
        return 0;
    }
    data[length] = '\0';
    return length + 1;
}

class Lock {
public:
    explicit Lock(SemaphoreHandle_t mutex, TickType_t wait = pdMS_TO_TICKS(250))
        : mutex_(mutex), locked_(mutex && xSemaphoreTake(mutex, wait) == pdTRUE) {}
    ~Lock() { if (locked_) xSemaphoreGive(mutex_); }
    explicit operator bool() const { return locked_; }

private:
    SemaphoreHandle_t mutex_;
    bool locked_;
};

class Runtime : public WebOwner {
public:
    Runtime()
        : store_(identity_, config_, policy_, trust_, deviceId(), storage::kNamedReceiverSchema, 1),
          settings_(store_), https_(*this) {}

    bool start(Stream& console, mesh::LocalIdentity& identity, bool fsMounted);
    void radio(NodePrefs& prefs, bool active, TxGate txGate, DiscardQueuedForwards discardForwards,
               const RadioHardware& hardware = {}, MeshAccess meshAccess = nullptr);
    void webActivity() override { lastWebActivityMs_.store(static_cast<uint32_t>(nowMs())); }
    bool accepts(const char* authorization, size_t length) override;
    AccessResult updateTime(const char* auth, size_t length, const char* challenge, uint64_t utc,
                            char (&issued)[33]) override;
    AccessResult access(AccessAction action, const char* password, const char* auth, size_t length, AccessReply& reply) override;
    bool authorizedLocked(const char* auth, size_t length, uint64_t now) const;
    bool storeCredentialLocked(const WebCredential& credential);
    bool credentialMatchesLocked() const;
    bool firstWifiAllowedLocked(uint64_t revision) const;
    bool canSetWebPasswordLocked() const;
    bool usbWeb(const char* frame, const char* binding, char* reply, size_t capacity);
    bool status(WebStatus& status, const char* auth = "", size_t length = 0) override;
    WebChangeResult mesh(const MeshRequest& request, MeshView& out, const char* auth, size_t length) override;
    void serviceMesh(bool active, MeshAccess access);
    Status usbName(const char* command, bool echo);
    uint64_t radioRevision() const { return radioRevision_; } // mesh task only
    bool persistRepeat(uint64_t revision, bool requested) {
        // Console task owns the blocking write. The access slot excludes
        // simultaneous edits throughout the two-phase native save.
        const Lock lock(mutex_);
        if (!lock || !bound_ || !accessAvailable() || !access::configured() ||
            !configKnown_ || revision != savedRevision_) return false;
        bool changed = false;
        const Status status = settings_.setRepeat(revision, requested, changed);
        if (changed || status == Status::IoError) {
            lastWriteRevision_ = 0;
            lastWriteId_[0] = 0;
            if (changed) savedRevision_ = revision + 1;
            reload_.store(true);
        }
        return status == Status::Ok;
    }
    bool upgradeName(NodePrefs& active, bool (*adopt)(NodePrefs&,const char*)) {
        const Lock lock(mutex_);
        if (!lock || !bound_ || !settings_.migrateName(active,adopt)) {
            console_->println("ERR legacy name unresolved; check Config and MeshCore prefs");
            return false;
        }
        return true;
    }
    bool accessAvailable() const {
#if NODUS_ALPHA_OLED
        if (sleepState() != OledSleepState::Idle) return false;
#endif
        return !wifiTrialActive_.load() && !restartPending_.load() && !reload_.load() && !ota::operationActive();
    }
    bool otaDevice(ota::Device& out);
    bool otaTrust(const storage::Trust& floors, uint64_t revision);
    Status settings(SettingsView& out) override;
    WebChangeResult saveCustomCa(const char* pem, const char* boot, const char* expected,
                                 const char* auth, size_t length, char (&digest)[65]) override;
    void readCustomCa();
    WebChangeResult change(const SettingsDraft& draft, uint64_t revision, bool save,
                           SettingsView& out, const char* authorization, size_t length) override;
    bool utcSecondsAt(uint64_t at, time_t& out) const;
    float cachedTemperature() const {
        const auto observation = temperature_.snapshot(nowMs());
        return observation.known ? static_cast<float>(observation.celsius) : std::numeric_limits<float>::quiet_NaN();
    }
#if NODUS_ALPHA_OLED
    void readOled(OledSnapshot& out) const;
    uint32_t oledPreferences() const { return oledPrefs_.load(); }
    void queueContrast(uint8_t previous, uint8_t step) { pendingContrast_.store(16 | (previous << 2) | step); }
    void requestSleep();
    void expireSleep();
    OledSleepState sleepState() const { return sleep_.load(); }
#endif

private:
    static DeviceId deviceId() {
        DeviceId id{};
        if (esp_efuse_mac_get_default(id.bytes) != ESP_OK) return {};
        return id;
    }
    static void entry(void* self) { static_cast<Runtime*>(self)->run(); }
    static void consoleEntry(void* self) { static_cast<Runtime*>(self)->runConsole(); }
    void run();
    void runConsole();
    void sampleNetwork();
    void updateSntp(bool connected);
    static void ntpReply(timeval* value);
    bool readNetwork(NetworkState& state) const;
    bool reload();
    bool configureWifi(const NetworkConfig& config);
    void serviceWifiTrial();
    Status change(const SettingsDraft& draft, uint64_t revision, bool save, SettingsView& out);
    Status changeLocked(const SettingsDraft& draft, uint64_t revision, bool save, SettingsView& out);
    Status recoverWifi(const WifiRecoveryDraft& draft, uint64_t revision);
    Status finishConfigWrite(Status result, uint64_t revision, const char* writeId);
    Status readSettings(SettingsView& out);
    void collectMqttCompletion();
    bool stopMqtt();
    void prepareDelivery();
    uint64_t queueLosses() const;
    void drainEvents();
    void recordEvent(const Event& event);
    struct Route {
        Runtime* owner = nullptr;
        storage::BrokerService service = storage::BrokerService::Custom;
        uint8_t digest[SHA256::HASH_SIZE]{};
        bool known = false, preferPacket = true, status = false;
        uint8_t events = 0;
        char region[4]{}, audience[storage::kAudienceCapacity]{};
        uint64_t presence = 0, lastStatusMs = 0;
    };
    void publishMeshCoreTel() { publishSlot(0); }
    void publish() { publishSlot(1); }
    void publishSlot(size_t slot);
    void clearRoute(size_t slot);
    bool configureRoute(size_t slot, const NetworkConfig& config, bool& retry);
    static bool issueLogin(void* context, network::MqttIdentityLogin& login);
    static bool mqttRouteAllowed(void* owner);
    bool timestamp(uint64_t at, mqtt::UtcTimestamp& out) const;
    void pollConsole();
    void command(char* line);
    void writeConsoleStatus();
    void writeConsoleResources();
    void writeConsoleMemory();
    void writeConsoleMqttStatus();
    void writeConsolePublicIdentity();
    void writeConsoleWebIdentity(bool address = false);
    ConsoleFrameWrite writeConsoleFrame(const char (&reply)[kUsbStatusBufferBytes], int length);
#if NODUS_ALPHA_USB_TX_DIAG
    void writeConsoleUsbTx();
#endif
    Status importIdentity(const char* expectedPublicKey);
    bool queueTime(const char* text);
    void applyTime();
    bool waitingForUtcClose_ = false;
    void reportTime();
    void requestHttps();
    void serve(uint64_t now);
    bool httpsReady() const override;
    static void webEntry(void* self);
#if NODUS_ALPHA_OLED
    void stopForSleep();
    void saveContrast();
    std::atomic<uint32_t> oledPrefs_{0};
    std::atomic<uint8_t> pendingContrast_{0};
    std::atomic<OledSleepState> sleep_{OledSleepState::Idle};
    bool networkTaskStarted_ = false;
    bool webTaskStarted_ = false;
    bool networkSleepOk_ = false;
    bool sleepWifiClosed_ = false;
    std::atomic<bool> networkStoppedForSleep_{false};
    std::atomic<bool> webStoppedForSleep_{false};
    bool rssiKnown_ = false, snrKnown_ = false;
    float rssiDbm_ = 0, snrDb_ = 0;
    OledStorageState storageDisplay_ = OledStorageState::Unknown;
#endif

    EspPartitionFlash identity_, config_, policy_, trust_;
    Storage store_;
    SettingsOwner settings_;
    HttpsSettings https_;
    EditGate gate_, webSession_;
    EditGate timeSession_;
    char timeChallenge_[33]{};
    uint64_t timeDeadlineMs_ = 0;
    WebCredential credential_;
    char nodeLanguage_[3]{};
    uint32_t credentialGeneration_ = 0;
    char webReceipt_[33]{}; // Valid only until the next credential change or reboot.
    struct WebGrant {
        char nonce[33]{}, binding[288]{};
        uint32_t generation = 0;
        uint64_t expires = 0;
    } webGrant_; // Console task only.
    uint64_t nextLoginMs_ = 0;
    unsigned failedLogins_ = 0;
    McuTemperatureProbe temperature_;
    enum class MeshState : uint8_t { Idle, Queued, Working, Done };
    std::atomic<MeshState> meshState_{MeshState::Idle};
    std::atomic_flag meshCaller_ = ATOMIC_FLAG_INIT;
    std::atomic<bool> restartPending_{false};
    uint64_t restartAtMs_ = 0; // Only the radio owner arms or consumes the restart.
    MeshRequest meshRequest_{};
    MeshView meshView_{};
    WebChangeResult meshResult_{};
    char meshAuthorization_[72]{};
    struct WifiTrial {
        NetworkConfig candidate{};
        uint64_t revision = 0, queuedAt = 0;
        char authorization[72]{};
        WifiChange change = WifiChange::None;
        bool started = false;
        ~WifiTrial() { wipe(this, sizeof(*this)); }
    };
    std::unique_ptr<WifiTrial> wifiTrial_;
    std::atomic<bool> wifiTrialActive_{false};
    char wifiChangeId_[33]{};
    bool wifiTrialFailed_ = false;
    network::WifiStation wifi_;
    network::MqttUplink mqtt_{nowMs}, publicMqtt_{nowMs};
    uint64_t publicDiscarded_ = 0, customUnknown_ = 0, publicUnknown_ = 0;
    Route routes_[2]{};
    const mesh::LocalIdentity* signingIdentity_ = nullptr;
    bool customConfigFault_ = false, publicConfigFault_ = false;
    PulseHistory history_{};
    mutable portMUX_TYPE historyLock_ = portMUX_INITIALIZER_UNLOCKED;
    std::unique_ptr<DeliveryBuffers, DeliveryBuffersFree> delivery_;
    bool deliveryExternal_ = false;
    Stream* console_ = nullptr;
#if NODUS_ALPHA_USB_TX_DIAG
    // Per-boot counters owned by the console task. A driver return is not a host receipt.
    uint32_t statusFrameWrites_[static_cast<size_t>(ConsoleFrameWrite::Count)]{};
#endif
    StaticSemaphore_t mutexBuffer_{};
    SemaphoreHandle_t mutex_ = nullptr;
    StaticQueue_t eventQueueBuffer_{}, radioStateBuffer_{}, radioSettingsBuffer_{}, networkStateBuffer_{};
    alignas(Event) uint8_t eventSlots_[kHandoffSlots * sizeof(Event)]{};
    alignas(RadioState) uint8_t radioStateSlot_[sizeof(RadioState)]{};
    alignas(RadioSettings) uint8_t radioSettingsSlot_[sizeof(RadioSettings)]{};
    alignas(NetworkState) uint8_t networkStateSlot_[sizeof(NetworkState)]{};
    QueueHandle_t events_ = nullptr, radioState_ = nullptr, radioSettings_ = nullptr, networkState_ = nullptr;
    std::atomic<bool> reload_{true};
    std::atomic<TxRequest> txRequest_{TxRequest::None};
    std::atomic<bool> networkStartFailed_{false};
    std::atomic<bool> webStartFailed_{false};
    std::atomic<uint32_t> deliveryDrops_{0};
    uint64_t ingressDrops_ = 0;
    uint64_t radioRevision_ = 0;
    uint64_t lastRxErrorMs_ = 0;
    int lastRxDriverCode_ = 0;
    uint64_t savedRevision_ = 0; // Storage owner, protected by mutex_.
    bool configKnown_ = false;
    char savedCustomName_[storage::kCustomNameCapacity]{};
    uint64_t networkRevision_ = 0;
    std::atomic<uint32_t> netStackMin_{UINT32_MAX};
    uint32_t mqttRouteIp_ = 0; // Last IPv4 sampled by the network owner.
    uint64_t lastWriteRevision_ = 0;
    char lastWriteId_[33]{};
    bool repeaterRequested_ = false;
    bool savedTxAllowed_ = false;
    bool manuallyLocked_ = false;
    storage::RadioFrontEnd selectedFrontEnd_ = storage::RadioFrontEnd::Unselected;
    std::atomic<uint8_t> advertRequest_{0};
    TimeRequest timeRequest_{}; // One USB request, shared under mutex_.
    mutable portMUX_TYPE utcLock_ = portMUX_INITIALIZER_UNLOCKED;
    uint64_t utcAtAnchorMs_ = 0;
    uint64_t anchorMs_ = 0;
    uint64_t calendarWindowMs_ = kTimeWindowMs;
    const char* calendarSource_ = "unknown";
    void restoreCalendar();
    uint64_t exportAfterMs_ = 0, primaryExportAfterMs_ = 0;
    storage::DestinationSettings destinations_ = storage::defaultDestinations();
    storage::OperatingConfig operation_ = storage::defaultOperation(); // Network owner.
    uint32_t timePeers_[2]{};
    uint32_t timeRoute_[4]{};
    uint64_t timeRouteCheck_ = 0;
    storage::ProfileSettings profiles_ = storage::defaultProfiles();
    uint32_t ntpPeer_ = 0; // Protected with the UTC anchor.
    uint64_t ntpSyncMs_ = 0;
    std::atomic<int16_t> utcOffsetMinutes_{0};
    char bootId_[17]{};
    char publicKey_[65]{};
    char publicIdentitySha256_[2 * SHA256::HASH_SIZE + 1]{};
    char mqttCa_[network::kMqttCaCapacity]{};
    char mqttCaFingerprint_[65]{};
    bool mqttCaChanged_ = true; // Protected by mutex_; only the network task mutates mqttCa_.
    char webCert_[4096]{};
    char webLeafSha_[65]{}; // Only the USB console reads or fills this cache.
    char webKey_[4096]{};
    std::atomic<uint32_t> requestedWebIp_{0}, lastWebActivityMs_{0};
    std::atomic<bool> wakeWeb_{false};
    bool webIdleExpired_ = false; // Network owner latches expiry across the millisecond counter wrap.
    std::atomic<uint32_t> webRouteSequence_{0};
    std::atomic<uint32_t> servingWebSequence_{0};
    char webAddress_[16]{};
    uint64_t webRetryAtMs_ = 0;
    char line_[kUsbCommandBufferBytes]{};
    std::atomic<size_t> webCertLength_{0}; // Publishes immutable PEM bytes to the USB console.
    size_t webKeyLength_ = 0, lineLength_ = 0;
    uint64_t firstByte_ = 0, lastByte_ = 0;
    bool discardLine_ = false;
    bool bound_ = false;
    bool fsMounted_ = false;
};

Runtime& runtime() {
    static Runtime singleton;
    return singleton;
}

void Runtime::prepareDelivery() {
    if (delivery_) return;
    void* memory = heap_caps_malloc(sizeof(DeliveryBuffers), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    deliveryExternal_ = memory != nullptr;
    if (!memory) memory = heap_caps_malloc(sizeof(DeliveryBuffers), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (memory) delivery_.reset(new (memory) DeliveryBuffers);
}

#ifdef ESP_PLATFORM
// Only TLS record-sized allocations go to PSRAM. All small crypto contexts
// and the SDK's DMA allocations retain their normal memory capabilities.
void* tlsMemory(size_t count, size_t size) {
    if (count == 1 && size >= 16384 && size <= 18432) {
        if (void* data = heap_caps_calloc(count, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)) return data;
    }
    return heap_caps_calloc(count, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

CrashSummary lastCrash{};
void readLastCrash() {
    esp_core_dump_summary_t summary{};
    if (esp_core_dump_image_check() != ESP_OK || esp_core_dump_get_summary(&summary) != ESP_OK) return;
    // Export only named task metadata and code addresses from the SDK summary.
    const auto length = strnlen(summary.exc_task, sizeof(summary.exc_task));
    if (!length || length >= sizeof(summary.exc_task) ||
        strspn(summary.exc_task, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != length) return;
    memcpy(lastCrash.task, summary.exc_task, length);
    snprintf(lastCrash.elf, sizeof(lastCrash.elf), "%.*s", int(sizeof(lastCrash.elf) - 1), summary.app_elf_sha256);
    lastCrash.pc = summary.exc_pc;
    lastCrash.cause = summary.ex_info.exc_cause;
}
#endif

bool Runtime::start(Stream& console, mesh::LocalIdentity& identity, bool fsMounted) {
#ifdef ESP_PLATFORM
    mbedtls_platform_set_calloc_free(tlsMemory, heap_caps_free);
    readLastCrash();
#endif
    console_ = &console;
    fsMounted_ = fsMounted;
    publicIdentitySha256_[0] = '\0';
    bound_ = identity_.bind(PartitionArea::Identity, {{"nd_id_a", 0x40}, {"nd_id_b", 0x40}})
        && config_.bind(PartitionArea::Config, {{"nd_cfg_a", 0x41}, {"nd_cfg_b", 0x41}})
        && policy_.bind(PartitionArea::Policy, {{"nd_pol_a", 0x42}, {"nd_pol_b", 0x42}})
        && trust_.bind(PartitionArea::Trust, {{"nd_tr_a", 0x43}, {"nd_tr_b", 0x43}});
    size_t length = 0;
    uint8_t material[PRV_KEY_SIZE + PUB_KEY_SIZE]{};
    bool haveIdentity = false;
    if (bound_ && store_.readIdentity(material, sizeof(material), length) == Status::Ok
        && length == sizeof(material) && mesh::LocalIdentity::validatePrivateKey(material)) {
        identity.readFrom(material, length);
        haveIdentity = matchingIdentity(identity);
        if (haveIdentity) {
            signingIdentity_ = &identity;
            hexText(identity.pub_key, publicKey_);
            SHA256 hash;
            hash.update(identity.pub_key, sizeof(identity.pub_key));
            uint8_t digest[SHA256::HASH_SIZE];
            hash.finalize(digest, sizeof(digest));
            hexText(digest, publicIdentitySha256_, true);
        }
    }
    wipe(material, sizeof(material));
    const auto randomHigh = static_cast<unsigned long>(esp_random());
    const auto randomLow = static_cast<unsigned long>(esp_random());
    snprintf(bootId_, sizeof(bootId_), "%08lx%08lx", randomHigh, randomLow);
    if (haveIdentity && fsMounted_) {
        const auto initial = store_.load();
        access::boot(initial.identity == Status::Ok && initial.identityHealth == Health::Normal &&
            initial.config.status == Status::Empty && initial.configHealth != Health::RecoveryRequired &&
            !initial.rollbackConfig && !initial.migrationPending);
    }
    credential_ = WebCredential::load();
    WebCredential::loadLanguage(nodeLanguage_);
    mutex_ = xSemaphoreCreateMutexStatic(&mutexBuffer_);
    events_ = xQueueCreateStatic(kHandoffSlots, sizeof(Event), eventSlots_, &eventQueueBuffer_);
    radioState_ = xQueueCreateStatic(1, sizeof(RadioState), radioStateSlot_, &radioStateBuffer_);
    radioSettings_ = xQueueCreateStatic(1, sizeof(RadioSettings), radioSettingsSlot_, &radioSettingsBuffer_);
    networkState_ = xQueueCreateStatic(1, sizeof(NetworkState), networkStateSlot_, &networkStateBuffer_);
    ota::start(fsMounted_);
    prepareDelivery();
    if (!delivery_) console.println("Nodus alpha: MQTT observation buffers unavailable");
    // USB status and SAVE can nest the command frame, Config decode and flash I/O.
    const bool usbTaskStarted = mutex_ && events_
        && xTaskCreatePinnedToCore(consoleEntry, "nodus_console", 12288, this, 1, nullptr, 0) == pdPASS;
    const bool networkTaskStarted = mutex_ && events_ && radioState_ && radioSettings_ && networkState_
        && xTaskCreatePinnedToCore(entry, "nodus_net", 8192, this, 1, nullptr, 0) == pdPASS;
#if NODUS_ALPHA_OLED
    networkTaskStarted_ = networkTaskStarted;
#endif
    if (!networkTaskStarted) {
        if (usbTaskStarted) networkStartFailed_.store(true);
        else console.println("Nodus alpha: network task unavailable");
    }
    if (!usbTaskStarted) console.println("Nodus alpha: USB console task unavailable");
    return haveIdentity && fsMounted_;
}

void Runtime::radio(NodePrefs& prefs, bool active, TxGate txGate, DiscardQueuedForwards discardForwards,
                    const RadioHardware& hardware, MeshAccess meshAccess) {
    auto txRequest = TxRequest::None;
    RadioSettings update{};
    if (radioSettings_ && xQueueReceive(radioSettings_, &update, 0) == pdTRUE) {
        radioRevision_ = update.revision;
        repeaterRequested_ = update.repeater;
        if (savedTxAllowed_ != update.txAllowed || selectedFrontEnd_ != update.frontEnd) {
            savedTxAllowed_ = update.txAllowed;
            selectedFrontEnd_ = update.frontEnd;
            txRequest = savedTxAllowed_ && !manuallyLocked_ ? TxRequest::Arm : TxRequest::Lock;
        }
    }
    auto pendingTx = txRequest_.load();
    if (pendingTx != TxRequest::None) {
        manuallyLocked_ = pendingTx == TxRequest::Lock;
        txRequest = pendingTx;
    }
    const bool knownFem = hardware.frontEnd == static_cast<uint8_t>(storage::RadioFrontEnd::Gc1109)
        || hardware.frontEnd == static_cast<uint8_t>(storage::RadioFrontEnd::Kct8103l);
    if (!access::configured() || !active || !savedTxAllowed_ || !knownFem || static_cast<uint8_t>(selectedFrontEnd_) != hardware.frontEnd)
        txRequest = TxRequest::Lock;
    else if (txRequest == TxRequest::Arm && (!hardware.prepareTx || !hardware.prepareTx()))
        txRequest = TxRequest::Lock;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) txRequest = TxRequest::Lock;
#endif
    const bool armed = txGate(active && !restartPending_.load() ? txRequest : TxRequest::Lock);
    if (active && armed && !restartPending_.load() && hardware.notifyOta) hardware.notifyOta();
    const bool wasForwarding = !prefs.disable_fwd;
    prefs.disable_fwd = !active || !armed || !repeaterRequested_;
    if (wasForwarding && prefs.disable_fwd) discardForwards();
    serviceMesh(active, meshAccess);
    const auto advert = advertRequest_.exchange(0);
    if (armed && active && advert && hardware.advertise) hardware.advertise(advert == 2);
    Event event{};
    for (size_t budget = 0; budget < 4 && observer.tryPop(event); ++budget) {
        if (event.meta.kind == Kind::RxDriverError && (event.meta.valid_fields & HasDriverStatus)) {
            lastRxDriverCode_ = event.meta.driver_status;
            lastRxErrorMs_ = event.meta.monotonic_ms;
        }
#if NODUS_ALPHA_OLED
        if (event.meta.kind == Kind::RxRaw) {
            rssiKnown_ = (event.meta.valid_fields & HasRssi) != 0;
            snrKnown_ = (event.meta.valid_fields & HasSnr) != 0;
            rssiDbm_ = event.meta.rssi_dbm;
            snrDb_ = event.meta.snr_db;
        }
#endif
        if ((event.meta.kind == Kind::RxRaw || event.meta.kind == Kind::RxParsed
            || event.meta.kind == Kind::TxComplete)
            && (!events_ || xQueueSend(events_, &event, 0) != pdTRUE)) {
            ++ingressDrops_;
        }
    }
    const auto& counters = observer.counters();
    RadioState state{};
    state.active = active;
    state.txArmed = armed;
    state.repeater = !prefs.disable_fwd;
    state.sampleMs = nowMs();
    state.revision = radioRevision_;
    memcpy(state.name, prefs.node_name, sizeof(state.name) - 1);
    state.frontEnd = hardware.frontEnd;
    state.boostedGain = prefs.rx_boosted_gain;
    state.lastRxDriverCode = lastRxDriverCode_;
    state.lastRxErrorMs = lastRxErrorMs_;
    state.rx = counters.physical_rx;
    state.tx = counters.observed(Kind::TxComplete);
    state.noiseKnown = active && hardware.noiseDbm < 0;
    state.noiseDbm = hardware.noiseDbm;
    state.telemetryKnown = active && hardware.readTelemetry;
    if (state.telemetryKnown) {
        hardware.readTelemetry(state.telemetry);
        state.telemetry.noiseDbm = hardware.noiseDbm;
    }
    state.observerDrops = counters.dropped_full;
    state.dropped = ingressDrops_ + state.observerDrops;
    state.rxErrors = counters.observed(Kind::RxDriverError);
    state.rxCrcErrors = counters.rx_crc_errors;
    state.rxRejected = counters.observed(Kind::RxParseRejected);
    state.txErrors = counters.observed(Kind::TxStartFailed) + counters.observed(Kind::TxTimeout);
#if NODUS_ALPHA_OLED
    state.rssiKnown = rssiKnown_;
    state.snrKnown = snrKnown_;
    state.rssiDbm = rssiDbm_;
    state.snrDb = snrDb_;
#endif
    if (radioState_) xQueueOverwrite(radioState_, &state);
    // A console operation must see either the queued intent or the resulting radio state.
    if (pendingTx != TxRequest::None) txRequest_.compare_exchange_strong(pendingTx, TxRequest::None);
}

bool Runtime::authorizedLocked(const char* auth, size_t length, uint64_t now) const {
    return gate_.authorizes(auth, length, now) || webSession_.authorizes(auth, length, now);
}

// Initial WebUI enrolment is independent of the MeshCore ACL. A reported
// password must match the record read back from NVS, including after a lost reply.
bool Runtime::credentialMatchesLocked() const {
    const auto stored = WebCredential::load();
    return stored.mode != AccessMode::Unavailable && !memcmp(&stored, &credential_, sizeof(stored));
}

bool Runtime::firstWifiAllowedLocked(uint64_t revision) const {
    if (credential_.mode == AccessMode::Password) return credentialMatchesLocked();
    // Existing networks retain their explicit access policy during recovery.
    if (!revision) return false;
    PublicSettings previous{};
    return settings_.read(previous) == Status::Ok && previous.revision == revision && previous.ssid[0];
}

bool Runtime::canSetWebPasswordLocked() const {
    if (!bound_ || restartPending_.load() || wifiTrial_ || !access::configured() ||
        credential_.mode != AccessMode::Setup || !credentialMatchesLocked()) return false;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return false;
#endif
    const auto snapshot = store_.load();
    if (snapshot.identity != Status::Ok || snapshot.identityHealth != Health::Normal ||
        snapshot.configHealth == Health::RecoveryRequired || snapshot.rollbackConfig || snapshot.migrationPending) return false;
    if (snapshot.config.status == Status::Empty) return true;
    PublicSettings previous{};
    return snapshot.config.status == Status::Ok && snapshot.configHealth == Health::Normal &&
        settings_.read(previous) == Status::Ok && !previous.ssid[0];
}

bool Runtime::usbWeb(const char* frame, const char* binding, char* reply, size_t capacity) {
    // Invalid frames consume the one outstanding grant as well.
    const auto deadline = webGrant_.expires;
    webGrant_.expires = 0;
    if (!*binding || !access::configured() || access::busy()) return false;
    const size_t size = strlen(frame);
    if (size == 37 && !strncmp(frame, "@W1? ", 5)) {
        for (size_t i = 5; i < size; ++i) if (!access::hexDigit(frame[i])) return false;
        const Lock lock(mutex_);
        if (!lock || restartPending_.load() || !credentialMatchesLocked()) return false;
        char mode = 'P';
        const char* proof = "-";
        if (credential_.mode == AccessMode::Setup) {
            if (!canSetWebPasswordLocked()) return false;
            uint8_t bytes[16];
            esp_fill_random(bytes, sizeof(bytes));
            if (!access::nonzero(bytes, sizeof(bytes)) || strlen(binding) >= sizeof(webGrant_.binding)) return false;
            ota::toHex(bytes, sizeof(bytes), webGrant_.nonce);
            strcpy(webGrant_.binding, binding);
            webGrant_.generation = credentialGeneration_;
            webGrant_.expires = nowMs() + 30000;
            mode = 'U';
            proof = webGrant_.nonce;
        } else if (credential_.mode == AccessMode::Open) {
            mode = 'O';
        } else if (credential_.mode != AccessMode::Password) {
            return false;
        } else if (webReceipt_[0]) {
            proof = webReceipt_;
        }
        const int n = snprintf(reply, capacity, "@W1 %s %c %s %s", frame + 5, mode, binding, proof);
        if (n > 0 && size_t(n) < capacity) return true;
        webGrant_.expires = 0;
        return false;
    }

    // Three decimal digits count UTF-8 bytes, not hex digits or UTF-16 units.
    if (nowMs() >= deadline || size < 43 || size > 297 || strncmp(frame, "@W1! ", 5) ||
        memcmp(frame + 5, webGrant_.nonce, 32) || frame[37] != ' ' || strcmp(binding, webGrant_.binding)) return false;
    size_t length = 0;
    for (size_t i = 38; i < 41; ++i) {
        if (frame[i] < '0' || frame[i] > '9') return false;
        length = length * 10 + (frame[i] - '0');
    }
    char password[129]{};
    access::Scrub scrub{password, sizeof(password)};
    if (!length || length > 128 || !ota::fromHex(frame + 41, reinterpret_cast<uint8_t*>(password), length) ||
        strlen(password) != length || strpbrk(password, "\r\n") || !validUtf8(password, length)) return false;

    // Derive on the USB task, outside the storage mutex and the mesh task.
    WebCredential next;
    if (!next.setPassword(password, length)) return false;
    const Lock lock(mutex_);
    if (!lock || credentialGeneration_ != webGrant_.generation || nowMs() >= deadline) return false;
    access::Exclusion exclude;
    if (!exclude || !canSetWebPasswordLocked() || !storeCredentialLocked(next) || !credentialMatchesLocked()) return false;
    memcpy(webReceipt_, webGrant_.nonce, sizeof(webReceipt_));
    const int n = snprintf(reply, capacity, "@W1 %s saved", webReceipt_);
    return n > 0 && size_t(n) < capacity;
}

bool Runtime::storeCredentialLocked(const WebCredential& credential) {
    const bool saved = credential.save();
    // An I/O error can leave the outcome unknown. Reload before accepting another login.
    credential_ = saved ? credential : WebCredential::load();
    ++credentialGeneration_;
    webReceipt_[0] = 0;
    gate_.lock();
    webSession_.lock();
    failedLogins_ = 0;
    nextLoginMs_ = 0;
    return saved;
}

AccessResult Runtime::access(AccessAction action, const char* value, const char* auth, size_t length, AccessReply& reply) {
    WebCredential record;
    uint32_t generation;
    {
        const Lock lock(mutex_);
        if (!lock) return AccessResult::Unavailable;
        const auto now = nowMs();
        reply.mode = credential_.mode;
        if (action == AccessAction::Read) return AccessResult::Ok;
#if NODUS_ALPHA_OLED
        if (sleepState() != OledSleepState::Idle) return AccessResult::Unavailable;
#endif
        if (action == AccessAction::Login) {
            if (credential_.mode == AccessMode::Setup) return AccessResult::Denied;
            if (now < nextLoginMs_) return AccessResult::Limited;
            record = credential_;
        } else {
            const bool initialChoice = credential_.mode == AccessMode::Setup &&
                (action == AccessAction::SetPassword || action == AccessAction::Disable);
            if (!initialChoice && !authorizedLocked(auth, length, now)) return AccessResult::Denied;
            if (action == AccessAction::SetLanguage) {
                if (!value || (strcmp(value, "de") && strcmp(value, "en") && strcmp(value, "es")
                    && strcmp(value, "fr") && strcmp(value, "ru"))) return AccessResult::Invalid;
                if (!strcmp(nodeLanguage_, value)) return AccessResult::Ok;
                if (!WebCredential::saveLanguage(value)) return AccessResult::Unavailable;
                memcpy(nodeLanguage_, value, sizeof(nodeLanguage_));
                return AccessResult::Ok;
            }
            if (action == AccessAction::Logout) {
                if (gate_.authorizes(auth, length, now)) gate_.lock();
                else webSession_.lock();
                return AccessResult::Ok;
            }
            if (credential_.mode == AccessMode::Unavailable && !gate_.authorizes(auth, length, now))
                return AccessResult::Denied;
        }
        generation = credentialGeneration_;
    }
    const char* password = value;
    const size_t size = password ? strlen(password) : 0;
    const auto started = nowMs();
    AccessResult result = AccessResult::Ok;
    if (action == AccessAction::Login) result = record.check(password, size);
    else if (action == AccessAction::Disable) record.mode = AccessMode::Open;
    else if (action == AccessAction::SetPassword) {
        if (!size || size > 128) return AccessResult::Invalid;
        if (!record.setPassword(password, size)) return AccessResult::Unavailable;
    } else return AccessResult::Invalid;

    if (action == AccessAction::SetPassword || (action == AccessAction::Login && record.mode == AccessMode::Password))
        reply.credentialMs = static_cast<uint32_t>(nowMs() - started);

    // PBKDF2 runs in the HTTP task without holding the radio/storage mutex.
    const Lock lock(mutex_);
    if (!lock) return AccessResult::Unavailable;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return AccessResult::Unavailable;
#endif
    if (generation != credentialGeneration_) return AccessResult::Denied;
    const auto now = nowMs();
    if (action != AccessAction::Login) {
        // Generation is checked above: a concurrent USB reset or first claim
        // invalidates this decision even if the device has returned to setup.
        if (credential_.mode != AccessMode::Setup && !authorizedLocked(auth, length, now)) return AccessResult::Denied;
        if (!storeCredentialLocked(record)) return AccessResult::Unavailable;
        reply.mode = credential_.mode;
    }
    if (result == AccessResult::Denied) {
        if (failedLogins_ < 7) ++failedLogins_;
        nextLoginMs_ = now + (uint64_t{1000} << (failedLogins_ - 1));
    }
    if (result != AccessResult::Ok) return result;
    failedLogins_ = 0;
    nextLoginMs_ = 0;
    uint8_t bytes[32];
    esp_fill_random(bytes, sizeof(bytes));
    hexText(bytes, reply.token, true);
    wipe(bytes, sizeof(bytes));
    return webSession_.unlock(reply.token, 64, now) ? AccessResult::Ok : AccessResult::Unavailable;
}

bool Runtime::accepts(const char* authorization, size_t length) {
    const Lock lock(mutex_);
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return false;
#endif
    return lock && authorizedLocked(authorization, length, nowMs());
}

AccessResult Runtime::updateTime(const char* auth, size_t length, const char* challenge, uint64_t utc,
                                 char (&issued)[33]) {
    const Lock lock(mutex_);
    if (!lock) return AccessResult::Unavailable;
    const uint64_t now = nowMs();
    // An open WebUI session conveys no authority over TLS and catalog expiry.
    if (!gate_.authorizes(auth, length, now) &&
        !(credential_.mode == AccessMode::Password && webSession_.authorizes(auth, length, now))) {
        return AccessResult::Denied;
    }
    if (!challenge) {
        constexpr size_t prefix = sizeof("Bearer ") - 1;
        if (!timeSession_.unlock(auth + prefix, length - prefix, now)) return AccessResult::Denied;
        uint8_t bytes[16];
        esp_fill_random(bytes, sizeof(bytes));
        ota::toHex(bytes, sizeof(bytes), timeChallenge_);
        memcpy(issued, timeChallenge_, sizeof(issued));
        timeDeadlineMs_ = now + kTimeRequestTimeoutMs;
        return AccessResult::Ok;
    }
    if (now >= timeDeadlineMs_ || !timeSession_.authorizes(auth, length, now) ||
        strcmp(timeChallenge_, challenge)) return AccessResult::Invalid;
    timeSession_.lock();
    timeDeadlineMs_ = 0;
    if (utc < kEarliestUtc || utc > kLatestUtc - 5) return AccessResult::Invalid;
    ota::ownerTime(utc, now);
    return AccessResult::Ok;
}

bool Runtime::status(WebStatus& status, const char* auth, size_t length) {
    RadioState observed{};
    if (!events_ || !radioState_ || xQueuePeek(radioState_, &observed, 0) != pdTRUE) return false;
    NetworkState network{};
    readNetwork(network);
    status = {};
    status.version = kVersion;
    status.sha = kBuildId;
    status.bootId = bootId_;
    status.wifi = wifiLabel(network.wifi);
    status.wifiProfile = network.wifiProfile;
    status.wifiIp = network.ipv4;
    status.mqtt = mqttLabel(network.mqtt);
    status.meshcoretel = mqttLabel(network.meshcoretel);
    status.custom = mqttLabel(network.custom);
    status.uptimeMs = nowMs();
    status.radioSampleMs = observed.sampleMs;
    status.rx = observed.rx;
    status.tx = observed.tx;
    status.queueDrops = observed.dropped + deliveryDrops_.load();
    status.heapFreeBytes = heap_caps_get_free_size(kInternalHeapCaps);
    status.heapMinFreeBytes = heap_caps_get_minimum_free_size(kInternalHeapCaps);
    status.radioQueueDepth = uxQueueMessagesWaiting(events_);
    status.resetReason = static_cast<int>(esp_reset_reason());
#ifdef ESP_PLATFORM
    status.romResetReason = static_cast<int>(esp_rom_get_reset_reason(0));
    status.lastCrash = lastCrash;
#endif
    status.radio = observed.active;
    status.txArmed = observed.txArmed;
    status.repeater = observed.repeater;
    status.rxErrors = observed.rxErrors;
    status.rxCrcErrors = observed.rxCrcErrors;
    status.rxRejected = observed.rxRejected;
    status.txErrors = observed.txErrors;
    status.observerDrops = observed.observerDrops;
    status.handoffDrops = observed.dropped - observed.observerDrops;
    status.customDiscarded = network.customDiscarded;
    status.publicDiscarded = network.publicDiscarded;
    status.customUnknown = network.customUnknown;
    status.publicUnknown = network.publicUnknown;
    status.publicAcks = network.publicAcks;
    status.utcOffsetMinutes = utcOffsetMinutes_.load();
    status.wifiRssi = network.rssi;
    status.noiseKnown = observed.noiseKnown;
    status.noiseDbm = observed.noiseDbm;
    static const char* const panels[] = {"unknown", "not-detected", "fault", "on", "off"};
    ota::transferProgress(status.otaWritten, status.otaTotal, status.otaMinimumRam);
    status.oledState = panels[static_cast<unsigned>(panelState.load())];
    status.firstOledFrameMs = firstOledFrameMs.load();
    portENTER_CRITICAL(&historyLock_);
    status.history = history_;
    portEXIT_CRITICAL(&historyLock_);
    portENTER_CRITICAL(&utcLock_);
    status.calendarSource = calendarSource_;
    status.ntpPeer = ntpPeer_;
    status.ntpSyncMs = ntpSyncMs_;
    portEXIT_CRITICAL(&utcLock_);
    time_t utc;
    status.utcValid = utcSecondsAt(status.uptimeMs, utc);
    if (status.utcValid) status.utcSeconds = utc;
    const auto temperature = temperature_.snapshot(status.uptimeMs);
    status.chipTempC = temperature.celsius;
    status.chipTempSampleMs = temperature.known ? temperature.sampledAtMs : 0;
    status.psramTotalBytes = heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    status.heapLargestBlock = heap_caps_get_largest_free_block(kInternalHeapCaps);
    memcpy(status.nodeName, observed.name, sizeof(status.nodeName));
    memcpy(status.publicKey, publicKey_, sizeof(status.publicKey));
    status.model = observed.telemetry.model;
    status.airKnown = observed.telemetryKnown && observed.telemetry.txWindowMs;
    status.txAirMs = observed.telemetry.txAirMs;
    status.rxAirMs = observed.telemetry.rxAirMs;
    status.txBudgetMs = observed.telemetry.txBudgetMs;
    status.txWindowMs = observed.telemetry.txWindowMs;
    status.profileKnown = observed.telemetryKnown && observed.telemetry.profileKnown;
    status.frequencyMhz = observed.telemetry.frequencyMhz;
    status.bandwidthKhz = observed.telemetry.bandwidthKhz;
    status.powerKnown = observed.telemetryKnown && observed.telemetry.powerKnown;
    status.powerDbm = observed.telemetry.powerDbm;
    status.sf = observed.telemetry.sf;
    status.cr = observed.telemetry.cr;
    status.frontEnd = observed.frontEnd;
    status.publicBroker = network.publicBroker;
    status.customBroker = network.customBroker;
    status.boostedGain = observed.boostedGain;
    status.lastRxErrorMs = observed.lastRxErrorMs;
    status.lastRxDriverCode = observed.lastRxDriverCode;
    {
        const Lock lock(mutex_);
        if (lock) {
            status.accessMode = credential_.mode;
            status.ownerSession = length && authorizedLocked(auth, length, status.uptimeMs);
            memcpy(status.nodeLanguage, nodeLanguage_, sizeof(status.nodeLanguage));
            status.configKnown = configKnown_;
            memcpy(status.customName, savedCustomName_, sizeof(status.customName));
            status.temperatureWarn = profiles_.temperatureWarn;
            status.temperatureHot = profiles_.temperatureHot;
            const bool kct = observed.frontEnd == static_cast<uint8_t>(storage::RadioFrontEnd::Kct8103l);
            const bool gc = observed.frontEnd == static_cast<uint8_t>(storage::RadioFrontEnd::Gc1109);
            status.noiseThresholds = kct || (gc && profiles_.gcNoiseEnabled);
            status.noiseWarn = kct ? profiles_.kctNoiseWarn : profiles_.gcNoiseWarn;
            status.noiseHot = kct ? profiles_.kctNoiseHot : profiles_.gcNoiseHot;
            status.savedRevision = savedRevision_;
            if (observed.active && observed.revision == networkRevision_) status.appliedRevision = networkRevision_;
        }
    }
    status.psramFreeBytes = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return true;
}

WebChangeResult Runtime::mesh(const MeshRequest& request, MeshView& out, const char* auth, size_t length) {
    if (restartPending_.load()) return {Status::Unavailable, false};
    // The JSON decoder can never select UsbName. Only the local console
    // produces it. The mesh owner accepts only local name and repeat commands.
    const bool usb = request.action == MeshAction::UsbName;
    if (length >= sizeof(meshAuthorization_) || (!usb && !meshPublicRead(request) && !accepts(auth, length)))
        return {Status::Unavailable, true};
    if (request.expectedBootId[0] && strcmp(request.expectedBootId, bootId_) != 0) return {Status::Stale, false};
    // A timed-out POST can still be writing. Let its independent GET spend
    // part of its own wait budget on that write before queuing a fresh read.
    // A console request and an HTTP handler can now arrive concurrently.
    if (meshCaller_.test_and_set()) return {Status::Unavailable,false};
    struct Caller {
        std::atomic_flag& flag;
        ~Caller() { flag.clear(); }
    } caller{meshCaller_};
    const bool reading = meshPublicRead(request) || request.action == MeshAction::Location;
    unsigned pollsLeft = 200;
    for (;;) {
        const auto state = meshState_.load();
        if (state != MeshState::Queued && state != MeshState::Working) break;
        if (!reading || --pollsLeft == 0) return {Status::Unavailable, false};
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    meshRequest_ = request;
    if (usb || meshPublicRead(request)) meshAuthorization_[0] = 0;
    else memcpy(meshAuthorization_, auth, length + 1);
    meshState_.store(MeshState::Queued);
    for (; pollsLeft > 0; --pollsLeft) {
        // Only the console task runs the VFS worker. Keep it moving while
        // the radio task waits for the two phases of a local prefs write.
        if (usb) access::consoleTick();
        if (meshState_.load() == MeshState::Done) {
            if (meshResult_.status == Status::Ok) {
                out = meshView_;
                memcpy(out.bootId, bootId_, sizeof(out.bootId));
            }
            meshState_.store(MeshState::Idle);
            return meshResult_;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    MeshState queued = MeshState::Queued;
    if (meshState_.compare_exchange_strong(queued, MeshState::Idle)) wipe(meshAuthorization_, sizeof(meshAuthorization_));
    return {Status::Unavailable, false};
}

void Runtime::serviceMesh(bool active, MeshAccess access) {
    if (restartPending_.load()) {
        const auto now = nowMs();
        if (!access || now < restartAtMs_) return;
        const Lock lock(mutex_, 0);
        if (!lock) return;
        MeshRequest restart{};
        restart.action = MeshAction::PerformRestart;
        if (now - restartAtMs_ < 30000 && access(restart, meshView_) == Status::Unavailable) return;
        restartPending_.store(false);
        if (!manuallyLocked_ && savedTxAllowed_) txRequest_.store(TxRequest::Arm);
        return;
    }
    if (meshState_.load() == MeshState::Working && nodus::access::writingWeb()) {
        bool ok;
        if (!nodus::access::takeWebResult(ok)) return;
        if (!ok) meshResult_.status = Status::IoError;
        meshState_.store(MeshState::Done);
        return;
    }
    if (meshState_.load() != MeshState::Queued) return;
    MeshState queued = MeshState::Queued;
    if (!meshState_.compare_exchange_strong(queued, MeshState::Working)) return;
    const bool authorized = meshRequest_.action == MeshAction::UsbName ||
        meshPublicRead(meshRequest_) || accepts(meshAuthorization_, strlen(meshAuthorization_));
    wipe(meshAuthorization_, sizeof(meshAuthorization_));
    meshResult_ = {Status::Unavailable, !authorized};
#if NODUS_ALPHA_OLED
    active = active && sleepState() == OledSleepState::Idle;
#endif
    if (authorized && active && access && nodus::access::configured() && !nodus::access::busy()) {
        if (meshRequest_.action == MeshAction::ScheduleRestart) {
            const Lock lock(mutex_, 0);
            if (lock && !wifiTrial_ && !reload_.load() && !restartPending_.load()) {
                meshResult_.status = access(meshRequest_, meshView_);
                if (meshResult_.status == Status::Ok) {
                    restartAtMs_ = nowMs() + 1200;
                    restartPending_.store(true);
                }
            }
        } else meshResult_.status = access(meshRequest_, meshView_);
        if (nodus::access::writingWeb()) return;
    }
    meshState_.store(MeshState::Done);
}

#ifdef ESP_PLATFORM
static bool caFingerprint(const char* pem, char (&digest)[65]) {
    constexpr char begin[] = "-----BEGIN CERTIFICATE-----";
    constexpr char end[] = "-----END CERTIFICATE-----";
    const auto size = strlen(pem);
    if (size >= network::kMqttCaCapacity || strncmp(pem, begin, sizeof(begin) - 1)) return false;
    const char* footer = strstr(pem, end);
    if (!footer || strstr(pem + sizeof(begin) - 1, "-----BEGIN")) return false;
    const char* tail = footer + sizeof(end) - 1;
    if (tail[strspn(tail, " \t\r\n")]) return false;
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    const bool valid = !mbedtls_x509_crt_parse(&cert, reinterpret_cast<const uint8_t*>(pem), size + 1)
        && cert.ca_istrue && !cert.next && mbedtls_x509_crt_check_key_usage(&cert, MBEDTLS_X509_KU_KEY_CERT_SIGN) == 0;
    if (valid) {
        uint8_t bytes[32];
        SHA256 hash;
        hash.update(cert.raw.p, cert.raw.len);
        hash.finalize(bytes, sizeof(bytes));
        hexText(bytes, digest, true);
    }
    mbedtls_x509_crt_free(&cert);
    return valid;
}
#endif

void Runtime::readCustomCa() {
    mqttCaFingerprint_[0] = 0;
#ifdef ESP_PLATFORM
    mqttCa_[0] = 0;
    nvs_handle_t handle;
    auto result = nvs_open("nodus-mqtt", NVS_READONLY, &handle);
    if (result == ESP_OK) {
        size_t bytes = sizeof(mqttCa_);
        result = nvs_get_str(handle, "ca", mqttCa_, &bytes);
        nvs_close(handle);
    }
    if (result == ESP_ERR_NVS_NOT_FOUND && fsMounted_) {
        // Earlier installers provisioned a CA bundle. Keep every anchor for TLS.
        if (readPem("/nodus-mqtt-ca.pem", mqttCa_)) caFingerprint(mqttCa_, mqttCaFingerprint_);
    } else if (result != ESP_OK || !caFingerprint(mqttCa_, mqttCaFingerprint_)) {
        mqttCa_[0] = 0;
    }
#else
    if (fsMounted_) readPem("/nodus-mqtt-ca.pem", mqttCa_);
#endif
    mqttCaChanged_ = false;
}

WebChangeResult Runtime::saveCustomCa(const char* pem, const char* boot, const char* expected,
                                      const char* auth, size_t length, char (&digest)[65]) {
#ifdef ESP_PLATFORM
    if (!caFingerprint(pem, digest)) return {Status::Invalid, false};
    const Lock lock(mutex_);
    if (!lock || !httpsReady() || restartPending_.load()) return {Status::Unavailable, false};
    if (!authorizedLocked(auth, length, nowMs())) return {Status::Unavailable, true};
    if (strcmp(boot, bootId_) || strcmp(expected, mqttCaFingerprint_)) return {Status::Stale, false};
    if (!strcmp(digest, mqttCaFingerprint_)) return {Status::Ok, false};
    access::Exclusion exclude;
    if (!exclude || !access::configured()) return {Status::Unavailable,false};
    nvs_handle_t handle;
    if (nvs_open("nodus-mqtt", NVS_READWRITE, &handle) != ESP_OK) return {Status::IoError, false};
    const bool written = nvs_set_str(handle, "ca", pem) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    if (!written) return {Status::IoError, false};
    memcpy(mqttCaFingerprint_, digest, sizeof(digest));
    mqttCaChanged_ = true;
    reload_.store(true);
    return {Status::Ok, false};
#else
    (void)pem; (void)boot; (void)expected; (void)auth; (void)length; (void)digest;
    return {Status::Unavailable, false};
#endif
}

Status Runtime::readSettings(SettingsView& out) {
    const Status read = settings_.read(out.values);
    out.bootId = bootId_;
    memcpy(out.mqttCaFingerprint, mqttCaFingerprint_, sizeof(out.mqttCaFingerprint));
    out.wifiChangeState = wifiTrial_ ? "testing" : wifiTrialFailed_ ? "restored" : nullptr;
    if (out.wifiChangeState) memcpy(out.wifiChangeId, wifiChangeId_, sizeof(out.wifiChangeId));
    else out.wifiChangeId[0] = 0;
    out.lastWriteId[0] = '\0';
    RadioState observed{};
    const bool sampled = radioState_ && xQueuePeek(radioState_, &observed, 0) == pdTRUE;
    if (sampled) memcpy(out.values.nodeName,observed.name,sizeof(observed.name));
    if (read == Status::Empty) {
        out.applyState = "unconfigured";
    } else if (read == Status::Ok) {
        const uint64_t revision = out.values.revision;
        const bool ready = networkRevision_ == revision && sampled && observed.active
            && observed.revision == revision;
        out.applyState = ready ? "applied" : "pending";
        if (lastWriteRevision_ == revision) memcpy(out.lastWriteId, lastWriteId_, sizeof(lastWriteId_));
    }
    return read;
}

Status Runtime::settings(SettingsView& out) {
    const Lock lock(mutex_);
    return lock && bound_ ? readSettings(out) : Status::Unavailable;
}

Status Runtime::change(const SettingsDraft& draft, uint64_t revision, bool save, SettingsView& out) {
    const Lock lock(mutex_);
    return lock ? changeLocked(draft, revision, save, out) : Status::Unavailable;
}

WebChangeResult Runtime::change(const SettingsDraft& draft, uint64_t revision, bool save,
                               SettingsView& out, const char* authorization, size_t length) {
    const Lock lock(mutex_);
    if (!lock) return {Status::Unavailable, false};
    if (!httpsReady() || restartPending_.load()) return {Status::Unavailable, false};
    // USB can rotate the token while the HTTPS task reads and parses the body.
    if (!authorizedLocked(authorization, length, nowMs())) return {Status::Unavailable, true};
    if (save && (!access::configured() || access::busy())) return {Status::Unavailable, false};
    if (!save || !revision || !draft.config.ssid[0]) return {changeLocked(draft, revision, save, out), false};
    access::Exclusion exclude;
    if (!exclude) return {Status::Unavailable,false};
    if (wifiTrial_) return {Status::Stale, false};
    std::unique_ptr<WifiTrial> trial(new (std::nothrow) WifiTrial);
    if (!trial) return {Status::Unavailable, false};
    const auto checked = settings_.prepare(draft, revision, trial->candidate, &trial->change);
    if (checked != Status::Ok) return {checked, false};
    if (trial->change == WifiChange::None) {
        const auto written = finishConfigWrite(store_.applyNetworkConfig(trial->candidate, revision), revision, draft.writeId);
        return {written == Status::Ok ? readSettings(out) : written, false};
    }
    if (length >= sizeof(trial->authorization)) return {Status::Unavailable, true};
    trial->revision = revision;
    trial->queuedAt = nowMs();
    memcpy(trial->authorization, authorization, length);
    memcpy(wifiChangeId_, draft.writeId, sizeof(wifiChangeId_));
    wifiTrialFailed_ = false;
    wifiTrial_ = std::move(trial);
    wifiTrialActive_.store(true);
    return {readSettings(out), false};
}

Status Runtime::changeLocked(const SettingsDraft& draft, uint64_t revision, bool save, SettingsView& out) {
    if (!bound_ || wifiTrial_ || restartPending_.load()) return Status::Unavailable;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return Status::Unavailable;
#endif
    if (draft.config.ssid[0] && !firstWifiAllowedLocked(revision)) return Status::Unavailable;
    if (!save) return settings_.validate(draft, revision);
    access::Exclusion exclude;
    if (!exclude || !access::configured()) return Status::Unavailable;
    const Status written = finishConfigWrite(settings_.apply(draft, revision), revision, draft.writeId);
    return written == Status::Ok ? readSettings(out) : written;
}

Status Runtime::recoverWifi(const WifiRecoveryDraft& draft, uint64_t revision) {
    access::Exclusion exclude;
    if (!exclude || !access::configured()) return Status::Unavailable;
    const Lock lock(mutex_);
    if (!lock || !bound_ || wifiTrial_ || restartPending_.load()) return Status::Unavailable;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return Status::Unavailable;
#endif
    if (strcmp(draft.expectedBootId, bootId_) != 0) return Status::Stale;
    if (!firstWifiAllowedLocked(revision)) return Status::Unavailable;
    // Existing Config only. This path edits no radio field and never arms or locks TX.
    RadioState observed{};
    if (txRequest_.load() != TxRequest::None || !radioState_ || xQueuePeek(radioState_, &observed, 0) != pdTRUE) {
        return Status::Unavailable;
    }
    return finishConfigWrite(settings_.recoverWifi(draft, revision), revision, draft.writeId);
}

Status Runtime::finishConfigWrite(Status result, uint64_t revision, const char* writeId) {
    if (result != Status::Ok) {
        if (result == Status::IoError) reload_.store(true);
        return result;
    }
    lastWriteRevision_ = revision + 1; // Config advances once and rejects UINT64_MAX before writing.
    savedRevision_ = lastWriteRevision_;
    savedCustomName_[0] = 0; // Reload reads the committed revision independently of broker readiness.
    configKnown_ = true;
    memcpy(lastWriteId_, writeId, sizeof(lastWriteId_));
    reload_.store(true);
    return Status::Ok;
}

void Runtime::collectMqttCompletion() {
    network::MqttCompletion result{};
    if (mqtt_.pollCompletion(result) && result.outcome != network::MqttOutcome::Acked) ++customUnknown_;
    if (publicMqtt_.pollCompletion(result) && result.outcome != network::MqttOutcome::Acked) ++publicUnknown_;
}

bool Runtime::stopMqtt() {
    routes_[0].known = routes_[1].known = false;
    const bool customStopped = mqtt_.stop();
    const bool publicStopped = publicMqtt_.stop();
    collectMqttCompletion();
    return customStopped && publicStopped;
}

#if NODUS_ALPHA_OLED
void Runtime::readOled(OledSnapshot& out) const {
    out = {};
    RadioState observed{};
    if (radioState_ && xQueuePeek(radioState_, &observed, 0) == pdTRUE) {
        out.radioKnown = true;
        out.radioActive = observed.active;
        out.repeater = observed.repeater;
        out.txArmed = observed.txArmed;
        out.rx = observed.rx;
        out.tx = observed.tx;
        out.rssiKnown = observed.rssiKnown;
        out.snrKnown = observed.snrKnown;
        out.rssiDbm = observed.rssiDbm;
        out.snrDb = observed.snrDb;
    }
    NetworkState network{};
    out.wifiKnown = out.mqttKnown = readNetwork(network);
    out.wifi = wifiLabel(network.wifi);
    out.mqtt = mqttLabel(network.mqtt);
    out.ipv4 = network.ipv4;
    out.brokerConnected = network.wifi == WifiPhase::Connected
        && (network.meshcoretel == MqttPhase::Connected || network.custom == MqttPhase::Connected);
    if (out.wifiKnown) {
        out.queuesKnown = true;
        out.queuedRaw = network.raw;
        out.queuedPackets = network.packets;
        out.sendState = network.mqttInFlight ? OledSendState::InFlight
            : network.mqttPending ? OledSendState::Pending : OledSendState::Idle;
        out.webReady = network.ipv4 && requestedWebIp_.load() == network.ipv4 && httpsReady();
        out.storage = network.storage;
    }
    out.uptimeMs = nowMs();
    time_t at;
    if (utcSecondsAt(out.uptimeMs, at)) {
        const int64_t local = static_cast<int64_t>(at) + utcOffsetMinutes_.load() * 60;
        tm calendar{};
        if (local >= 0 && static_cast<uint64_t>(local) <= kSystemUtcLimit) {
            at = static_cast<time_t>(local);
            if (gmtime_r(&at, &calendar)) {
                strftime(out.clockTime, sizeof(out.clockTime), "%H:%M", &calendar);
                strftime(out.clockDate, sizeof(out.clockDate), "%d.%m.%Y", &calendar);
            }
        }
    }
    out.version = kVersion;
    switch (esp_reset_reason()) {
        case ESP_RST_POWERON: out.resetLabel = "Power on"; break;
        case ESP_RST_EXT: out.resetLabel = "External"; break;
        case ESP_RST_SW: out.resetLabel = "Software"; break;
        case ESP_RST_PANIC: out.resetLabel = "Panic"; break;
        case ESP_RST_INT_WDT:
        case ESP_RST_TASK_WDT:
        case ESP_RST_WDT: out.resetLabel = "Watchdog"; break;
        case ESP_RST_DEEPSLEEP: out.resetLabel = "Deep sleep"; break;
        case ESP_RST_BROWNOUT: out.resetLabel = "Brownout"; break;
        case ESP_RST_SDIO: out.resetLabel = "SDIO"; break;
        default: out.resetLabel = "Unknown"; break;
    }
}

void Runtime::requestSleep() {
    access::Exclusion exclude;
    if (!exclude) return;
    auto expected = OledSleepState::Idle;
    const auto next = networkTaskStarted_ ? OledSleepState::Requested : OledSleepState::Blocked;
    sleep_.compare_exchange_strong(expected, next);
}

void Runtime::expireSleep() {
    auto expected = OledSleepState::Requested;
    sleep_.compare_exchange_strong(expected, OledSleepState::Blocked);
}

void Runtime::saveContrast() {
    if (!pendingContrast_.load() || wifiTrialActive_.load()) return;
    const Lock lock(mutex_, 0);
    if (!lock) return;
    access::Exclusion exclude;
    if (!exclude) return;
    const uint8_t request = pendingContrast_.exchange(0);
    NetworkConfig config{};
    const auto snapshot = store_.load();
    if (snapshot.configHealth == Health::Normal && !snapshot.rollbackConfig && !snapshot.migrationPending
        && store_.readNetworkConfig(config, snapshot.config.revision) == Status::Ok
        && config.operation.contrastStep == ((request >> 2) & 3) && config.operation.contrastStep != (request & 3)) {
        config.operation.contrastStep = request & 3;
        if (config.common.schema < storage::kOperatingConfigSchema) config.common.schema = storage::kOperatingConfigSchema;
        const Status result = store_.applyNetworkConfig(config, snapshot.config.revision);
        if (result == Status::Ok || result == Status::IoError) reload_.store(true);
    }
    wipe(&config, sizeof(config));
}

void Runtime::stopForSleep() {
    if (!sleepWifiClosed_) {
        {
            const Lock lock(mutex_);
            if (!lock) return; // An accepted write must finish before teardown.
            gate_.lock();
            webSession_.lock();
        }
        requestHttps();
        updateSntp(false);
        stopMqtt();
        wifi_.stop(); // Clears the runtime credentials without erasing saved settings.
        // Verify even when the association state was already cleared.
        const bool wifiStopped = WiFi.mode(WIFI_OFF);
        networkSleepOk_ = wifiStopped;
        sleepWifiClosed_ = true;
        sampleNetwork();
        // Closing the station cuts incoming traffic before the web owner stops
        // the native server. Only the web owner can acknowledge its teardown.
    }
    if (!networkStoppedForSleep_.load()) {
        if (!stopMqtt()) return;
        networkStoppedForSleep_.store(true);
    }
    if (webTaskStarted_ && !webStoppedForSleep_.load()) return;
    auto expected = OledSleepState::Requested;
    sleep_.compare_exchange_strong(expected, networkSleepOk_
        ? OledSleepState::Ready : OledSleepState::Blocked);
}
#endif

bool Runtime::configureWifi(const NetworkConfig& config) {
    const network::WifiCredentials backups[] = {{config.backupWifi[0].ssid, config.backupWifi[0].passphrase},
                                                {config.backupWifi[1].ssid, config.backupWifi[1].passphrase}};
    const size_t count = config.backupWifi[1].ssid[0] ? 2 : config.backupWifi[0].ssid[0] ? 1 : 0;
    return config.ssid[0] ? wifi_.configure(config.ssid, config.wifiPassphrase, backups, count) : wifi_.stop();
}

void Runtime::serviceWifiTrial() {
    if (!wifiTrialActive_.load()) return;
    const Lock lock(mutex_, 0);
    if (!lock || !wifiTrial_) return;
    auto& trial = *wifiTrial_;
    const uint64_t now = nowMs();
    // Allow the HTTPS task to deliver its receipt before the network owner changes routes.
    if (now - trial.queuedAt < 1000) return;
    const bool authorized = authorizedLocked(trial.authorization, strlen(trial.authorization), now);
    if (authorized && trial.revision == savedRevision_ && now - trial.queuedAt < 75000) {
        if (!trial.started) {
            // Only the changed primary can prove its credentials. Reload restores
            // all fallback profiles from the winning Config on either outcome.
            trial.started = trial.change == WifiChange::Primary
                ? wifi_.configure(trial.candidate.ssid, trial.candidate.wifiPassphrase)
                : configureWifi(trial.candidate);
            if (trial.started) return;
        } else if (wifi_.snapshot().phase != WifiPhase::Connected || !static_cast<uint32_t>(WiFi.localIP())) return;
        else {
            const auto result = store_.applyNetworkConfig(trial.candidate, trial.revision);
            wifiTrialFailed_ = finishConfigWrite(result, trial.revision, wifiChangeId_) != Status::Ok;
            wifiTrial_.reset();
            wifiTrialActive_.store(false);
            reload_.store(true);
            return;
        }
    }
    // Flash still contains the previously working list, including its credentials.
    wifiTrialFailed_ = true;
    wifiTrial_.reset();
    wifiTrialActive_.store(false);
    reload_.store(true);
}

void Runtime::clearRoute(size_t slot) {
    auto& route = routes_[slot];
    route.presence = route.lastStatusMs = 0;
    route.preferPacket = true;
    (slot == 0 ? primaryExportAfterMs_ : exportAfterMs_) = nowMs();
    if (!delivery_) return;
    auto& raw = slot == 0 ? delivery_->primaryRaw : delivery_->raw;
    auto& packets = slot == 0 ? delivery_->meshcoretel : delivery_->packets;
    const auto count = raw.size() + packets.size();
    if (slot == 0) publicDiscarded_ += count;
    else deliveryDrops_ += static_cast<uint32_t>(count);
    raw.clear();
    packets.clear();
}

bool Runtime::issueLogin(void* context, network::MqttIdentityLogin& login) {
    const auto& route = *static_cast<Route*>(context);
    time_t utc;
    if (!route.owner || !route.owner->signingIdentity_ || !route.owner->utcSecondsAt(nowMs(), utc)
        || static_cast<uint64_t>(utc) > UINT32_MAX) return false;
    const auto& identity = *route.owner->signingIdentity_;
    return route.service == storage::BrokerService::Custom
        ? network::issueIdentityLogin(route.audience, 3600, identity, static_cast<uint32_t>(utc), login)
        : network::issuePresetLogin(route.service, identity, static_cast<uint32_t>(utc), login);
}

bool Runtime::configureRoute(size_t slot, const NetworkConfig& config, bool& retry) {
    retry = false;
    auto& route = routes_[slot];
    auto& uplink = slot == 0 ? publicMqtt_ : mqtt_;
    route.owner = this;
    memcpy(route.region, destinations_.region[slot][0] ? destinations_.region[slot] : config.region, sizeof(route.region));
    route.service = destinations_.service[slot];
    const auto* preset = network::preset(route.service);
    route.events = network::deliveryMask(slot, config);
    route.status = preset != nullptr || config.common.schema >= storage::kDestinationConfigSchema;
    const bool enabled = slot == 0 ? operation_.meshcoretelEnabled : operation_.customEnabled;
    if (!enabled) return true;
    if (!route.events) return false;
    network::MqttSessionOptions options;
    if (preset) {
        char clientId[24];
        snprintf(clientId, sizeof(clientId), "%.23s", publicKey_);
        if (preset->root == network::BrokerRoot::None) return uplink.configure({preset->host, 1883, "meshcore", "meshcore", nullptr, clientId}, MQTT_TRANSPORT_OVER_TCP);
        options.path = preset->path;
        options.issueLogin = issueLogin;
        options.loginOwner = &route;
        options.refreshSeconds = preset->tokenLifetime ? preset->tokenLifetime - 300 : 3300;
        options.retainStatus = preset->retainStatus;
        return signingIdentity_ && uplink.configure({preset->host, 443, nullptr, nullptr, network::presetCa(preset->root), publicKey_}, MQTT_TRANSPORT_OVER_WSS, options, &retry);
    }
    const auto transport = operation_.customTransport == storage::BrokerTransport::Tcp ? MQTT_TRANSPORT_OVER_TCP
        : operation_.customTransport == storage::BrokerTransport::Wss ? MQTT_TRANSPORT_OVER_WSS : MQTT_TRANSPORT_OVER_SSL;
    if (!strcasecmp(config.brokerHost, "mqtt.meshcoretel.ru")) return false;
    if (transport == MQTT_TRANSPORT_OVER_WSS) options.path = destinations_.customPath;
    options.retainStatus = !operation_.customMeshFormat;
    if (destinations_.customJwt) {
        if (transport != MQTT_TRANSPORT_OVER_WSS || !signingIdentity_) return false;
        memcpy(route.audience, destinations_.customAudience, sizeof(route.audience));
        options.issueLogin = issueLogin;
        options.loginOwner = &route;
        options.refreshSeconds = 3300;
        options.retainStatus = false;
        return uplink.configure({config.brokerHost, config.brokerPort, nullptr, nullptr, mqttCa_, publicKey_}, transport, options, &retry);
    }
    return uplink.configure({config.brokerHost, config.brokerPort, config.brokerUser, config.brokerPassword,
                            transport == MQTT_TRANSPORT_OVER_TCP ? nullptr : mqttCa_, publicKey_}, transport, options, &retry);
}

// Scope the queue watermark and reconnect to changes affecting this destination.
// Include Wi-Fi credentials so that observations cannot cross an owner network change.
void routeDigest(const NetworkConfig& config, size_t slot, bool enabled, const char* ownerCa, uint8_t (&out)[32]) {
    SHA256 hash;
    hash.update(&enabled, sizeof(enabled));
    if (enabled) {
        const auto string = [&hash](const char* value) { hash.update(value, strlen(value) + 1); };
        const auto& d = config.destinations;
        hash.update(&d.service[slot], 1);
        hash.update(&d.events[slot], 1);
        string(d.region[slot][0] ? d.region[slot] : config.region);
        string(config.ssid);
        string(config.wifiPassphrase);
        for (const auto& backup : config.backupWifi) { string(backup.ssid); string(backup.passphrase); }
        if (d.service[slot] == storage::BrokerService::Custom) {
            const bool publishStatus = config.common.schema >= storage::kDestinationConfigSchema;
            hash.update(&publishStatus, sizeof(publishStatus));
            hash.update(&config.operation.customTransport, 1);
            hash.update(&config.operation.customMeshFormat, sizeof(bool));
            hash.update(&config.brokerPort, sizeof(config.brokerPort));
            string(config.brokerHost); string(config.brokerUser); string(config.brokerPassword);
            hash.update(&d.customJwt, sizeof(d.customJwt));
            if (d.customJwt) string(d.customAudience);
            string(d.customPath);
            string(ownerCa);
        }
    }
    hash.finalize(out, sizeof(out));
}

bool Runtime::reload() {
    NetworkConfig config{};
    RadioSettings radio{};
    {
        const Lock lock(mutex_);
        if (!lock) return false;
        reload_.store(false);
        if (mqttCaChanged_) readCustomCa();
        const auto snapshot = store_.load();
        configKnown_ = bound_ && (snapshot.config.status == Status::Ok || snapshot.config.status == Status::Empty);
        savedRevision_ = snapshot.config.status == Status::Ok ? snapshot.config.revision : 0;
#if NODUS_ALPHA_OLED
        if (!bound_) storageDisplay_ = OledStorageState::Unavailable;
        else if (snapshot.identityHealth == Health::RecoveryRequired ||
                 snapshot.configHealth == Health::RecoveryRequired || snapshot.rollbackConfig ||
                 snapshot.migrationPending) storageDisplay_ = OledStorageState::Recovery;
        else if (snapshot.identity == Status::Ok && snapshot.config.status == Status::Ok &&
                 snapshot.config.value.schema >= kAlphaConfigSchema && publicKey_[0]) {
            storageDisplay_ = OledStorageState::Ready;
        } else if (snapshot.identity == Status::Empty || snapshot.config.status == Status::Empty) {
            storageDisplay_ = OledStorageState::Unconfigured;
        } else storageDisplay_ = OledStorageState::Unavailable;
#endif
        savedCustomName_[0] = 0;
        if (bound_ && publicKey_[0] && snapshot.config.value.schema >= kAlphaConfigSchema
            && store_.readNetworkConfig(config, snapshot.config.revision) == Status::Ok) {
            radio.revision = snapshot.config.revision;
            memcpy(savedCustomName_, config.destinations.customName, sizeof(savedCustomName_));
            radio.repeater = config.repeater;
            radio.frontEnd = config.operation.frontEnd;
            radio.txAllowed = config.operation.txAllowed && snapshot.configHealth == Health::Normal
                && snapshot.identityHealth == Health::Normal && !snapshot.rollbackConfig && !snapshot.migrationPending;
        } else networkRevision_ = 0;
    }
    // The radio owner accepts saved settings even while network cleanup or
    // configuration is failing. networkRevision_ still gates applied status.
    xQueueOverwrite(radioSettings_, &radio);
    uint8_t digests[2][SHA256::HASH_SIZE];
    bool changed[2], stopped[2];
    for (size_t slot = 0; slot < 2; ++slot) {
        const bool enabled = radio.revision && (slot == 0 ? config.operation.meshcoretelEnabled : config.operation.customEnabled);
        routeDigest(config, slot, enabled, mqttCa_, digests[slot]);
        changed[slot] = !routes_[slot].known || memcmp(digests[slot], routes_[slot].digest, sizeof(digests[slot]));
        auto& uplink = slot == 0 ? publicMqtt_ : mqtt_;
        stopped[slot] = !changed[slot] || uplink.stop();
        if (changed[slot]) {
            routes_[slot].known = false;
            if (stopped[slot]) clearRoute(slot);
        }
    }
    collectMqttCompletion();
    if (!radio.revision) {
        operation_.customEnabled = operation_.meshcoretelEnabled = false;
        customConfigFault_ = publicConfigFault_ = false;
        wipe(&config, sizeof(config));
        if (reload_.load()) return true;
        const bool wifiStopped = wifi_.stop();
        return wifiStopped && stopped[0] && stopped[1];
    }

    // HTTPS can save a newer Config while the MQTT driver is stopping.
    // Install the network arguments under the same lock used by that save.
    const Lock lock(mutex_);
    if (!lock || reload_.load() || wifiTrialActive_.load()) {
        wipe(&config, sizeof(config));
        return static_cast<bool>(lock);
    }
    operation_ = config.operation;
    profiles_ = config.profiles;
    if (destinations_.webIdleMinutes != config.destinations.webIdleMinutes) wakeWeb_.store(true);
    destinations_ = config.destinations;
    utcOffsetMinutes_.store(operation_.utcOffsetMinutes);
#if NODUS_ALPHA_OLED
    oledPrefs_.store(16 | (operation_.clockHome ? 8 : 0) | (operation_.displayAlwaysOn ? 4 : 0)
                     | operation_.contrastStep | (uint32_t(profiles_.oledTimeoutSeconds == 20 ? 0 : profiles_.oledTimeoutSeconds) << 5));
#endif
    const bool wifiReady = configureWifi(config);
    bool retryAllocation = false;
    for (size_t slot = 0; slot < 2; ++slot) {
        if (!changed[slot] || !stopped[slot]) continue;
        bool retry;
        const bool ready = configureRoute(slot, config, retry);
        retryAllocation |= retry;
        (slot == 0 ? publicConfigFault_ : customConfigFault_) = !ready;
        memcpy(routes_[slot].digest, digests[slot], sizeof(digests[slot]));
        routes_[slot].known = !retry;
    }
    if (wifiReady && stopped[0] && stopped[1] && !publicConfigFault_ && !customConfigFault_) {
        networkRevision_ = radio.revision;
    }
    wipe(&config, sizeof(config));
    return wifiReady && stopped[0] && stopped[1] && !retryAllocation;
}

void Runtime::drainEvents() {
    Event event{};
    for (size_t budget = 0; budget < 8 && xQueueReceive(events_, &event, 0) == pdTRUE; ++budget) {
        // The radio producer can advance while this task is busy or draining.
        // Sample after receipt so a real capture is never compared to an older tick.
        const uint64_t now = nowMs();
        if (event.meta.kind == Kind::RxRaw || event.meta.kind == Kind::TxComplete) recordEvent(event);
        if (!delivery_) { ++deliveryDrops_; continue; }
        const auto filter = event.meta.kind == Kind::RxRaw ? 4 : event.meta.kind == Kind::RxParsed ? 1 : 2;
        for (size_t slot = 0; slot < 2; ++slot) {
            if (!(slot == 0 ? operation_.meshcoretelEnabled : operation_.customEnabled) || !(routes_[slot].events & filter)) continue;
            const auto service = routes_[slot].service;
            if (event.meta.kind == Kind::TxComplete &&
                (service == storage::BrokerService::CanadaPrimary || service == storage::BrokerService::CanadaBackup)
                && !mqtt::isOwnAdvert(event)) continue;
            if (event.meta.monotonic_ms <= (slot == 0 ? primaryExportAfterMs_ : exportAfterMs_)) {
                if (slot == 0) ++publicDiscarded_;
                else ++deliveryDrops_;
            } else if (event.meta.kind == Kind::RxRaw) {
                (slot == 0 ? delivery_->primaryRaw : delivery_->raw).enqueue(event, now);
            } else (slot == 0 ? delivery_->meshcoretel : delivery_->packets).enqueue(event, now);
        }
    }
}

void Runtime::recordEvent(const Event& event) {
    PulseMark mark{};
    mark.sequence = event.meta.event_seq;
    mark.atMs = event.meta.monotonic_ms;
    time_t capturedUtc;
    if (utcSecondsAt(mark.atMs, capturedUtc)) mark.utcSeconds = static_cast<uint32_t>(capturedUtc);
    mark.tx = event.meta.kind == Kind::TxComplete;
    mark.forwarded = mark.tx && event.meta.origin == Origin::Forwarded;
    if (!mark.tx) {
        mark.hasRssi = event.meta.valid_fields & HasRssi;
        mark.hasSnr = event.meta.valid_fields & HasSnr;
        mark.rssi = event.meta.rssi_dbm;
        mark.snr = event.meta.snr_db;
    }
    mqtt::PacketFields packet{};
    mark.decoded = mqtt::extractPacketFields(event, packet);
    if (mark.decoded) {
        mark.type = packet.payloadType;
        memcpy(mark.hash, packet.hash, sizeof(mark.hash));
        mark.pathCount = packet.pathHashCount;
        if (mark.pathCount) {
            mark.hopBytes = packet.pathHashSize;
            const size_t pathStart = (event.raw[0] & 3) == 0 || (event.raw[0] & 3) == 3 ? 6 : 2;
            memcpy(mark.lastHop, event.raw + pathStart + packet.pathBytes - mark.hopBytes, mark.hopBytes);
        }
    }
    portENTER_CRITICAL(&historyLock_);
    history_.marks[history_.count % PulseHistory::capacity] = mark;
    ++history_.count;
    (mark.tx ? history_.lastTxMs : history_.lastRxMs) = mark.atMs;
    portEXIT_CRITICAL(&historyLock_);
}

uint64_t Runtime::queueLosses() const {
    if (!delivery_) return 0;
    const auto& raw = delivery_->raw.counters();
    const auto& packets = delivery_->packets.counters();
    return raw.droppedOldest + raw.expired + packets.droppedOldest + packets.expired;
}

bool Runtime::utcSecondsAt(uint64_t at, time_t& out) const {
    // TLS validates from an SDK task while the network owner can replace the anchor.
    portENTER_CRITICAL(&utcLock_);
    const uint64_t utcAtAnchor = utcAtAnchorMs_;
    const uint64_t anchor = anchorMs_;
    const uint64_t window = calendarWindowMs_;
    portEXIT_CRITICAL(&utcLock_);
    if (!utcAtAnchor || at < anchor || at - anchor >= window) return false;
    const uint64_t seconds = (utcAtAnchor + (at - anchor)) / 1000;
    if (seconds < kEarliestUtc || seconds > kLatestUtc) return false;
    out = static_cast<time_t>(seconds);
    return true;
}

bool Runtime::timestamp(uint64_t at, mqtt::UtcTimestamp& out) const {
    time_t seconds;
    if (!utcSecondsAt(at, seconds)) return false;
    tm value{};
    if (!gmtime_r(&seconds, &value)) return false;
    out = {static_cast<uint16_t>(value.tm_year + 1900), static_cast<uint8_t>(value.tm_mon + 1),
           static_cast<uint8_t>(value.tm_mday), static_cast<uint8_t>(value.tm_hour),
           static_cast<uint8_t>(value.tm_min), static_cast<uint8_t>(value.tm_sec)};
    return true;
}

bool Runtime::mqttRouteAllowed(void* owner) {
    const auto& runtime = *static_cast<Runtime*>(owner);
    mqtt::UtcTimestamp utc{};
    return runtime.mqttRouteIp_ && WiFi.status() == WL_CONNECTED
        && static_cast<uint32_t>(WiFi.localIP()) == runtime.mqttRouteIp_
        && runtime.timestamp(nowMs(), utc) && !runtime.reload_.load() && !runtime.wifiTrialActive_.load();
}

void Runtime::publishSlot(size_t slot) {
    if (!delivery_) return;
    auto& route = routes_[slot];
    auto& uplink = slot == 0 ? publicMqtt_ : mqtt_;
    auto& raw = slot == 0 ? delivery_->primaryRaw : delivery_->raw;
    auto& packets = slot == 0 ? delivery_->meshcoretel : delivery_->packets;
    const auto state = uplink.snapshot();
    const auto now = nowMs();
    Event event{};
    if (state.phase != MqttPhase::Connected || state.pending) {
        raw.front(now, event);
        packets.front(now, event);
        return;
    }
    auto& wire = delivery_->wire;
    RadioState observed{};
    if (!radioState_ || xQueuePeek(radioState_, &observed, 0) != pdTRUE) return;
    // CommonCLI allows clearing the name. MQTT requires a nonempty origin.
    // Use the same display fallback as WebUI only while formatting this packet.
    char shortKey[9]{};
    memcpy(shortKey,publicKey_,8);
    const bool internalName = strcasestr(observed.name,"nodus") || strcasestr(observed.name,".lab.");
    const mqtt::RawTarget target{route.region, publicKey_,
        observed.name[0] && !internalName ? observed.name : shortKey};
    mqtt::UtcTimestamp utc{};
    if (route.status && (route.presence != state.connections || !route.lastStatusMs || now - route.lastStatusMs >= 600000)) {
        if (!timestamp(now, utc)) return;
        const bool measured = observed.telemetryKnown;
        if (mqtt::formatStatus(target, utc, now / 1000, measured ? &observed.telemetry : nullptr, wire) == mqtt::FormatResult::Ok
            && uplink.submit({wire.topic, wire.payload, strlen(wire.payload), state.connections, now, MqttMessageKind::Status}, now)
               == network::MqttSubmit::Accepted) {
            route.presence = state.connections;
            route.lastStatusMs = now;
        }
        return;
    }
    bool packet = route.preferPacket && packets.front(now, event);
    if (!packet && !raw.front(now, event)) {
        packet = packets.front(now, event);
        if (!packet) return;
    }
    bool accepted = false;
    if (timestamp(event.meta.monotonic_ms, utc)) {
        const auto formatter = !network::analyzerFormat(route.service, operation_, destinations_)
            ? mqtt::formatNodus : packet ? mqtt::formatPacket : mqtt::formatRaw;
        if (formatter(event, target, utc, wire) == mqtt::FormatResult::Ok) {
            const auto sent = uplink.submit({wire.topic, wire.payload, strlen(wire.payload), wire.eventSeq, event.meta.monotonic_ms,
                packet ? MqttMessageKind::Packet : MqttMessageKind::Raw}, nowMs());
            if (sent == network::MqttSubmit::Busy || sent == network::MqttSubmit::Disabled) return;
            accepted = sent == network::MqttSubmit::Accepted;
        }
    }
    if (!accepted) {
        if (slot == 0) ++publicDiscarded_;
        else ++deliveryDrops_;
    }
    if (packet) packets.remove(event.meta.event_seq);
    else raw.remove(event.meta.event_seq);
    route.preferPacket = !packet;
}

void Runtime::requestHttps() {
#if NODUS_ALPHA_OLED
    const bool awake = sleepState() == OledSleepState::Idle;
#else
    constexpr bool awake = true;
#endif
    if (wakeWeb_.exchange(false)) {
        webActivity();
        webIdleExpired_ = false;
    }
    const uint32_t last = lastWebActivityMs_.load();
    if (destinations_.webIdleMinutes && static_cast<uint32_t>(nowMs()) - last >= uint32_t(destinations_.webIdleMinutes) * 60000u)
        webIdleExpired_ = true;
    const auto address = awake && !webIdleExpired_ && wifi_.snapshot().phase == WifiPhase::Connected
        ? static_cast<uint32_t>(WiFi.localIP()) : 0;
    if (requestedWebIp_.load() == address) return;

    // nodus_net is the only writer. Odd sequences mark an in-progress update.
    // Reserve UINT32_MAX for a disabled listener if the sequence is exhausted.
    const auto sequence = webRouteSequence_.load();
    if (sequence >= UINT32_MAX - 1) {
        webRouteSequence_.store(UINT32_MAX);
        return;
    }
    webRouteSequence_.store(sequence + 1);
    requestedWebIp_.store(address);
    webRouteSequence_.store(sequence + 2);
}

bool Runtime::httpsReady() const {
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return false;
#endif
    const auto serving = servingWebSequence_.load();
    return serving != 0 && serving == webRouteSequence_.load();
}

void Runtime::webEntry(void* self) {
    auto& runtime = *static_cast<Runtime*>(self);
    for (;;) {
        runtime.serve(nowMs());
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void Runtime::serve(uint64_t now) {
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) {
        if (!networkStoppedForSleep_.load() || webStoppedForSleep_.load()) return;
        servingWebSequence_.store(0);
        if (!https_.stop()) return;
        webAddress_[0] = 0;
        webStoppedForSleep_.store(true);
        return;
    }
#endif
    const auto sequence = webRouteSequence_.load();
    if ((sequence & 1) && sequence != UINT32_MAX) return;
    const auto address = sequence == UINT32_MAX ? 0 : requestedWebIp_.load();
    if (webRouteSequence_.load() != sequence) return;
    if (address && servingWebSequence_.load() == sequence) return;

    // Also finish partial registration and a route change during start().
    if (webAddress_[0] || !servingWebSequence_.load()) {
        servingWebSequence_.store(0);
        if (!https_.stop()) return;
        webAddress_[0] = 0;
    }
    if (!address) {
        webRetryAtMs_ = 0;
        return;
    }
    if (!webCertLength_ || !webKeyLength_ || webRouteSequence_.load() != sequence || now < webRetryAtMs_) return;
    char host[16];
    snprintf(host, sizeof(host), "%u.%u.%u.%u", unsigned(address & 255), unsigned((address >> 8) & 255),
             unsigned((address >> 16) & 255), unsigned(address >> 24));
    if (!https_.start(host)) {
        webRetryAtMs_ = now + kWebStartRetryMs;
        return;
    }
    webRetryAtMs_ = 0;
    if (webRouteSequence_.load() != sequence) {
        https_.stop();
        return;
    }
    memcpy(webAddress_, host, strlen(host) + 1);
    servingWebSequence_.store(sequence);
}

bool Runtime::queueTime(const char* text) {
    const uint64_t seconds = parseUtcSeconds(text);
    TimeRequest previous{};
    {
        const Lock lock(mutex_);
        if (!lock) return false;
#if NODUS_ALPHA_OLED
        if (sleepState() != OledSleepState::Idle) return false;
#endif
        previous = timeRequest_;
        timeRequest_ = seconds ? TimeRequest{seconds, nowMs() + kTimeRequestTimeoutMs, TimeResult::Pending}
                               : TimeRequest{};
    }
    // A new command supersedes pending UTC. Resolve the previous reply first
    // because the existing USB protocol does not identify these acknowledgments.
    if (previous.deadlineMs) console_->println(previous.result == TimeResult::Applied ? "OK UTC" : "ERR UTC");
    return seconds != 0;
}

void Runtime::updateSntp(bool connected) {
#ifdef ESP_PLATFORM
    const auto now = nowMs();
    const auto session = wifi_.snapshot().connections;
    if (!connected) timeRouteCheck_ = 0;
    else if (session != timeRoute_[0] || now >= timeRouteCheck_) {
        // A lease renewal can change the resolver without changing our IPv4.
        const uint32_t route[] = {session, WiFi.gatewayIP(), WiFi.dnsIP(0), WiFi.dnsIP(1)};
        if (memcmp(route,timeRoute_,sizeof(route))) {
            memcpy(timeRoute_,route,sizeof(route));
            ntp_dns::poll(0,"",now);
            ntp_dns::poll(1,"",now);
        }
        timeRouteCheck_ = now + 2000;
    }
    const char* server = connected ? operation_.ntpServer : "";
    const char* fallback = connected ? profiles_.ntpFallback : "";
    if (*server && !strcmp(server, fallback)) fallback = !strcmp(server, "pool.ntp.org") ? "162.159.200.123" : "pool.ntp.org";
    const auto first = ntp_dns::poll(0,server,now);
    const auto second = ntp_dns::poll(1,*server ? fallback : "",now);
    const uint32_t peers[] = {first ? first : second, first && first != second ? second : 0};
    if (!memcmp(peers,timePeers_,sizeof(peers))) return;
    if (timePeers_[0]) esp_sntp_stop();
    memcpy(timePeers_,peers,sizeof(peers));
    if (!peers[0]) return;
    static_assert(SNTP_MAX_SERVERS >= 2, "SNTP needs a second server slot");
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    for (unsigned i = 0; i < 2; ++i) {
        ip_addr_t address{};
        ip_addr_set_ip4_u32(&address,peers[i]);
        esp_sntp_setserver(i,&address);
    }
    sntp_set_time_sync_notification_cb(ntpReply);
    esp_sntp_init();
#else
    (void)connected;
#endif
}

void Runtime::ntpReply(timeval* value) {
#ifdef ESP_PLATFORM
    // The pinned lwIP calls the notification synchronously in its UDP receive callback.
    const auto* peer = ip_current_src_addr();
    if (!ip_current_input_netif() || !IP_IS_V4(peer) || ip_addr_isany(peer)
        || !value || value->tv_sec < static_cast<time_t>(kEarliestUtc)
        || static_cast<uint64_t>(value->tv_sec) > kLatestUtc || value->tv_usec < 0 || value->tv_usec >= 1000000) return;
    if (!ip_addr_cmp(peer, sntp_getserver(0)) && !ip_addr_cmp(peer, sntp_getserver(1))) return;
    auto& owner = runtime();
    const uint64_t now = nowMs();
    const uint64_t rtc = esp_rtc_get_time_us();
    portENTER_CRITICAL(&owner.utcLock_);
    owner.utcAtAnchorMs_ = static_cast<uint64_t>(value->tv_sec) * 1000 + value->tv_usec / 1000;
    owner.calendarSource_ = "ntp";
    owner.calendarWindowMs_ = kTimeWindowMs;
    rememberCalendar(owner.utcAtAnchorMs_, rtc);
    owner.anchorMs_ = owner.ntpSyncMs_ = now;
    owner.ntpPeer_ = ip4_addr_get_u32(ip_2_ip4(peer));
    portEXIT_CRITICAL(&owner.utcLock_);
#else
    (void)value;
#endif
}

void Runtime::applyTime() {
    TimeRequest request{};
    {
        const Lock lock(mutex_, 0);
        if (!lock) return;
        waitingForUtcClose_ = false;
        if (!timeRequest_.deadlineMs || timeRequest_.result != TimeResult::Pending
            || nowMs() >= timeRequest_.deadlineMs) return;
        request = timeRequest_;
    }
    waitingForUtcClose_ = !stopMqtt();
    // Even a partial shutdown invalidated both route bindings.
    reload_.store(true);
    const Lock lock(mutex_);
    if (!lock) { waitingForUtcClose_ = true; return; }
    if (waitingForUtcClose_ || timeRequest_.deadlineMs != request.deadlineMs || timeRequest_.seconds != request.seconds
        || nowMs() >= request.deadlineMs) return;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return;
#endif
    const timeval time{static_cast<time_t>(request.seconds), 0};
    timeRequest_.result = TimeResult::Failed;
    if (settimeofday(&time, nullptr) != 0) return;
    const uint64_t now = nowMs();
#ifdef ESP_PLATFORM
    const uint64_t rtc = esp_rtc_get_time_us();
#endif
    portENTER_CRITICAL(&utcLock_);
    utcAtAnchorMs_ = request.seconds * 1000;
    calendarSource_ = "owner";
    calendarWindowMs_ = kTimeWindowMs;
#ifdef ESP_PLATFORM
    rememberCalendar(utcAtAnchorMs_, rtc);
#endif
    ntpPeer_ = 0;
    ntpSyncMs_ = 0;
    anchorMs_ = now;
    portEXIT_CRITICAL(&utcLock_);
    timeRequest_.result = TimeResult::Applied;
    ota::ownerTime(request.seconds, now);
}

void Runtime::reportTime() {
    bool applied = false;
    {
        const Lock lock(mutex_, 0);
        if (!lock || !timeRequest_.deadlineMs || (timeRequest_.result == TimeResult::Pending
            && nowMs() < timeRequest_.deadlineMs)) return;
        applied = timeRequest_.result == TimeResult::Applied;
        timeRequest_ = {};
    }
    console_->println(applied ? "OK UTC" : "ERR UTC");
}

Status Runtime::importIdentity(const char* expectedPublicKey) {
    if (!bound_ || !fsMounted_ || strlen(expectedPublicKey) != 64) return Status::Unavailable;
    const Lock lock(mutex_);
    if (!lock) return Status::Unavailable;
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return Status::Unavailable;
#endif
    if (store_.load().identity != Status::Empty) return Status::ReadOnly;
    // MeshCore IdentityStore stream encoding is public key followed by private key.
    File legacy = SPIFFS.open("/identity/_main.id", FILE_READ);
    uint8_t material[PRV_KEY_SIZE + PUB_KEY_SIZE]{};
    if (!legacy || legacy.size() != sizeof(material)
        || legacy.read(material + PRV_KEY_SIZE, PUB_KEY_SIZE) != PUB_KEY_SIZE
        || legacy.read(material, PRV_KEY_SIZE) != PRV_KEY_SIZE) {
        wipe(material, sizeof(material));
        return Status::Unavailable;
    }
    char key[65]{};
    hexText(material + PRV_KEY_SIZE, key);
    Status result = Status::Foreign;
    if (strcmp(key, expectedPublicKey) == 0 && mesh::LocalIdentity::validatePrivateKey(material)) {
        mesh::LocalIdentity original;
        original.readFrom(material, sizeof(material));
        if (matchingIdentity(original)) result = store_.provisionIdentity(material, sizeof(material));
    }
    wipe(material, sizeof(material));
    return result;
}

void Runtime::writeConsoleStatus() {
    NetworkState network{};
    readNetwork(network);
    char address[sizeof(" ip=255.255.255.255")]{};
    if (network.ipv4) {
        const uint32_t ip = network.ipv4;
        snprintf(address, sizeof(address), " ip=%u.%u.%u.%u",
                 unsigned(ip & 255), unsigned((ip >> 8) & 255),
                 unsigned((ip >> 16) & 255), unsigned(ip >> 24));
    }

    RadioState observed{};
    const char* tx = "";
    const char* repeater = "";
    if (radioState_ && xQueuePeek(radioState_, &observed, 0) == pdTRUE) {
        tx = observed.txArmed ? " tx=ARMED" : " tx=LOCKED";
        repeater = observed.repeater ? " repeater=on" : " repeater=off";
    }

    SettingsView saved{};
    char config[sizeof(" config_revision=18446744073709551615 apply=unconfigured write_id=") + 32]{};
    const Status configStatus = settings(saved);
    if (configStatus == Status::Ok || configStatus == Status::Empty) {
        snprintf(config, sizeof(config), " config_revision=%llu apply=%s%s%.32s",
                 static_cast<unsigned long long>(saved.values.revision), saved.applyState,
                 saved.lastWriteId[0] ? " write_id=" : "", saved.lastWriteId);
    }

    char reply[kUsbStatusBufferBytes];
    const int length = snprintf(reply, sizeof(reply),
        "%s %s boot=%s uptime_ms=%llu reset_reason=%d wifi=%s%s mqtt=%s"
        " queue_raw=%u queue_packet=%u queue_ingress=%u%s%s%s layout=%s mesh_access=%s\r\n",
        kVersion, kBuildId, bootId_, static_cast<unsigned long long>(nowMs()),
        static_cast<int>(esp_reset_reason()), wifiLabel(network.wifi), address, mqttLabel(network.mqtt),
        network.raw, network.packets, unsigned(uxQueueMessagesWaiting(events_)),
        tx, repeater, config, bound_ ? "recognized" : "unavailable",
        access::configured() ? "ready" : access::mode() == access::Mode::Fresh ? "fresh" : "guard");
#if NODUS_ALPHA_USB_TX_DIAG
    ++statusFrameWrites_[static_cast<size_t>(writeConsoleFrame(reply, length))];
#else
    writeConsoleFrame(reply, length);
#endif
}

void Runtime::writeConsoleResources() {
    const auto freeBytes = heap_caps_get_free_size(kInternalHeapCaps);
    const auto minFreeBytes = heap_caps_get_minimum_free_size(kInternalHeapCaps);
    const auto largestFree = heap_caps_get_largest_free_block(kInternalHeapCaps);
    const auto consoleStack = uxTaskGetStackHighWaterMark(nullptr);
    const auto httpdStack = https_.httpdStackLowWaterBytes();
    char net[sizeof("4294967295")] = "N/A";
    const auto low = netStackMin_.load();
    if (low != UINT32_MAX) snprintf(net, sizeof(net), "%u", unsigned(low));
    const char* deliveryMemory = delivery_ ? (deliveryExternal_ ? "psram" : "internal") : "unavailable";

    char httpd[sizeof("4294967295")] = "N/A";
    if (httpdStack != UINT32_MAX) snprintf(httpd, sizeof(httpd), "%u", unsigned(httpdStack));

    char reply[kUsbStatusBufferBytes];
    const int length = snprintf(reply, sizeof(reply),
        "%s %s resources boot=%s uptime_ms=%llu internal_free_bytes=%u internal_min_free_bytes=%u"
        " console_stack_min_bytes=%u httpd_stack_min_bytes=%s internal_largest_free_bytes=%u delivery_memory=%s net_stack_min_bytes=%s\r\n",
        kVersion, kBuildId, bootId_, static_cast<unsigned long long>(nowMs()),
        unsigned(freeBytes), unsigned(minFreeBytes), unsigned(consoleStack), httpd,
        unsigned(largestFree), deliveryMemory, net);
    writeConsoleFrame(reply, length);
}

void Runtime::writeConsoleMemory() {
    constexpr uint32_t psram = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
    char reply[kUsbStatusBufferBytes];
    const int length = snprintf(reply, sizeof(reply),
        "%s %s memory boot=%s internal_free_bytes=%u internal_total_bytes=%u"
        " psram_free_bytes=%u psram_total_bytes=%u\r\n",
        kVersion, kBuildId, bootId_,
        unsigned(heap_caps_get_free_size(kInternalHeapCaps)), unsigned(heap_caps_get_total_size(kInternalHeapCaps)),
        unsigned(heap_caps_get_free_size(psram)), unsigned(heap_caps_get_total_size(psram)));
    writeConsoleFrame(reply, length);
}

void Runtime::writeConsoleMqttStatus() {
    NetworkState network{};
    const bool fresh = readNetwork(network);
    char reply[kUsbStatusBufferBytes];
    const int length = fresh
        ? snprintf(reply, sizeof(reply),
            "%s %s mqtt-status boot=%s sample_uptime_ms=%llu mqtt=%s attempt=%llu rejection=%s rejected_attempt=%llu\r\n",
            kVersion, kBuildId, bootId_, static_cast<unsigned long long>(network.sampleMs), mqttLabel(network.mqtt),
            static_cast<unsigned long long>(network.mqttAttempts), mqttRejectionLabel(network.mqttRejection),
            static_cast<unsigned long long>(network.mqttRejectedAttempt))
        : snprintf(reply, sizeof(reply), "%s %s mqtt-status boot=%s mqtt=unavailable\r\n", kVersion, kBuildId, bootId_);
    writeConsoleFrame(reply, length);
}

void Runtime::writeConsoleWebIdentity(bool address) {
#ifdef ESP_PLATFORM
    const auto length = webCertLength_.load(std::memory_order_acquire);
    if (!webLeafSha_[0] && length && publicIdentitySha256_[0]) {
        mbedtls_x509_crt leaf;
        mbedtls_x509_crt_init(&leaf);
        if (mbedtls_x509_crt_parse(&leaf, reinterpret_cast<const uint8_t*>(webCert_), length) == 0) {
            uint8_t digest[SHA256::HASH_SIZE];
            SHA256 hash;
            hash.update(leaf.raw.p, leaf.raw.len);
            hash.finalize(digest, sizeof(digest));
            hexText(digest, webLeafSha_, true);
        }
        mbedtls_x509_crt_free(&leaf);
    }
#endif
    char reply[kUsbStatusBufferBytes];
    if (address) {
        const char* name = webLeafSha_[0] ? https_.localName() : "";
        const int length = *name
            ? snprintf(reply, sizeof(reply), "%s %s web-address boot=%s leaf_sha256=%s host=%s\r\n",
                       kVersion, kBuildId, bootId_, webLeafSha_, name)
            : snprintf(reply, sizeof(reply), "ERR web address unavailable\r\n");
        writeConsoleFrame(reply, length);
        return;
    }
    const int written = webLeafSha_[0] && publicIdentitySha256_[0]
        ? snprintf(reply, sizeof(reply), "%s %s web-identity boot=%s origin_id_sha256=%s leaf_sha256=%s\r\n",
                   kVersion, kBuildId, bootId_, publicIdentitySha256_, webLeafSha_)
        : snprintf(reply, sizeof(reply), "ERR web identity unavailable\r\n");
    writeConsoleFrame(reply, written);
}

void Runtime::writeConsolePublicIdentity() {
    char reply[kUsbStatusBufferBytes];
    const int length = bootId_[0] && publicIdentitySha256_[0]
        ? snprintf(reply, sizeof(reply), "%s %s public-identity boot=%s origin_id_sha256=%s\r\n",
                   kVersion, kBuildId, bootId_, publicIdentitySha256_)
        : snprintf(reply, sizeof(reply), "ERR public identity unavailable\r\n");
    writeConsoleFrame(reply, length);
}

#if NODUS_ALPHA_USB_TX_DIAG
void Runtime::writeConsoleUsbTx() {
    const auto count = [this](ConsoleFrameWrite result) {
        return unsigned(statusFrameWrites_[static_cast<size_t>(result)]);
    };
    char reply[kUsbStatusBufferBytes];
    const int length = snprintf(reply, sizeof(reply),
        "%s %s usb-tx boot=%s status_full_return=%u status_zero_return=%u"
        " status_short_return=%u status_format_rejected=%u\r\n",
        kVersion, kBuildId, bootId_, count(ConsoleFrameWrite::Full), count(ConsoleFrameWrite::Zero),
        count(ConsoleFrameWrite::Short), count(ConsoleFrameWrite::FormatRejected));
    writeConsoleFrame(reply, length);
}
#endif

ConsoleFrameWrite Runtime::writeConsoleFrame(const char (&reply)[kUsbStatusBufferBytes], int length) {
    if (length <= 0 || static_cast<size_t>(length) >= sizeof(reply)) return ConsoleFrameWrite::FormatRejected;
    // Submit once. Some HWCDC paths may buffer the rest of a short write internally.
    const auto requested = static_cast<size_t>(length);
    const auto returned = console_->write(reinterpret_cast<const uint8_t*>(reply), requested);
    if (returned >= requested) return ConsoleFrameWrite::Full;
    return returned == 0 ? ConsoleFrameWrite::Zero : ConsoleFrameWrite::Short;
}

Status Runtime::usbName(const char* command, bool echo) {
    MeshRequest request{};
    MeshView reply{};
    request.action = MeshAction::UsbName;
    if (strlen(command) >= sizeof(request.command)) return Status::Invalid;
    strcpy(request.command,command);
    const auto result = mesh(request,reply,"",0);
    if (echo && result.status == Status::Ok) console_->println(reply.reply);
    return result.status;
}

void Runtime::command(char* line) {
#if NODUS_ALPHA_OLED
    if (sleepState() != OledSleepState::Idle) return;
#endif
    const bool webFrame = !strncmp(line, "@W1", 3);
    if (!webFrame) webGrant_.expires = 0;
    if (*line == '@') {
        char binding[288]{}, reply[kUsbStatusBufferBytes]{};
        RadioState radio{};
        bool clean = false;
        const auto id = deviceId();
        if (bound_ && fsMounted_ && signingIdentity_ && publicIdentitySha256_[0] && webLeafSha_[0] &&
            access::nonzero(id.bytes,6) && radioState_ && xQueuePeek(radioState_,&radio,0) == pdTRUE && radio.active) {
            const int n = snprintf(binding,sizeof(binding),"%02x%02x%02x%02x%02x%02x %s %s %s %s %s",
                id.bytes[0],id.bytes[1],id.bytes[2],id.bytes[3],id.bytes[4],id.bytes[5],
                kVersion,kBuildId,bootId_,publicIdentitySha256_,webLeafSha_);
            if (n <= 0 || size_t(n) >= sizeof(binding)) binding[0] = 0;
            const Lock lock(mutex_);
            if (lock && !radio.txArmed && !radio.repeater && !wifiTrial_ && !restartPending_.load()) {
                const auto snapshot = store_.load();
                clean = snapshot.identity == Status::Ok && snapshot.identityHealth == Health::Normal &&
                    snapshot.config.status == Status::Empty && snapshot.configHealth != Health::RecoveryRequired &&
                    !snapshot.rollbackConfig && !snapshot.migrationPending;
            }
        }
        if (webFrame) {
            access::cancelUsb();
            console_->println(usbWeb(line, binding, reply, sizeof(reply)) ? reply : "@W1 blocked");
        } else if (access::usb(line,binding,nowMs(),clean,reply,sizeof(reply)) && *reply) {
            console_->println(reply);
        }
        return;
    }
    access::cancelUsb();
    if (!strcmp(line,"get repeat") || repeatWrite(line)) {
        if (usbName(line,true) != Status::Ok) console_->println("Error: not confirmed, check get repeat");
        return;
    }
    if (!strcmp(line,"get name") || nameWrite(line)) {
        const auto status = usbName(line,true);
        if (status != Status::Ok) console_->println(status == Status::Invalid ?
            "Error, bad name" : "Error: not confirmed, check get name");
        return;
    }
    constexpr char token[] = "nodus alpha token ";
    constexpr char time[] = "nodus alpha time ";
    constexpr char config[] = "nodus alpha config ";
    constexpr char initial[] = "nodus alpha init-wifi ";
    constexpr char recovery[] = "nodus alpha recover-wifi ";
    constexpr char import[] = "nodus alpha import-identity ";
    if (strncmp(line, token, sizeof(token) - 1) == 0) {
        const char* arguments = line + sizeof(token) - 1;
        const char* separator = strchr(arguments, ' ');
        const size_t bootLength = strlen(bootId_);
        const bool bootMatches = bootLength != 0 && separator
            && static_cast<size_t>(separator - arguments) == bootLength
            && memcmp(arguments, bootId_, bootLength) == 0;
        const char* key = bootMatches ? separator + 1 : nullptr;
        bool allowed = false;
        {
            const Lock lock(mutex_);
#if NODUS_ALPHA_OLED
            if (sleepState() != OledSleepState::Idle) return;
#endif
            allowed = lock && key && gate_.unlock(key, strlen(key), nowMs());
        }
        if (allowed) wakeWeb_.store(true);
        console_->println(allowed ? "OK edit window" : "ERR token");
    } else if (strncmp(line, "nodus alpha reset-web-password ", sizeof("nodus alpha reset-web-password ") - 1) == 0) {
        const char* expectedBoot = line + sizeof("nodus alpha reset-web-password ") - 1;
        const Lock lock(mutex_);
        const bool ok = lock && *bootId_ && !strcmp(expectedBoot, bootId_) && storeCredentialLocked(WebCredential{});
        console_->println(ok ? "OK web password reset" : "ERR web password reset");
    } else if (strncmp(line, "nodus alpha wake-web ", 21) == 0) {
        const bool sameBoot = bootId_[0] && !strcmp(line + 21, bootId_);
        if (sameBoot) wakeWeb_.store(true);
        console_->println(sameBoot ? "OK web wake" : "ERR web wake");
    } else if (strncmp(line, time, sizeof(time) - 1) == 0) {
        if (!queueTime(line + sizeof(time) - 1)) console_->println("ERR UTC");
    } else if (strncmp(line, config, sizeof(config) - 1) == 0 || strncmp(line, initial, sizeof(initial) - 1) == 0) {
        const bool initializing = strncmp(line, initial, sizeof(initial) - 1) == 0;
        const char* json = line + (initializing ? sizeof(initial) : sizeof(config)) - 1;
        const size_t bootLength = strlen(bootId_);
        const bool sameBoot = !initializing || (bootLength && !strncmp(json, bootId_, bootLength) && json[bootLength] == ' ');
        if (initializing && sameBoot) json += bootLength + 1;
        SettingsDraft draft{};
        uint64_t revision = 0;
        SettingsView out{};
        const bool valid = sameBoot && parseSettingsDraft(json, strlen(json), draft, revision);
        Status result = Status::Invalid;
        if (valid) {
            RadioState state{};
            const bool initialSafe = !initializing || (!revision && publicKey_[0] && draft.hasOperation
                && !draft.config.operation.txAllowed && !draft.config.repeater
                && !draft.config.operation.meshcoretelEnabled && !draft.config.operation.customEnabled
                && radioState_ && xQueuePeek(radioState_, &state, 0) == pdTRUE && !state.txArmed && !state.repeater);
            if (initialSafe && revision == 0) {
                // Older Installer sends the chosen name with the first Config.
                // Validate the entire network draft first, without holding the
                // storage mutex while the radio owner commits the name.
                result = change(draft, revision, false, out);
                if (result == Status::Ok) {
                    char command[sizeof(draft.config.nodeName) + 9];
                    snprintf(command,sizeof(command),"set name %s",draft.config.nodeName);
                    result = usbName(command,false);
                }
                if (result == Status::Ok) result = change(draft, revision, true, out);
            } else if (initialSafe) {
                result = change(draft, revision, true, out);
            }
        }
        wipe(&draft, sizeof(draft));
        console_->print("Config status ");
        console_->println(static_cast<unsigned>(result));
    } else if (strncmp(line, recovery, sizeof(recovery) - 1) == 0) {
        const char* json = line + sizeof(recovery) - 1;
        WifiRecoveryDraft draft{};
        uint64_t revision = 0;
        const bool valid = parseWifiRecoveryDraft(json, strlen(json), draft, revision);
        const auto result = valid ? recoverWifi(draft, revision) : Status::Invalid;
        wipe(&draft, sizeof(draft));
        console_->print("Config status ");
        console_->println(static_cast<unsigned>(result));
    } else if (strcmp(line, "nodus alpha tx arm") == 0 || strcmp(line, "nodus alpha tx lock") == 0) {
        const bool arm = !strcmp(line, "nodus alpha tx arm");
        if (arm && !access::configured()) { console_->println("ERR setup required"); return; }
        txRequest_.store(arm ? TxRequest::Arm : TxRequest::Lock);
        console_->println("TX request queued, check status");
    } else if (strcmp(line, "advert") == 0 || strcmp(line, "advert flood") == 0) {
        RadioState state{};
        uint8_t idle = 0;
        const bool queued = radioState_ && xQueuePeek(radioState_, &state, 0) == pdTRUE && state.active
            && state.txArmed && advertRequest_.compare_exchange_strong(idle, strcmp(line, "advert") == 0 ? 1 : 2);
        console_->println(queued ? "Advert queued" : "ERR advert unavailable");
    } else if (strncmp(line, import, sizeof(import) - 1) == 0) {
        const Status result = importIdentity(line + sizeof(import) - 1);
        if (result == Status::Ok) console_->println("OK identity copied, restart required");
        else console_->println("ERR identity retained");
    } else if (strcmp(line, "nodus info") == 0 || strcmp(line, "nodus alpha status") == 0) {
        writeConsoleStatus();
    } else if (strcmp(line, "nodus alpha resources") == 0) {
        writeConsoleResources();
    } else if (strcmp(line, "nodus alpha memory") == 0) {
        writeConsoleMemory();
    } else if (strcmp(line, "nodus alpha mqtt-status") == 0) {
        writeConsoleMqttStatus();
    } else if (strcmp(line, "nodus alpha web-identity") == 0) {
        writeConsoleWebIdentity();
    } else if (strcmp(line, "nodus alpha web-address") == 0) {
        writeConsoleWebIdentity(true);
    } else if (strcmp(line, "nodus alpha public-identity") == 0) {
        writeConsolePublicIdentity();
#if NODUS_ALPHA_USB_TX_DIAG
    } else if (strcmp(line, "nodus alpha usb-tx") == 0) {
        writeConsoleUsbTx();
#endif
    } else if (*line) {
        console_->println("ERR command");
    }
}

void Runtime::pollConsole() {
    const auto now = nowMs();
    auto discard = [&]() {
        wipe(line_,lineLength_+1);
        lineLength_ = 0;
        discardLine_ = true;
        webGrant_.expires = 0;
        access::cancelUsb();
    };
    if (lineLength_ && (now-lastByte_ >= 2000 || now-firstByte_ >= 10000)) discard();
    for (size_t budget = 0; budget < 96 && console_->available(); ++budget) {
        const int byte = console_->read();
        if (byte < 0) return;
        if (byte == '\r' || byte == '\n') {
            if (!discardLine_ && lineLength_) command(line_);
            wipe(line_,lineLength_+1);
            lineLength_ = 0;
            discardLine_ = false;
        } else if (byte == 0 || lineLength_ == sizeof(line_) - 1 ||
                   (lineLength_ >= 511 && line_[0] == '@')) {
            discard();
        } else if (!discardLine_) {
            if (!lineLength_) firstByte_ = now;
            lastByte_ = now;
            line_[lineLength_++] = static_cast<char>(byte);
            line_[lineLength_] = '\0';
        }
    }
}

void Runtime::runConsole() {
    for (;;) {
        if (networkStartFailed_.exchange(false)) console_->println("Nodus alpha: network task unavailable");
        if (webStartFailed_.exchange(false)) console_->println("Nodus alpha: HTTPS lifecycle task unavailable");
        reportTime();
        access::consoleTick();
        char receipt[64]{};
        if (access::takeReceipt(receipt,sizeof(receipt))) console_->println(receipt);
        pollConsole();
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void Runtime::sampleNetwork() {
    const auto wifi = wifi_.snapshot().phase;
    const auto custom = mqtt_.snapshot();
    const auto tel = publicMqtt_.snapshot();
    const auto& mqtt = operation_.meshcoretelEnabled ? tel : custom;
    const auto* publicQueue = delivery_ ? &delivery_->meshcoretel.counters() : nullptr;
    NetworkState state{nowMs(), wifi == WifiPhase::Connected ? static_cast<uint32_t>(WiFi.localIP()) : 0,
        delivery_ ? unsigned(delivery_->raw.size()) : 0,
        delivery_ ? unsigned(delivery_->packets.size()) : 0, wifi, mqtt.phase,
        mqtt.connectionAttempts, mqtt.lastRejectionAttempt, mqtt.lastRejection,
        publicConfigFault_ ? MqttPhase::Blocked : tel.phase, customConfigFault_ ? MqttPhase::Blocked : custom.phase,
        deliveryDrops_.load(), publicDiscarded_ + (publicQueue ? publicQueue->expired + publicQueue->droppedOldest
            + delivery_->primaryRaw.counters().expired + delivery_->primaryRaw.counters().droppedOldest : 0),
        customUnknown_, publicUnknown_, tel.acknowledged, 0
#if NODUS_ALPHA_OLED
        , mqtt.pending, mqtt.inFlight, storageDisplay_
#endif
        , {}, {}, wifi_.activeProfile()
    };
    const char* path = operation_.customTransport == storage::BrokerTransport::Tcp ? "TCP"
        : operation_.customTransport == storage::BrokerTransport::Wss ? "WSS" : "TLS";
    const auto transport = [path](storage::BrokerService service) {
        return service == storage::BrokerService::Custom ? path : service == storage::BrokerService::MeshCoreTel ? "TCP" : "WSS";
    };
    state.publicBroker = brokerStatus(tel, transport(destinations_.service[0]), routes_[0].events, publicConfigFault_, destinations_.service[0]);
    state.customBroker = brokerStatus(custom, transport(destinations_.service[1]), routes_[1].events, customConfigFault_, destinations_.service[1]);
    for (size_t slot = 0; slot < 2; ++slot) {
        auto& broker = slot ? state.customBroker : state.publicBroker;
        memcpy(broker.region, routes_[slot].region, sizeof(broker.region));
        broker.analyzer = network::analyzerFormat(destinations_.service[slot], operation_, destinations_);
    }
#ifdef ESP_PLATFORM
    if (state.ipv4) state.rssi = WiFi.RSSI();
#endif
    if (networkState_) xQueueOverwrite(networkState_, &state);
}

bool Runtime::readNetwork(NetworkState& state) const {
    if (!networkState_ || xQueuePeek(networkState_, &state, 0) != pdTRUE) return false;
    if (nowMs() - state.sampleMs <= kNetworkStateAgeMs) return true;
    // Keep the last queue counts and withhold the old connectivity and IPv4.
    state.wifi = WifiPhase::Waiting;
    state.mqtt = MqttPhase::Waiting;
    if (state.meshcoretel != MqttPhase::Disabled) state.meshcoretel = MqttPhase::Waiting;
    if (state.custom != MqttPhase::Disabled) state.custom = MqttPhase::Waiting;
    state.rssi = 0;
    state.ipv4 = 0;
    return false;
}

bool Runtime::otaDevice(ota::Device& out) {
    if (!access::configured() || access::busy()) return false;
    const Lock lock(mutex_);
    RadioState state{};
    if (!lock || !fsMounted_ || !bound_ || !publicKey_[0] || !radioState_ ||
        xQueuePeek(radioState_, &state, 0) != pdTRUE || !state.active || !state.sampleMs ||
        nowMs() - state.sampleMs > 3000 || !state.revision || state.revision != networkRevision_) return false;
    const auto snap = store_.load();
    if (snap.identity != Status::Ok || snap.identityHealth != Health::Normal || snap.config.status != Status::Ok ||
        snap.configHealth != Health::Normal || snap.config.revision != state.revision || snap.rollbackConfig ||
        snap.migrationPending || snap.trustHealth != Health::Normal ||
        (snap.trust.status != Status::Ok && snap.trust.status != Status::Empty)) return false;
    const auto fem = static_cast<storage::RadioFrontEnd>(state.frontEnd);
    if (fem != storage::RadioFrontEnd::Gc1109 && fem != storage::RadioFrontEnd::Kct8103l) return false;
    uint32_t psramBytes = 0;
#ifdef ESP_PLATFORM
    // The catalog describes the chip capacity. The allocator also reserves bytes for its metadata.
    if (psramFound()) psramBytes = esp_spiram_get_size();
#endif
    out.board = {fem == storage::RadioFrontEnd::Gc1109 ? "heltec-v4-gc1109" : "heltec-v4-kct8103l",
                 snap.config.value.schema, psramBytes};
    out.floors = snap.trust.value;
    out.trustRevision = snap.trust.revision;
    return ota::fromHex(publicIdentitySha256_, out.identity, sizeof(out.identity));
}

bool Runtime::otaTrust(const storage::Trust& floors, uint64_t revision) {
    const Lock lock(mutex_);
    if (!lock) return false;
    return store_.advanceTrust(floors, revision) == Status::Ok;
}

void Runtime::restoreCalendar() {
#ifdef ESP_PLATFORM
    if (esp_reset_reason() != ESP_RST_SW) {
        retainedCalendar = {};
        return;
    }
    const auto evidence = retainedCalendar;
    const auto rtc = esp_rtc_get_time_us();
    if (evidence.magic != kCalendarMagic || evidence.checksum != calendarChecksum(evidence) ||
        evidence.utcMs / 1000 < kEarliestUtc || evidence.utcMs / 1000 > kLatestUtc ||
        !evidence.rtcUs || rtc < evidence.rtcUs) return;
    const uint64_t age = (rtc - evidence.rtcUs) / 1000;
    if (age >= kTimeWindowMs) return;
    const uint64_t utc = evidence.utcMs + age;
    if (utc / 1000 > kLatestUtc) return;
    const timeval tv{static_cast<time_t>(utc / 1000), static_cast<suseconds_t>((utc % 1000) * 1000)};
    if (settimeofday(&tv, nullptr) != 0) return;
    const auto now = nowMs();
    portENTER_CRITICAL(&utcLock_);
    utcAtAnchorMs_ = utc;
    anchorMs_ = now;
    calendarSource_ = "retained";
    calendarWindowMs_ = kTimeWindowMs - age;
    portEXIT_CRITICAL(&utcLock_);
#endif
}

void Runtime::run() {
    restoreCalendar();
#if defined(ESP_PLATFORM) && NODUS_ALPHA_OLED
    reconcilePanelHistory();
#endif
    uint64_t nextTemperatureMs = 0;
    uint64_t nextStackSample = 0;
    if (fsMounted_) {
        const auto certBytes = readPem("/nodus-web.crt", webCert_);
        webKeyLength_ = readPem("/nodus-web.key", webKey_);
        https_.setIdentity({reinterpret_cast<const uint8_t*>(webCert_), certBytes,
                            reinterpret_cast<const uint8_t*>(webKey_), webKeyLength_});
        // The console can read the certificate and its accepted DNS names from this point.
        webCertLength_.store(certBytes, std::memory_order_release);
    }
    if (webCertLength_ && webKeyLength_) {
        const bool started = xTaskCreatePinnedToCore(webEntry, "nodus_https", 8192, this,
                                                     tskIDLE_PRIORITY, nullptr, 0) == pdPASS;
        if (!started) webStartFailed_.store(true);
#if NODUS_ALPHA_OLED
        webTaskStarted_ = started;
#endif
    }
    uint64_t retryFromMs = 0;
    uint32_t retryDelayMs = 1000;
    bool retryCleanup = false;
    for (;;) {
#if NODUS_ALPHA_OLED
        saveContrast();
        const auto sleep = sleepState();
        if (sleep != OledSleepState::Idle) {
            if (sleep == OledSleepState::Requested) stopForSleep();
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
#endif
        applyTime();
        if (waitingForUtcClose_) {
            // Resolve the original request before reloading either MQTT route.
            drainEvents();
            sampleNetwork();
            ota::networkHeartbeat();
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
#if NODUS_ALPHA_OLED
        if (sleepState() != OledSleepState::Idle) continue;
#endif
        const bool changedConfig = reload_.load();
        if ((changedConfig || (retryCleanup && nowMs() >= retryFromMs)) && !wifiTrialActive_.load()) {
            if (changedConfig) retryDelayMs = 1000;
            retryCleanup = !reload();
            if (retryCleanup) {
                retryFromMs = nowMs() + retryDelayMs;
                retryDelayMs = std::min<uint32_t>(retryDelayMs * 2, 60000);
            } else retryDelayMs = 1000;
        }
#if NODUS_ALPHA_OLED
        if (sleepState() != OledSleepState::Idle) continue;
#endif
        wifi_.tick(nowMs());
        serviceWifiTrial();
        const bool wifiConnected = wifi_.snapshot().phase == WifiPhase::Connected;
        const auto ipv4 = wifiConnected ? static_cast<uint32_t>(WiFi.localIP()) : 0;
        const bool routeChanged = mqttRouteIp_ && ipv4 != mqttRouteIp_;
        updateSntp(ipv4 && !routeChanged);
        mqttRouteIp_ = ipv4;
        // Deactivate the old HTTPS route before the SDK can wait for MQTT shutdown.
        if (!ipv4 || routeChanged) requestHttps();
        const uint64_t now = nowMs();
        mqtt::UtcTimestamp utc{};
        const bool haveTime = timestamp(now, utc);
        publicMqtt_.tick(now, ipv4 && !routeChanged, haveTime, mqttRouteAllowed, this);
        mqtt_.tick(nowMs(), ipv4 && !routeChanged, haveTime, mqttRouteAllowed, this);
        collectMqttCompletion();
        const uint64_t losses = queueLosses();
        drainEvents();
        publish();
        publishMeshCoreTel();
        deliveryDrops_ += static_cast<uint32_t>(queueLosses() - losses);
        if (now >= nextTemperatureMs) {
            temperature_.sample(now);
            nextTemperatureMs = now + McuTemperatureProbe::intervalMs;
        }
        sampleNetwork();
        if (now >= nextStackSample) {
            netStackMin_.store(uxTaskGetStackHighWaterMark(nullptr));
            nextStackSample = now + 5000;
        }
        ota::networkHeartbeat();
        if (wifiConnected) requestHttps();
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

} // namespace

float cachedMcuTemperature() { return runtime().cachedTemperature(); }
const char* firmwareVersion() { return kVersion; }
bool accessAvailable() { return runtime().accessAvailable(); }
uint64_t radioRevision() { return runtime().radioRevision(); }
bool persistRepeat(uint64_t revision, bool requested) {
    return runtime().persistRepeat(revision,requested);
}

bool migrateName(NodePrefs& active, bool (*adopt)(NodePrefs&,const char*)) {
    return runtime().upgradeName(active,adopt);
}
bool otaDevice(ota::Device& out) { return runtime().otaDevice(out); }
bool otaTrust(const storage::Trust& floors, uint64_t revision) { return runtime().otaTrust(floors, revision); }

bool verifiedUtcNow(time_t& out) {
    return runtime().utcSecondsAt(nowMs(), out);
}

bool start(Stream& console, mesh::LocalIdentity& identity, bool fsMounted) {
    return runtime().start(console, identity, fsMounted);
}

void pollRadio(NodePrefs& prefs, bool radioRunning, TxGate txGate, DiscardQueuedForwards discardForwards,
               const RadioHardware& hardware, MeshAccess meshAccess) {
    runtime().radio(prefs, radioRunning, txGate, discardForwards, hardware, meshAccess);
}

#if NODUS_ALPHA_OLED
void readOledSnapshot(OledSnapshot& out) { runtime().readOled(out); }
uint32_t oledPreferences() { return runtime().oledPreferences(); }
void recordOledProbe(uint8_t result) {
    // An ACK establishes presence, initialization and the first frame establish readiness.
    if (!result || panelState.load() == PanelState::Fault) panelState.store(PanelState::Fault);
    else panelState.store(result == 2 ? PanelState::NotDetected : PanelState::Unknown);
}
void recordOledPower(bool on) { panelState.store(on ? PanelState::On : PanelState::Off); }
void recordFirstOledFrame() {
    recordOledPower(true);
    firstOledFrameMs.store(static_cast<uint32_t>(nowMs()));
}
bool hasOledFrame() { return firstOledFrameMs.load() != 0; }
void storeOledContrast(uint8_t previous, uint8_t step) { runtime().queueContrast(previous, step); }
void requestOledSleep() { runtime().requestSleep(); }
void expireOledSleep() { runtime().expireSleep(); }
OledSleepState oledSleepState() { return runtime().sleepState(); }
#endif

} // namespace alpha
} // namespace nodus
