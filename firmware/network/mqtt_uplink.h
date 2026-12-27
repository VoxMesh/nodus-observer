#pragma once

#include <atomic>
#ifndef ESP_PLATFORM
#include <mutex>
#endif
#include <memory>
#include <stddef.h>
#include <stdint.h>

#include <mqtt_client.h>
#include "mqtt_close.h"

namespace nodus {
namespace network {

constexpr size_t kMqttTopicCapacity = 128;
constexpr size_t kMqttPayloadCapacity = 1536;
constexpr size_t kMqttCaCapacity = 4096;
constexpr uint64_t kMqttMessageTtlMs = 120000;
constexpr uint8_t kMqttMaxPublishAttempts = 3;

struct TlsBroker {
    const char* host;
    uint16_t port;
    const char* username;
    const char* password;
    const char* caPem;
    const char* clientId;
};

struct MqttIdentityLogin {
    char username[68];
    char token[512];
};

struct MqttSessionOptions {
    const char* path = nullptr;
    bool (*issueLogin)(void*, MqttIdentityLogin&) = nullptr;
    void* loginOwner = nullptr;
    uint32_t refreshSeconds = 0;
    bool retainStatus = true;
};

enum class MqttMessageKind : uint8_t { Raw, Packet, Status };

struct MqttMessageView {
    const char* topic;
    const char* payload;
    size_t payloadLength;
    uint64_t eventSeq;
    uint64_t capturedAtMs;
    MqttMessageKind kind;
};

enum class MqttSubmit : uint8_t { Accepted, Disabled, Busy, Invalid, Expired };
enum class MqttOutcome : uint8_t { Acked, Expired, AttemptsExhausted, Stopped };

struct MqttCompletion {
    uint64_t eventSeq;
    MqttMessageKind kind;
    MqttOutcome outcome;
};

enum class MqttPhase : uint8_t { Disabled, Blocked, Connecting, Connected, Waiting, Cleanup };
enum class MqttStage : uint8_t { Idle, Start, Dns, Tcp, Tls, Upgrade, Login, Connected, Puback };
void noteMqttHandshake();
enum class MqttFault : uint8_t { None, Init, Start, LinkLost, Driver, Timeout, Outbox, Enqueue, Cleanup };
enum class MqttRejection : uint8_t {
    None, Transport, Certificate, UntrustedChain, PeerName, ChainAndName, BrokerAuthorization, BrokerRefused, Unknown
};

struct MqttSnapshot {
    MqttPhase phase;
    MqttFault fault;
    int lastDriverError;
    uint64_t connectionAttempts;
    uint64_t connections;
    uint64_t failures;
    uint64_t publishAttempts;
    uint64_t acknowledged;
    uint64_t expired;
    uint64_t dropped;
    uint32_t retryDelayMs;
    bool pending;
    bool inFlight;
    MqttRejection lastRejection = MqttRejection::None;
    uint64_t lastRejectionAttempt = 0;
    uint64_t retryAtMs = 0, lastAckMs = 0, lastFailureMs = 0;
    uint64_t lastPacketAckMs = 0, lastStatusAckMs = 0;
    MqttFault lastFault = MqttFault::None;
    MqttRejection lastFailureReason = MqttRejection::None;
    int lastFailureCode = 0;
    MqttStage stage = MqttStage::Idle, lastFailureStage = MqttStage::Idle;
};

// One network-owner task calls every public method, including destruction.
// It must run independently of the radio loop, Observer hooks and ISR. The SDK
// callback only hands atomic flags/IDs to that task. A successful stop ends the
// SDK callback lifetime before the object may be destroyed or reconfigured.
class MqttUplink {
public:
    using MonotonicClock = uint64_t (*)();
    using RouteAdmission = bool (*)(void*);

    // The optional clock uses the same milliseconds as submit() and tick().
    // The owner supplies it when SDK calls can delay a send or finish a retry cleanup.
    explicit MqttUplink(MonotonicClock clock = nullptr) : clock_(clock) {}
    ~MqttUplink();
    MqttUplink(const MqttUplink&) = delete;
    MqttUplink& operator=(const MqttUplink&) = delete;

    // Copies inputs without SDK calls. Stop an existing client before changing
    // configuration. Both username/password may be absent for anonymous MQTT.
    bool configure(const TlsBroker& broker, esp_mqtt_transport_t transport = MQTT_TRANSPORT_OVER_SSL,
                   const MqttSessionOptions& options = {}, bool* retryAllocation = nullptr);
    MqttSubmit submit(const MqttMessageView& message, uint64_t monotonicMs);

    // The owner supplies this explicit admission after establishing and setting
    // usable system UTC for TLS certificate validation. No time source or time
    // proof is implemented here. False closes the connection and clears outbox.
    // Optional admission rechecks owner state before opening a client and after reading the native outbox.
    void tick(uint64_t monotonicMs, bool wifiConnected, bool tlsTimeVerified,
              RouteAdmission admit = nullptr, void* owner = nullptr);
    bool pollCompletion(MqttCompletion& completion);
    bool stop();
    MqttSnapshot snapshot() const {
        auto result = state_;
        result.stage = stage_.load();
        return result;
    }

private:
    static esp_err_t onEvent(esp_mqtt_event_handle_t event);
    bool destroyClient();
    void settlePuback(uint64_t now);
    void start(uint64_t now);
    void fail(uint64_t now, MqttFault fault);
    void startRetryDelay(uint64_t now, MqttFault fault);
    void complete(MqttOutcome outcome);
    void clearConfiguration();
    void selectReceiver();
    void rememberRefusal();
    struct Hold {
        uint8_t receiver[32]{};
        uint64_t until = 0;
        uint32_t next = 0;
    };
    Hold holds_[4]{};
    uint8_t receiver_[32]{};
    uint64_t overflowUntil_ = 0;
    uint64_t lastTick_ = 0;

    const MonotonicClock clock_;
    char host_[128]{};
    char username_[65]{};
    char password_[65]{};
    std::unique_ptr<char[]> caPem_;
    std::unique_ptr<MqttIdentityLogin> login_;
    MqttSessionOptions session_{};
    char path_[49]{};
    uint64_t refreshAtMs_ = 0;
    char clientId_[65]{};
    uint16_t port_ = 0;
    esp_mqtt_transport_t transport_ = MQTT_TRANSPORT_OVER_SSL;
    bool configured_ = false;
    esp_mqtt_client_handle_t client_ = nullptr;
    bool clientNeedsStop_ = false;
#if defined(ESP_PLATFORM) || defined(NODUS_CLOSE_MODEL)
    MqttClose close_;
#endif
    std::atomic<esp_mqtt_client_handle_t> callbackClient_{nullptr};
    std::atomic<bool> connected_{false};
    std::atomic<MqttStage> stage_{MqttStage::Idle};
    std::atomic<bool> failed_{false};
    // One callback producer and one owner. Never hold this across an SDK call.
    struct AckSlot {
#ifdef ESP_PLATFORM
        portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
        void lock() { portENTER_CRITICAL(&mux); }
        void unlock() { portEXIT_CRITICAL(&mux); }
#else
        std::mutex mux;
        void lock() { mux.lock(); }
        void unlock() { mux.unlock(); }
#endif
        int expected = -1; // 0 only while enqueue is returning its ID.
        int received = -1;
        uint64_t arrived = 0;
    } ack_;
    std::atomic<int> driverError_{0};
    // A later transport error can replace diagnostics, but cannot undo a broker refusal.
    std::atomic<bool> authorizationRefused_{false};
    std::atomic<MqttRejection> driverRejection_{MqttRejection::None};

    char topic_[kMqttTopicCapacity]{};
    char payload_[kMqttPayloadCapacity]{};
    size_t payloadLength_ = 0;
    uint64_t eventSeq_ = 0;
    uint64_t capturedAt_ = 0;
    MqttMessageKind kind_ = MqttMessageKind::Raw;
    uint8_t attempts_ = 0;
    int messageId_ = -1;
    uint64_t phaseAt_ = 0;
    uint64_t publishedAt_ = 0;
    uint32_t nextRetryMs_ = 500;
    MqttFault retryAfterCleanup_ = MqttFault::None;
    bool completionReady_ = false;
    MqttCompletion completion_{};
    MqttSnapshot state_{};
};

}  // namespace network
}  // namespace nodus
