#include "mqtt_uplink.h"

#include <mbedtls/x509.h>
#include <SHA256.h>
#include <stdio.h>
#include <string.h>
#include <new>
#ifdef ESP_PLATFORM
#include <esp_transport.h>
#include <lwip/netdb.h>
#include <lwip/sockets.h>
#endif

namespace nodus {
namespace network {
#include "mqtt_close.inc"
namespace {

#ifdef ESP_PLATFORM
// Set only on this client's SDK task between BEFORE_CONNECT and CONNACK.
// No host, topic, credentials or packet data are captured.
thread_local std::atomic<MqttStage>* connectingStage = nullptr;
thread_local unsigned transportDepth = 0;
#endif
constexpr uint32_t kConnectTimeoutMs = 15000;
constexpr uint32_t kAckTimeoutMs = 10000;
constexpr uint32_t kMaxRetryMs = 30000;
// This is our retry policy, independent of any broker's account limits.
constexpr uint32_t kAuthRetryMs = 15 * 60 * 1000;
constexpr uint32_t kMaxAuthRetryMs = 60 * 60 * 1000;

void clear(char* bytes, size_t length) {
    volatile char* destination = bytes;
    for (size_t i = 0; i < length; ++i) destination[i] = 0;
}

size_t boundedLength(const char* value, size_t capacity) {
    if (!value) return 0;
    size_t length = 0;
    while (length < capacity && value[length] != 0) ++length;
    return length;
}

bool printable(const char* value, size_t capacity, bool required) {
    const size_t length = boundedLength(value, capacity);
    if ((required && length == 0) || length == capacity) return false;
    for (size_t i = 0; i < length; ++i) {
        if (value[i] < 32 || value[i] > 126) return false;
    }
    return true;
}

bool alphaNumeric(char value) {
    return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z')
        || (value >= '0' && value <= '9');
}

bool validHost(const char* value) {
    const size_t length = boundedLength(value, 128);
    if (length == 0 || length == 128) return false;
    size_t label = 0;
    for (size_t i = 0; i < length; ++i) {
        if (value[i] == '.') {
            if (label == 0 || !alphaNumeric(value[i - 1])) return false;
            label = 0;
        } else {
            if ((!alphaNumeric(value[i]) && !(value[i] == '-' && label != 0)) || label == 63) return false;
            ++label;
        }
    }
    return label != 0 && alphaNumeric(value[length - 1]);
}

bool validTopic(const char* topic) {
    if (!printable(topic, kMqttTopicCapacity, true)) return false;
    return !strchr(topic, '+') && !strchr(topic, '#');
}

MqttRejection classifyRejection(const esp_mqtt_error_codes_t* error) {
    if (!error) return MqttRejection::Unknown;
    if (error->error_type == MQTT_ERROR_TYPE_CONNECTION_REFUSED) {
        switch (error->connect_return_code) {
            case MQTT_CONNECTION_REFUSE_BAD_USERNAME:
            case MQTT_CONNECTION_REFUSE_NOT_AUTHORIZED:
                return MqttRejection::BrokerAuthorization;
            case MQTT_CONNECTION_REFUSE_PROTOCOL:
            case MQTT_CONNECTION_REFUSE_ID_REJECTED:
            case MQTT_CONNECTION_REFUSE_SERVER_UNAVAILABLE:
                return MqttRejection::BrokerRefused;
            default:
                return MqttRejection::Unknown;
        }
    }
    if (error->error_type != MQTT_ERROR_TYPE_TCP_TRANSPORT) return MqttRejection::Unknown;

    const auto flags = static_cast<uint32_t>(error->esp_tls_cert_verify_flags);
    if (flags == UINT32_MAX) return MqttRejection::Transport; // No verification result.
    const bool chain = (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0;
    const bool name = (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) != 0;
    if (chain && name) return MqttRejection::ChainAndName;
    if (chain) return MqttRejection::UntrustedChain;
    if (name) return MqttRejection::PeerName;
    return flags ? MqttRejection::Certificate : MqttRejection::Transport;
}

}  // namespace

MqttUplink::~MqttUplink() {
    stop();
}

void MqttUplink::clearConfiguration() {
    clear(host_, sizeof(host_));
    clear(username_, sizeof(username_));
    clear(password_, sizeof(password_));
    caPem_.reset();
    session_ = {};
    path_[0] = 0;
    refreshAtMs_ = 0;
    clear(clientId_, sizeof(clientId_));
    port_ = 0;
}

// An explicit reload can dispose of the SDK client before the next tick.
// Keep the embargo for this receiver even across A -> B -> A configuration changes.
void MqttUplink::selectReceiver() {
    SHA256 hash;
    for (const char* p = host_; *p; ++p) {
        const char ch = *p >= 'A' && *p <= 'Z' ? *p - 'A' + 'a' : *p;
        hash.update(&ch,1);
    }
    hash.update(&port_,sizeof(port_));
    hash.update(&transport_,sizeof(transport_));
    const char* path = transport_ == MQTT_TRANSPORT_OVER_WSS && !path_[0] ? "/" : path_;
    hash.update(path,strlen(path)+1);
    const uint8_t issued = session_.issueLogin != nullptr;
    hash.update(&issued,1);
    // Token refresh is not a new account. The JWT client ID identifies the signing node.
    const char* user = issued ? clientId_ : username_;
    hash.update(user,strlen(user)+1);
    hash.update(password_,strlen(password_)+1);
    hash.finalize(receiver_,sizeof(receiver_));
    state_.retryAtMs = overflowUntil_;
    for (const auto& entry : holds_) {
        if (entry.until > state_.retryAtMs && !memcmp(receiver_,entry.receiver,sizeof(receiver_))) {
            state_.retryAtMs = entry.until;
            nextRetryMs_ = entry.next;
        }
    }
}

void MqttUplink::rememberRefusal() {
    Hold* candidate = nullptr;
    for (auto& entry : holds_) {
        if (!memcmp(receiver_,entry.receiver,sizeof(receiver_))) {
            candidate = &entry;
            break;
        }
        if (!candidate || entry.until < candidate->until) candidate = &entry;
    }
    // Never evict a live embargo silently. Saturation affects this line only.
    if (candidate->until > phaseAt_ && candidate->until > overflowUntil_ &&
        memcmp(receiver_,candidate->receiver,sizeof(receiver_))) overflowUntil_ = candidate->until;
    memcpy(candidate->receiver,receiver_,sizeof(receiver_));
    candidate->until = state_.retryAtMs;
    candidate->next = nextRetryMs_;
}

bool MqttUplink::configure(const TlsBroker& broker, esp_mqtt_transport_t transport, const MqttSessionOptions& options, bool* retryAllocation) {
    if (retryAllocation) *retryAllocation = false;
    const char* path = options.path;
    if (path && (transport != MQTT_TRANSPORT_OVER_WSS || path[0] != '/' || !printable(path, sizeof(path_), true))) return false;
    if (options.issueLogin && (transport != MQTT_TRANSPORT_OVER_WSS || !options.loginOwner
        || !options.refreshSeconds || (broker.username && broker.username[0]) || (broker.password && broker.password[0]))) return false;
    if (client_ || state_.pending || completionReady_ || !validHost(broker.host)
        || broker.port == 0 || !printable(broker.username, sizeof(username_), false)
        || !printable(broker.password, sizeof(password_), false)
        || !printable(broker.clientId, sizeof(clientId_), true)) return false;
    const size_t userLength = boundedLength(broker.username, sizeof(username_));
    const size_t passwordLength = boundedLength(broker.password, sizeof(password_));
    const size_t caLength = boundedLength(broker.caPem, kMqttCaCapacity);
    if ((userLength == 0) != (passwordLength == 0)) return false;
    if (transport == MQTT_TRANSPORT_OVER_TCP) {
        if (caLength) return false;
    } else if ((transport != MQTT_TRANSPORT_OVER_SSL && transport != MQTT_TRANSPORT_OVER_WSS)
               || !caLength || caLength == kMqttCaCapacity
               || strncmp(broker.caPem, "-----BEGIN CERTIFICATE-----", 27) != 0
               || !strstr(broker.caPem, "-----END CERTIFICATE-----")) return false;

    std::unique_ptr<char[]> ca(caLength ? new(std::nothrow) char[caLength + 1] : nullptr);
    if (caLength && !ca) {
        if (retryAllocation) *retryAllocation = true;
        return false;
    }
    if (caLength) memcpy(ca.get(), broker.caPem, caLength + 1);
    clearConfiguration();
    caPem_ = std::move(ca);
    session_ = options;
    if (path) memcpy(path_, path, strlen(path) + 1);
    session_.path = path_[0] ? path_ : nullptr;
    memcpy(host_, broker.host, strlen(broker.host) + 1);
    if (userLength) memcpy(username_, broker.username, userLength + 1);
    if (passwordLength) memcpy(password_, broker.password, passwordLength + 1);
    transport_ = transport;
    memcpy(clientId_, broker.clientId, strlen(broker.clientId) + 1);
    port_ = broker.port;
    configured_ = true;
    state_.phase = MqttPhase::Blocked;
    state_.fault = MqttFault::None;
    state_.lastRejection = MqttRejection::None;
    state_.lastRejectionAttempt = 0;
    state_.retryDelayMs = 0;
    state_.retryAtMs = state_.lastFailureMs = state_.lastAckMs = 0;
    state_.lastPacketAckMs = state_.lastStatusAckMs = 0;
    state_.lastFault = MqttFault::None;
    state_.lastFailureReason = MqttRejection::None;
    state_.lastFailureCode = 0;
    nextRetryMs_ = 500;
    selectReceiver();
    return true;
}

MqttSubmit MqttUplink::submit(const MqttMessageView& message, uint64_t now) {
    if (!configured_) return MqttSubmit::Disabled;
    if (state_.pending || completionReady_) return MqttSubmit::Busy;
    if (!validTopic(message.topic) || !message.payload || message.payloadLength == 0
        || message.payloadLength > sizeof(payload_) || message.eventSeq == 0
        || (message.kind != MqttMessageKind::Raw && message.kind != MqttMessageKind::Packet
            && message.kind != MqttMessageKind::Status)) {
        return MqttSubmit::Invalid;
    }
    if (now - message.capturedAtMs >= kMqttMessageTtlMs) return MqttSubmit::Expired;
    memcpy(topic_, message.topic, strlen(message.topic) + 1);
    memcpy(payload_, message.payload, message.payloadLength);
    payloadLength_ = message.payloadLength;
    eventSeq_ = message.eventSeq;
    capturedAt_ = message.capturedAtMs;
    kind_ = message.kind;
    attempts_ = 0;
    state_.pending = true;
    return MqttSubmit::Accepted;
}

void noteMqttHandshake() {
#ifdef ESP_PLATFORM
    if (connectingStage) connectingStage->store(MqttStage::Tls);
#endif
}

#ifdef ESP_PLATFORM
extern "C" {
decltype(lwip_getaddrinfo) __real_lwip_getaddrinfo;
decltype(lwip_connect) __real_lwip_connect;
decltype(esp_transport_connect) __real_esp_transport_connect;

int __wrap_lwip_getaddrinfo(const char* name, const char* service, const addrinfo* hints, addrinfo** result) {
    if (connectingStage) connectingStage->store(MqttStage::Dns);
    return __real_lwip_getaddrinfo(name, service, hints, result);
}

int __wrap_lwip_connect(int fd, const sockaddr* address, socklen_t length) {
    if (connectingStage) connectingStage->store(MqttStage::Tcp);
    return __real_lwip_connect(fd, address, length);
}

int __wrap_esp_transport_connect(esp_transport_handle_t transport, const char* host, int port, int timeout) {
    if (!connectingStage) return __real_esp_transport_connect(transport, host, port, timeout);
    ++transportDepth;
    const int result = __real_esp_transport_connect(transport, host, port, timeout);
    --transportDepth;
    // WSS opens TLS as its nested transport, then upgrades the outer socket.
    if (result >= 0 && connectingStage) connectingStage->store(transportDepth ? MqttStage::Upgrade : MqttStage::Login);
    return result;
}
}
#endif

esp_err_t MqttUplink::onEvent(esp_mqtt_event_handle_t event) {
    if (!event || !event->user_context) return ESP_OK;
    auto& owner = *static_cast<MqttUplink*>(event->user_context);
    if (owner.callbackClient_.load() != event->client) return ESP_OK;
    switch (event->event_id) {
#ifdef ESP_PLATFORM
    case MQTT_EVENT_BEFORE_CONNECT:
        connectingStage = &owner.stage_;
        break;
#endif
    case MQTT_EVENT_CONNECTED:
        owner.stage_.store(MqttStage::Connected);
#ifdef ESP_PLATFORM
        connectingStage = nullptr;
#endif
        owner.connected_.store(true);
        break;
    case MQTT_EVENT_DISCONNECTED:
#ifdef ESP_PLATFORM
        connectingStage = nullptr;
#endif
        owner.connected_.store(false);
        owner.failed_.store(true);
        break;
    case MQTT_EVENT_ERROR: {
#ifdef ESP_PLATFORM
        connectingStage = nullptr;
#endif
        const auto* error = event->error_handle;
        const auto rejection = classifyRejection(error);
        if (rejection == MqttRejection::BrokerAuthorization) owner.authorizationRefused_.store(true);
        if (rejection != MqttRejection::Unknown || owner.driverRejection_.load() == MqttRejection::None) {
            int code = 0;
            if (error && error->error_type == MQTT_ERROR_TYPE_TCP_TRANSPORT) code = error->esp_tls_last_esp_err;
            if (error && error->error_type == MQTT_ERROR_TYPE_CONNECTION_REFUSED) code = error->connect_return_code;
            owner.driverError_.store(code);
            owner.driverRejection_.store(rejection);
        }
        owner.failed_.store(true);
        break;
    }
    case MQTT_EVENT_PUBLISHED:
        owner.stage_.store(MqttStage::Puback);
        if (event->msg_id > 0) {
            const auto arrival = owner.clock_ ? owner.clock_() : 0;
            auto& ack = owner.ack_;
            ack.lock();
            if (owner.callbackClient_.load() == event->client && ack.received < 0 &&
                (ack.expected == 0 || ack.expected == event->msg_id)) {
                ack.received = event->msg_id;
                ack.arrived = arrival;
            }
            ack.unlock();
        }
        break;
    default:
        break;
    }
    return ESP_OK;
}

void MqttUplink::settlePuback(uint64_t now) {
    if (!state_.inFlight) return;
    ack_.lock();
    const bool match = ack_.received == messageId_ && messageId_ > 0;
    if (match) {
        if (clock_) now = ack_.arrived;
        ack_.received = ack_.expected = -1;
    }
    ack_.unlock();
    if (match) {
        state_.lastAckMs = now;
        if (kind_ == MqttMessageKind::Packet) state_.lastPacketAckMs = now;
        if (kind_ == MqttMessageKind::Status) state_.lastStatusAckMs = now;
        complete(MqttOutcome::Acked);
    }
}

bool MqttUplink::destroyClient() {
#if defined(ESP_PLATFORM) || defined(NODUS_CLOSE_MODEL)
    if (clientNeedsStop_) {
        if (!close_.poll(clock_ ? clock_() : lastTick_)) {
            state_.phase = MqttPhase::Cleanup;
            state_.fault = MqttFault::Cleanup;
            return false;
        }
        clientNeedsStop_ = false;
    }
#endif
    // A matching PUBACK can arrive between entering Cleanup and SDK task exit.
    // Keep the original message ID until all callbacks from this client have ended.
    if (!clientNeedsStop_ && state_.inFlight) settlePuback(clock_ ? clock_() : lastTick_);
    callbackClient_.store(nullptr);
    messageId_ = -1;
    state_.inFlight = false;
    // Keep the handle and its configuration until the SDK confirms task shutdown.
#if !defined(ESP_PLATFORM) && !defined(NODUS_CLOSE_MODEL)
    if (clientNeedsStop_) clientNeedsStop_ = esp_mqtt_client_stop(client_) != ESP_OK;
#endif
    const bool incomplete = clientNeedsStop_ || (client_ && esp_mqtt_client_destroy(client_) != ESP_OK);
    // Preserve the callback result even when Wi-Fi loss or TTL expiry initiates teardown.
    const auto rejection = driverRejection_.exchange(MqttRejection::None);
    if (rejection != MqttRejection::None) {
        state_.lastDriverError = driverError_.exchange(0);
        state_.lastRejection = rejection;
        state_.lastRejectionAttempt = state_.connectionAttempts;
    }
    connected_.store(false);
    failed_.store(false);
    ack_.lock();
    ack_.received = ack_.expected = -1;
    ack_.unlock();
    if (incomplete) {
        state_.phase = MqttPhase::Cleanup;
        state_.fault = MqttFault::Cleanup;
        return false;
    }
    client_ = nullptr;
    if (login_) {
        clear(reinterpret_cast<char*>(login_.get()), sizeof(*login_));
        login_.reset();
    }
    refreshAtMs_ = 0;
    return true;
}

void MqttUplink::complete(MqttOutcome outcome) {
    completion_ = {eventSeq_, kind_, outcome};
    completionReady_ = true;
    if (outcome == MqttOutcome::Acked) ++state_.acknowledged;
    else if (outcome == MqttOutcome::Expired) ++state_.expired;
    else ++state_.dropped;
    state_.pending = false;
    state_.inFlight = false;
    messageId_ = -1;
    payloadLength_ = 0;
    clear(topic_, sizeof(topic_));
    clear(payload_, sizeof(payload_));
}

void MqttUplink::fail(uint64_t now, MqttFault fault) {
    state_.lastFailureStage = stage_.load();
    ++state_.failures;
    if (!destroyClient()) {
        retryAfterCleanup_ = fault;
        return;
    }
    startRetryDelay(now, fault);
}

void MqttUplink::startRetryDelay(uint64_t now, MqttFault fault) {
    state_.phase = MqttPhase::Waiting;
    state_.fault = fault;
    // The SDK may take longer to close the old client than the backoff itself.
    phaseAt_ = clock_ ? clock_() : now;
    const bool rejected = state_.lastRejectionAttempt == state_.connectionAttempts;
    state_.lastFailureMs = phaseAt_;
    state_.lastFault = fault;
    state_.lastFailureReason = rejected ? state_.lastRejection : MqttRejection::None;
    state_.lastFailureCode = rejected ? state_.lastDriverError : 0;
    const bool auth = authorizationRefused_.load();
    const uint32_t cap = auth ? kMaxAuthRetryMs : kMaxRetryMs;
    if (auth && nextRetryMs_ < kAuthRetryMs) nextRetryMs_ = kAuthRetryMs;
    if (nextRetryMs_ > cap) nextRetryMs_ = cap;
    // Distribute repeated attempts across devices, including at the upper bound.
    uint32_t seed = static_cast<uint32_t>(phaseAt_ ^ state_.connectionAttempts);
    for (const char* byte = clientId_; *byte; ++byte) seed = (seed ^ static_cast<uint8_t>(*byte)) * 16777619u;
    const uint32_t spread = nextRetryMs_ == 500 ? 0 : nextRetryMs_ / 4;
    const uint32_t floor = nextRetryMs_ == cap ? cap - spread : nextRetryMs_;
    state_.retryDelayMs = floor + seed % (spread + 1);
    state_.retryAtMs = phaseAt_ + state_.retryDelayMs;
    nextRetryMs_ = nextRetryMs_ < cap / 2 ? nextRetryMs_ * 2 : cap;
    if (auth) {
        rememberRefusal();
        authorizationRefused_.store(false);
    }
}

void MqttUplink::start(uint64_t now) {
    stage_.store(MqttStage::Start);
    esp_mqtt_client_config_t config{};
    // ESP-MQTT in IDF 4.4 applies the WebSocket request path when it parses the URI.
    // The SDK copies it during init. Credentials remain separate MQTT fields.
    char uri[sizeof(host_) + sizeof(path_) + sizeof("wss://:65535")];
    if (transport_ == MQTT_TRANSPORT_OVER_WSS) {
        snprintf(uri, sizeof(uri), "wss://%s:%u%s", host_, unsigned(port_), path_[0] ? path_ : "/");
        config.uri = uri;
    } else {
        config.host = host_;
        config.port = port_;
        config.transport = transport_;
    }
    config.client_id = clientId_;
    config.username = username_[0] ? username_ : nullptr;
    config.password = password_[0] ? password_ : nullptr;
    config.cert_pem = caPem_.get();
    config.skip_cert_common_name_check = false;
    config.disable_auto_reconnect = true;
    config.protocol_ver = MQTT_PROTOCOL_V_3_1_1;
    config.keepalive = 30;
    config.network_timeout_ms = 5000;
    config.message_retransmit_timeout = kAckTimeoutMs;
    config.buffer_size = 1024;
    config.out_buffer_size = 2048;
    config.event_handle = onEvent;
    config.user_context = this;
    driverError_.store(0);
    authorizationRefused_.store(false);
    driverRejection_.store(MqttRejection::None);
    ++state_.connectionAttempts;
    state_.retryAtMs = 0;
    if (session_.issueLogin) {
        login_.reset(new(std::nothrow) MqttIdentityLogin{});
        if (!login_ || !session_.issueLogin(session_.loginOwner, *login_)) {
            fail(now, MqttFault::Init);
            return;
        }
        config.username = login_->username;
        config.password = login_->token;
        refreshAtMs_ = now + static_cast<uint64_t>(session_.refreshSeconds) * 1000;
    }
    client_ = esp_mqtt_client_init(&config);
    if (!client_) {
        fail(now, MqttFault::Init);
        return;
    }
    callbackClient_.store(client_);
#if defined(ESP_PLATFORM) || defined(NODUS_CLOSE_MODEL)
    const auto started = close_.start(client_);
#else
    const auto started = esp_mqtt_client_start(client_);
#endif
    if (started != ESP_OK) {
        fail(now, MqttFault::Start);
        return;
    }
    clientNeedsStop_ = true;
    state_.phase = MqttPhase::Connecting;
    state_.fault = MqttFault::None;
    state_.retryDelayMs = 0;
    phaseAt_ = now;
}

void MqttUplink::tick(uint64_t now, bool wifiConnected, bool tlsTimeVerified, RouteAdmission admit, void* owner) {
    if (!configured_) return;
    lastTick_ = now;
    if (state_.phase == MqttPhase::Cleanup) {
        if (!destroyClient()) return;
        const auto retryFault = retryAfterCleanup_;
        retryAfterCleanup_ = MqttFault::None;
        if (retryFault != MqttFault::None || authorizationRefused_.load()) {
            startRetryDelay(now, retryFault == MqttFault::None ? MqttFault::LinkLost : retryFault);
            now = phaseAt_;
        }
    }

    // Settle a matching PUBACK already reported by the SDK before expiring pending work.
    settlePuback(now);
    if (state_.pending && now - capturedAt_ >= kMqttMessageTtlMs) {
        const bool queuedInDriver = state_.inFlight;
        complete(MqttOutcome::Expired);
        if (queuedInDriver) {
            if (!destroyClient()) return;
            if (authorizationRefused_.load()) startRetryDelay(now, MqttFault::LinkLost);
        }
    }
    if (!wifiConnected || !tlsTimeVerified) {
        const bool hadClient = client_ != nullptr;
        if (!destroyClient()) return;
        if (hadClient && authorizationRefused_.load()) startRetryDelay(now, MqttFault::LinkLost);
        state_.phase = MqttPhase::Blocked;
        state_.fault = MqttFault::None;
        state_.retryDelayMs = 0;
        return;
    }
    if (failed_.exchange(false)) {
        fail(now, connected_.load() ? MqttFault::Driver : MqttFault::LinkLost);
        return;
    }
    if (state_.inFlight && now - publishedAt_ >= kAckTimeoutMs) {
        if (attempts_ == kMqttMaxPublishAttempts) complete(MqttOutcome::AttemptsExhausted);
        fail(now, MqttFault::Timeout);
        return;
    }
    if (client_ && !connected_.load()) {
        if (now - phaseAt_ >= kConnectTimeoutMs) fail(now, MqttFault::Timeout);
        return;
    }
    if (client_ && refreshAtMs_ && now >= refreshAtMs_ && !state_.inFlight) {
        if (!destroyClient()) return;
        if (authorizationRefused_.load()) startRetryDelay(now, MqttFault::LinkLost);
    }
    if (now < state_.retryAtMs) {
        state_.phase = MqttPhase::Waiting;
        return;
    }
    if (!client_) {
        // Expiry and cleanup above can wait in the SDK while the route or UTC changes.
        if (admit && !admit(owner)) {
            state_.phase = MqttPhase::Blocked;
            state_.fault = MqttFault::None;
            state_.retryDelayMs = 0;
            return;
        }
        start(clock_ ? clock_() : now);
        return;
    }
    if (state_.phase != MqttPhase::Connected) {
        ++state_.connections;
        state_.lastDriverError = 0;
        state_.lastRejection = MqttRejection::None;
        state_.lastRejectionAttempt = 0;
        nextRetryMs_ = 500;
    }
    state_.phase = MqttPhase::Connected;
    state_.fault = MqttFault::None;
    if (!state_.pending || state_.inFlight) return;
    if (attempts_ == kMqttMaxPublishAttempts) {
        complete(MqttOutcome::AttemptsExhausted);
        return;
    }
    const int outboxSize = esp_mqtt_client_get_outbox_size(client_);
    // The driver can wait here while a configuration write or link event completes.
    if ((admit && !admit(owner)) || !connected_.load() || failed_.load()) return;
    if (clock_) now = clock_();
    if (outboxSize != 0) {
        fail(now, MqttFault::Outbox);
        return;
    }
    if (now - capturedAt_ >= kMqttMessageTtlMs) {
        complete(MqttOutcome::Expired);
        return;
    }
    ack_.lock();
    ack_.received = -1;
    ack_.expected = 0;
    ack_.unlock();
    ++attempts_;
    ++state_.publishAttempts;
    messageId_ = esp_mqtt_client_enqueue(client_, topic_, payload_, static_cast<int>(payloadLength_),
                                         1, session_.retainStatus && kind_ == MqttMessageKind::Status, true);
    if (clock_) now = clock_();
    ack_.lock();
    ack_.expected = messageId_ > 0 ? messageId_ : -1;
    if (ack_.received != ack_.expected) ack_.received = -1;
    ack_.unlock();
    if (messageId_ <= 0) {
        fail(now, MqttFault::Enqueue);
        return;
    }
    state_.inFlight = true;
    publishedAt_ = now;
}

bool MqttUplink::pollCompletion(MqttCompletion& completion) {
    if (!completionReady_) return false;
    completion = completion_;
    completionReady_ = false;
    return true;
}

bool MqttUplink::stop() {
    // A failed destroy must not let tick reconnect with the stopped configuration.
    configured_ = false;
    retryAfterCleanup_ = MqttFault::None;
    if (!destroyClient()) return false;
    if (authorizationRefused_.load()) startRetryDelay(lastTick_, MqttFault::LinkLost);
    if (state_.pending) complete(MqttOutcome::Stopped);
    clearConfiguration();
    state_.phase = MqttPhase::Disabled;
    stage_.store(MqttStage::Idle);
    state_.retryAtMs = 0;
    state_.fault = MqttFault::None;
    state_.lastDriverError = 0;
    state_.lastRejection = MqttRejection::None;
    state_.lastRejectionAttempt = 0;
    state_.retryDelayMs = 0;
    return true;
}

}  // namespace network
}  // namespace nodus
