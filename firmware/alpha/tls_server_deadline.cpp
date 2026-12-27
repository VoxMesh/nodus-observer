#include "tls_server_deadline.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <sys/select.h>

#include <esp_timer.h>
#ifdef ESP_PLATFORM
#include <lwip/sockets.h>
#include "../network/mqtt_uplink.h"
#endif
#include <esp_tls.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>

extern "C" int __real_esp_tls_server_session_create(esp_tls_cfg_server_t*, int, esp_tls_t*);
extern "C" int __real_mbedtls_ssl_handshake(mbedtls_ssl_context*);

#ifdef ESP_PLATFORM
static_assert(sizeof(esp_tls_t) == 2592 && offsetof(esp_tls_t, ssl) == 0,
              "Unexpected ESP32-S3 ESP-TLS ABI");
#endif

namespace {

// The measured handshake reached ClientKeyExchange after 6.126 s.
// Allow remaining steps within the bounded 10 s trusted-GET acceptance window.
constexpr int64_t kHandshakeBudgetUs = 8000000;
constexpr int64_t kSocketWaitBudgetUs = 2000000;

struct ServerSession {
    mbedtls_ssl_context* ssl;
    int socket;
    int64_t startedUs;
};

// The alpha has one HTTPD server task. Calls from other tasks still use
// the SDK path, including MQTT client sessions.
std::atomic<TaskHandle_t> sessionOwner{nullptr};
ServerSession session{};

int64_t remainingUs(int64_t startedUs, int64_t budgetUs = kHandshakeBudgetUs) {
    const int64_t now = esp_timer_get_time();
    if (startedUs < 0 || now < startedUs) return 0;
    const int64_t elapsed = now - startedUs;
    return elapsed < budgetUs ? budgetUs - elapsed : 0;
}

struct HandshakeBio {
    void* context;
    mbedtls_ssl_send_t* send;
    mbedtls_ssl_recv_t* receive;
    mbedtls_ssl_recv_timeout_t* receiveTimeout;
    int64_t startedUs;

    static int write(void* data, const unsigned char* bytes, size_t size) {
        const auto& bio = *static_cast<HandshakeBio*>(data);
        if (!remainingUs(bio.startedUs)) return MBEDTLS_ERR_SSL_TIMEOUT;
        return bio.send(bio.context, bytes, size);
    }

    static int read(void* data, unsigned char* bytes, size_t size) {
        const auto& bio = *static_cast<HandshakeBio*>(data);
        if (!remainingUs(bio.startedUs)) return MBEDTLS_ERR_SSL_TIMEOUT;
        return bio.receive(bio.context, bytes, size);
    }
};

int waitForSocket(int socket, int64_t startedUs, int64_t totalBudgetUs, int64_t waitBudgetUs, bool write) {
    const int64_t waitStartedUs = esp_timer_get_time();
    for (;;) {
        const int64_t remaining = std::min(remainingUs(startedUs, totalBudgetUs),
                                           remainingUs(waitStartedUs, waitBudgetUs));
        if (!remaining) return MBEDTLS_ERR_SSL_TIMEOUT;
        timeval timeout{};
        timeout.tv_sec = remaining / 1000000;
        timeout.tv_usec = remaining % 1000000;
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(socket, &ready);
        const int count = select(socket + 1, write ? nullptr : &ready,
                                 write ? &ready : nullptr, nullptr, &timeout);
        if (count > 0) return 0;
        if (count == 0) return MBEDTLS_ERR_SSL_TIMEOUT;
        if (errno != EINTR) return write ? MBEDTLS_ERR_NET_SEND_FAILED : MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

int handshakeSteps(mbedtls_ssl_context& ssl, int socket, int64_t startedUs) {
    while (remainingUs(startedUs)) {
        if (ssl.state == MBEDTLS_SSL_HANDSHAKE_OVER) return 0;
        const int result = mbedtls_ssl_handshake_step(&ssl);
        if (result == 0) continue;
        if (result != MBEDTLS_ERR_SSL_WANT_READ && result != MBEDTLS_ERR_SSL_WANT_WRITE) return result;
        const int ready = waitForSocket(socket, startedUs, kHandshakeBudgetUs, kSocketWaitBudgetUs,
                                        result == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (ready != 0) return ready;
    }
    return MBEDTLS_ERR_SSL_TIMEOUT;
}

int boundedHandshake(const ServerSession& connection) {
    auto& ssl = *connection.ssl;
    const int socket = connection.socket;
    if (socket < 0 || socket >= FD_SETSIZE || !ssl.f_send || !ssl.f_recv) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (!remainingUs(connection.startedUs)) return MBEDTLS_ERR_SSL_TIMEOUT;
    const int flags = nodus::alpha::makeHttpsSocketNonblocking(socket);
    if (flags < 0) return MBEDTLS_ERR_NET_SOCKET_FAILED;

    HandshakeBio bio{ssl.p_bio, ssl.f_send, ssl.f_recv, ssl.f_recv_timeout, connection.startedUs};
    mbedtls_ssl_set_bio(&ssl, &bio, HandshakeBio::write, HandshakeBio::read, nullptr);
    const int result = handshakeSteps(ssl, socket, connection.startedUs);
    mbedtls_ssl_set_bio(&ssl, bio.context, bio.send, bio.receive, bio.receiveTimeout);
    if (!nodus::alpha::restoreHttpsSocketFlags(socket, flags)) return MBEDTLS_ERR_NET_SOCKET_FAILED;
    if (result == 0 && !remainingUs(connection.startedUs)) return MBEDTLS_ERR_SSL_TIMEOUT;
    return result;
}

} // namespace

namespace nodus {
namespace alpha {

int makeHttpsSocketNonblocking(int socket) {
    if (socket < 0 || socket >= FD_SETSIZE) return -1;
    const int flags = fcntl(socket, F_GETFL, 0);
    if (flags < 0 || fcntl(socket, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    return flags;
}

bool restoreHttpsSocketFlags(int socket, int flags) {
    return fcntl(socket, F_SETFL, flags) == 0;
}

int waitForHttpsSocket(int socket, int64_t startedUs, int64_t budgetUs, bool write) {
    const int ready = waitForSocket(socket, startedUs, budgetUs, budgetUs, write);
    // Socket readiness is advisory. Let other tasks run if TLS still cannot progress.
    if (ready == 0) vTaskDelay(1);
    return ready;
}

} // namespace alpha
} // namespace nodus

extern "C" int __wrap_esp_tls_server_session_create(esp_tls_cfg_server_t* configuration, int socket, esp_tls_t* tls) {
    const int64_t startedUs = esp_timer_get_time();
    const auto task = xTaskGetCurrentTaskHandle();
    TaskHandle_t expected = nullptr;
    if (!tls || !task || !sessionOwner.compare_exchange_strong(expected, task)) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
#ifdef ESP_PLATFORM
    // TLS and HTTPD write successive short records; send them without waiting for a delayed ACK.
    const int noDelay = 1;
    setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, &noDelay, sizeof(noDelay));
#endif
    session = {&tls->ssl, socket, startedUs};
    const int result = __real_esp_tls_server_session_create(configuration, socket, tls);
    sessionOwner.store(nullptr);
    return result;
}

extern "C" int __wrap_mbedtls_ssl_handshake(mbedtls_ssl_context* ssl) {
    const auto owner = sessionOwner.load();
    if (owner && owner == xTaskGetCurrentTaskHandle() && ssl == session.ssl) {
        return boundedHandshake(session);
    }
#ifdef ESP_PLATFORM
    nodus::network::noteMqttHandshake();
#endif
    return __real_mbedtls_ssl_handshake(ssl);
}
