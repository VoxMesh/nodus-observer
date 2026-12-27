#include "roughtime.h"

#include <WiFi.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <lwip/dns.h>
#include <lwip/tcpip.h>
#include <lwip/sockets.h>
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <memory>
#include <algorithm>
#include <atomic>

namespace nodus {
namespace roughtime {
namespace {

struct Provider { const char* host; uint8_t root[32]; };
// Published Ed25519 roots. A host or transport alias never counts as another operator.
constexpr Provider providers[kOperators] = {
    {"time.txryan.com", {0x88,0x15,0x63,0xc6,0x0f,0xf5,0x8f,0xbc,0xb5,0xfa,0x44,0x14,0x4c,0x16,0x1d,0x4d,
                         0xa6,0xf1,0x0a,0x9a,0x5e,0xb1,0x4f,0xf4,0xec,0x3e,0x0f,0x30,0x32,0x64,0xd9,0x60}},
    {"rough.time.nl", {0xbf,0x60,0xa2,0x7a,0xf8,0x60,0x2a,0xcc,0x73,0x95,0x63,0xf0,0x22,0x46,0x05,0x51,
                       0x77,0x80,0xe7,0x50,0x24,0x86,0x4b,0xf9,0xba,0x12,0x42,0x8f,0x5f,0xe4,0x6e,0x26}},
    {"roughtime.gnpk.zip", {0x9d,0xfb,0xd2,0xd0,0x3b,0x3c,0xab,0x76,0xd2,0x22,0x0c,0x03,0x9a,0x73,0x67,0xfb,
                            0x13,0xd4,0x8f,0xaf,0x0a,0xe5,0x6e,0x2e,0xa4,0x7b,0x89,0x20,0x9f,0xd0,0xad,0x23}}
};
uint64_t nowMs() { return static_cast<uint64_t>(esp_timer_get_time()) / 1000; }

struct Lookup {
    std::atomic<bool> pending{false};
    const char* host = nullptr;
    uint32_t address = 0;
};
Lookup lookups[kOperators]; // Late lwIP callbacks cannot refer to an expired worker stack.
void resolved(const char*, const ip_addr_t* address, void* context) {
    auto& lookup = *static_cast<Lookup*>(context);
    lookup.address = address && IP_IS_V4(address) ? ip4_addr_get_u32(ip_2_ip4(address)) : 0;
    lookup.pending.store(false);
}
void lookupOnTcpip(void* context) {
    auto& lookup = *static_cast<Lookup*>(context);
    ip_addr_t address{};
    const auto result = dns_gethostbyname_addrtype(lookup.host, &address, resolved, context, LWIP_DNS_ADDRTYPE_IPV4);
    if (result != ERR_INPROGRESS) resolved(nullptr, result == ERR_OK ? &address : nullptr, context);
}
bool resolve(size_t id, sockaddr_in& dest, uint64_t deadline, bool (*cancelled)()) {
    auto& lookup = lookups[id];
    if (lookup.pending.exchange(true)) return false;
    lookup.host = providers[id].host;
    if (tcpip_try_callback(lookupOnTcpip, &lookup) != ERR_OK) {
        lookup.pending.store(false);
        return false;
    }
    while (lookup.pending.load()) {
        if (nowMs() >= deadline || cancelled()) return false;
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    dest.sin_family = AF_INET;
    dest.sin_port = htons(5319);
    dest.sin_addr.s_addr = lookup.address;
    return lookup.address != 0;
}

struct Socket {
    int fd;
    ~Socket() { if (fd >= 0) close(fd); }
};
bool ready(int fd, uint64_t deadline, bool writing, bool (*cancelled)()) {
    while (!cancelled()) {
        const auto now = nowMs();
        if (now >= deadline) break;
        const auto left = std::min<uint64_t>(100, deadline - now);
        timeval wait{0, static_cast<long>(left * 1000)};
        fd_set set;
        FD_ZERO(&set);
        FD_SET(fd, &set);
        const int n = select(fd + 1, writing ? nullptr : &set, writing ? &set : nullptr, nullptr, &wait);
        if (n != 0) return n == 1;
    }
    return false;
}

bool receiveExact(int fd, uint8_t* out, size_t count, uint64_t deadline, bool (*cancelled)()) {
    while (count && ready(fd, deadline, false, cancelled)) {
        const auto n = recv(fd, out, count, 0);
        if (n <= 0) return false;
        out += n;
        count -= n;
    }
    return count == 0;
}

size_t exchange(const sockaddr_in& address, bool tcp, const Packet& query, Packet& response, uint64_t deadline,
                const uint8_t key[32], Interval& utc, bool (*cancelled)()) {
    Socket s{socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0)};
    if (s.fd < 0 || fcntl(s.fd, F_SETFL, O_NONBLOCK) < 0) return 0;
    if (connect(s.fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        if (errno != EINPROGRESS || !ready(s.fd, deadline, true, cancelled)) return 0;
        int error = 0;
        socklen_t len = sizeof(error);
        if (getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) return 0;
    }
    size_t written = 0;
    while (written < kPacketSize && ready(s.fd, deadline, true, cancelled)) {
        const auto n = send(s.fd, query.bytes + written, kPacketSize - written, 0);
        if (n <= 0 || (!tcp && n != kPacketSize)) return 0;
        written += n;
    }
    if (written != kPacketSize) return 0;
    if (!tcp) {
        uint8_t datagram[kPacketSize + 1];
        for (unsigned i = 0; i < 4 && ready(s.fd, deadline, false, cancelled); ++i) {
            const auto n = recv(s.fd, datagram, sizeof(datagram), 0);
            if (n <= 0) break;
            if (static_cast<size_t>(n) > kPacketSize) continue;
            memcpy(response.bytes, datagram, n);
            if (verify(query, response, n, key, utc)) return n;
        }
        return 0;
    }
    if (!receiveExact(s.fd, response.bytes, 12, deadline, cancelled) || memcmp(response.bytes, "ROUGHTIM", 8)) return 0;
    const auto* p = response.bytes + 8;
    if (p[2] || p[3]) return 0;
    const size_t n = p[0] | size_t(p[1]) << 8;
    if (!n || n > kPacketSize - 12 || !receiveExact(s.fd, response.bytes + 12, n, deadline, cancelled)) return 0;
    return verify(query, response, n + 12, key, utc) ? n + 12 : 0;
}

struct Packets { Packet query, previous, response; };
}

bool measure(Interval& utc, uint64_t& referenceMs, bool (*cancelled)()) {
    if (WiFi.status() != WL_CONNECTED) return false; // Wi-Fi supplies the ESP32-S3 RNG with RF entropy.
    std::unique_ptr<Packets, decltype(&heap_caps_free)> packets(static_cast<Packets*>(
        heap_caps_calloc(1, sizeof(Packets), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)), heap_caps_free);
    if (!packets) return false;
    size_t order[kOperators] = {0, 1, 2};
    for (size_t i = kOperators - 1; i > 0; --i) std::swap(order[i], order[esp_random() % (i + 1)]);
    Sample samples[kSamples]{};
    sockaddr_in addresses[kOperators]{};
    bool usedTcp[kOperators]{};
    size_t previousBytes = 0;
    const auto end = nowMs() + 45000;
    for (size_t i = 0; i < kSamples; ++i) {
        auto& sample = samples[i];
        const size_t id = order[i % kOperators];
        const auto& provider = providers[id];
        sample.operatorId = id;
        if (nowMs() >= end || cancelled() || WiFi.status() != WL_CONNECTED) return false;
        if (i < kOperators && !resolve(id, addresses[id], std::min(end, nowMs() + 4000), cancelled)) return false;
        bool accepted = false;
        for (int attempt = 0; attempt < 2; ++attempt) {
            const bool tcp = attempt == 0 ? usedTcp[id] : !usedTcp[id];
            uint8_t random[32];
            esp_fill_random(random, sizeof(random));
            if (!request(packets->query, provider.root, random, packets->previous, previousBytes)) return false;
            sample.sentMs = nowMs();
            const auto deadline = std::min(end, sample.sentMs + (tcp ? kMaxRttMs : 1500));
            const auto bytes = exchange(addresses[id], tcp, packets->query, packets->response, deadline,
                                        provider.root, sample.signedUtc, cancelled);
            sample.receivedMs = nowMs();
            if (!bytes) continue;
            if (sample.receivedMs > deadline || cancelled()) return false;
            memcpy(packets->previous.bytes, packets->response.bytes, bytes);
            previousBytes = bytes;
            usedTcp[id] = tcp;
            accepted = true;
            break;
        }
        if (!accepted) return false;
    }
    referenceMs = nowMs();
    return consensus(samples, referenceMs, utc);
}

} // namespace roughtime
} // namespace nodus
