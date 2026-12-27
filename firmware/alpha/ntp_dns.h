#pragma once

#include <lwip/dns.h>
#include <lwip/tcpip.h>
#include <cstring>

namespace nodus {
namespace alpha {
namespace ntp_dns {

// A pair of NXDOMAIN replies makes the pinned SNTP client rotate names
// immediately. Resolve them separately and let SNTP rotate numeric peers only.
struct Peer {
    char host[64]{};
    uintptr_t ticket = 0;
    uint32_t reply = 0;
    bool done = false;
    // The following fields belong to the network task only.
    uint32_t address = 0;
    uint32_t retry = 30000;
    uint64_t due = 0;
};
static Peer peers[2];
static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;

static void resolved(const char*, const ip_addr_t* address, void* context) {
    const uintptr_t id = reinterpret_cast<uintptr_t>(context);
    Peer& peer = peers[id & 1];
    portENTER_CRITICAL(&lock);
    if (peer.ticket == id) {
        peer.reply = address && IP_IS_V4(address) ? ip4_addr_get_u32(ip_2_ip4(address)) : 0;
        peer.done = true;
    }
    portEXIT_CRITICAL(&lock);
}

static void lookup(void* context) {
    const uintptr_t id = reinterpret_cast<uintptr_t>(context);
    Peer& peer = peers[id & 1];
    char host[sizeof(peer.host)]{};
    portENTER_CRITICAL(&lock);
    if (peer.ticket == id) memcpy(host,peer.host,sizeof(host));
    portEXIT_CRITICAL(&lock);
    if (!host[0]) return;
    ip_addr_t address{};
    const auto rc = dns_gethostbyname_addrtype(host,&address,resolved,context,LWIP_DNS_ADDRTYPE_IPV4);
    if (rc != ERR_INPROGRESS) resolved(nullptr,rc == ERR_OK ? &address : nullptr,context);
}

// The callback carries a generation and slot, never a pointer into a task stack.
// Invalidating a route, changing a name or timing out invalidates late replies.
static uint32_t poll(unsigned slot, const char* name, uint64_t now) {
    static uintptr_t sequence = 0;
    Peer& peer = peers[slot];
    if (strcmp(peer.host,name)) {
        portENTER_CRITICAL(&lock);
        peer = Peer{};
        strlcpy(peer.host,name,sizeof(peer.host));
        portEXIT_CRITICAL(&lock);
    }
    if (!peer.host[0]) return 0;
    if (peer.ticket) {
        portENTER_CRITICAL(&lock);
        if (peer.done || now >= peer.due) {
            peer.address = peer.done ? peer.reply : 0;
            peer.ticket = 0;
        }
        portEXIT_CRITICAL(&lock);
        if (peer.ticket) return peer.address;
        peer.due = now + (peer.address ? 3600000 : peer.retry);
        peer.retry = peer.address ? 30000 : peer.retry < 450000 ? peer.retry * 2 : 900000;
    }
    if (now < peer.due) return peer.address;
    ip4_addr_t literal{};
    if (ip4addr_aton(peer.host,&literal)) {
        peer.due = UINT64_MAX;
        return peer.address = ip4_addr_get_u32(&literal);
    }
    sequence += 2;
    if (!sequence) sequence = 2;
    const auto id = sequence | slot;
    portENTER_CRITICAL(&lock);
    peer.done = false;
    peer.ticket = id;
    portEXIT_CRITICAL(&lock);
    peer.due = now + 20000;
    void* context = reinterpret_cast<void*>(id);
    if (tcpip_try_callback(lookup,context) != ERR_OK) resolved(nullptr,nullptr,context);
    return peer.address;
}

} // namespace ntp_dns
} // namespace alpha
} // namespace nodus
