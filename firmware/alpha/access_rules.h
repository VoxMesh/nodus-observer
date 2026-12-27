#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace nodus {
namespace access {

enum class Mode : uint8_t { Guard, Fresh, Waiting, Sealed };
enum class Login : uint8_t { Deny, Key, Guest, Reader, Grant, Admin };

inline void clear(void* ptr, size_t count) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (count--) *p++ = 0;
}

struct Scrub {
    void* data;
    size_t size;
    ~Scrub() { clear(data, size); }
};

inline bool nonzero(const uint8_t* bytes, size_t n) {
    uint8_t bits = 0;
    for (size_t i = 0; i < n; ++i) bits |= bytes[i];
    return bits != 0;
}

inline bool common(const char* value) {
    if (!strcmp(value, "password")) return true;
#ifdef ADMIN_PASSWORD
    if (*ADMIN_PASSWORD && !strcmp(value, ADMIN_PASSWORD)) return true;
#endif
    return false;
}

inline bool individual(const char* value, const char* guest, const char* reader) {
    return *value && !common(value) && strcmp(value, guest) && strcmp(value, reader);
}

inline bool acceptable(const char* value, size_t n) {
    if (n < 12 || n > 15) return false;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = value[i];
        if (c < 0x21 || c > 0x7e || c == '"' || c == '\'' || c == '\\') return false;
    }
    return true;
}

// The packet may end exactly at the AES boundary, including a 12-byte login.
inline bool unpad(const uint8_t* bytes, size_t length, size_t header, size_t& count) {
    if (length < header || (length & 15)) return false;
    count = 0;
    while (header + count < length && bytes[header + count]) ++count;
    const size_t padding = length - header - count;
    return padding < 16 && !nonzero(bytes + header + count, padding);
}

inline bool decodeLogin(const uint8_t* bytes, size_t length, char (&value)[16]) {
    size_t n;
    if ((length != 16 && length != 32) || !unpad(bytes, length, 4, n) || n > 15) return false;
    memcpy(value, bytes + 4, n);
    value[n] = 0;
    return true;
}

inline bool equalSlot(const char* a, const char* b) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 16; ++i) diff |= uint8_t(a[i] ^ b[i]);
    return !diff;
}

// Both credentials and the received value have canonical zero-filled tails.
template<class Prefs>
Login authorize(Mode mode, const Prefs& p, const char (&value)[16],
                bool permanent, uint8_t permissions, uint32_t timestamp, uint32_t last) {
    if ((mode != Mode::Waiting && mode != Mode::Sealed) || timestamp <= last || common(value))
        return Login::Deny;
    if (!*value && permanent && mode == Mode::Sealed) return Login::Key;
    const bool admin = *value && equalSlot(value, p.password);
    const bool guest = equalSlot(value, p.guest_password);
    const bool reader = *value && equalSlot(value, p.ro_password);
    if (unsigned(admin) + guest + reader != 1) return Login::Deny;
    if (admin) {
        if (permanent && (permissions & 3) == 3) return Login::Admin;
        return Login::Grant;
    }
    if (permanent) return Login::Deny;
    return reader ? Login::Reader : Login::Guest;
}

inline bool hexDigit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline bool validPath(uint8_t path) {
    return path == 0xff || ((path >> 6) < 3 && (path & 63) * (1 + (path >> 6)) <= 64);
}

inline bool validRecord(const uint8_t* records, size_t index) {
    const uint8_t* p = records + 136 * index;
    if (!nonzero(p, 32) || !(p[32] & 3) || !validPath(p[39])) return false;
    for (size_t i = 0; i < index; ++i) if (!memcmp(records + 136*i, p, 32)) return false;
    return true;
}

// The worker owns staging and replacement. Any failure after creating T leaves
// the installation quarantined. No automatic restore from a previous file.
template<class Store>
bool commit(Store& fs, Mode from, bool prefs, bool firstAdmin) {
    if (from == Mode::Guard || (from == Mode::Fresh && !prefs) ||
        (firstAdmin != (!prefs && from == Mode::Waiting)) || !fs.prepared()) return false;
    const bool initial = from == Mode::Fresh || firstAdmin;
    if (from == Mode::Fresh && !fs.advance(Mode::Waiting)) return false;
    if (!initial && !fs.retire()) return false;
    if (!fs.publish() || !fs.verify()) return false;
    if (!initial && !fs.removePrevious()) return false;
    if (firstAdmin && !fs.advance(Mode::Sealed)) return false;
    return fs.complete();
}

} // namespace access
} // namespace nodus
