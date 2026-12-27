#include "web_access.h"
#include <esp_system.h>
#include <hal/sha_hal.h>
#include <sha/sha_dma.h>
#include <algorithm>
#include <cstring>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <nvs.h>

namespace nodus {
namespace alpha {
namespace {

constexpr char kNamespace[] = "nodus_web";
constexpr char kKey[] = "admin";
constexpr unsigned kIterations = 120000; // Fixed by credential format 1.

struct PasswordWork {
    uint32_t keyPad[16]{}, inner[8]{}, outer[8]{};
    uint32_t block[16]{}, derived[8]{}, reference[8]{};
    ~PasswordWork() { mbedtls_platform_zeroize(this, sizeof(*this)); }
};

// RFC 8018, one SHA-256 output block. The pinned S3 SDK's generic HMAC
// starts a DMA transaction for each short block. Keep the two keyed states
// and feed complete, aligned blocks to the same SHA peripheral via its HAL.
void hmacDigest(PasswordWork& work) {
    for (auto* state : {work.inner, work.outer}) {
        sha_hal_write_digest(SHA2_256, state);
        sha_hal_hash_block(SHA2_256, work.block, 16, false);
        sha_hal_read_digest(SHA2_256, work.block);
    }
}

bool derive(const char* password, size_t length, const uint8_t (&salt)[16], uint8_t (&hash)[32]) {
    const auto* algorithm = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!algorithm) return false;
    PasswordWork work;
    const auto* secret = reinterpret_cast<const uint8_t*>(password);
    auto* pad = reinterpret_cast<uint8_t*>(work.keyPad);
    if (length <= sizeof(work.keyPad)) memcpy(pad, secret, length);
    else if (mbedtls_md(algorithm, secret, length, pad) != 0) return false;

    uint8_t first[20]{};
    memcpy(first, salt, sizeof(salt));
    first[19] = 1; // INT_32_BE(1)
    if (mbedtls_md_hmac(algorithm, secret, length, first, sizeof(first),
                        reinterpret_cast<uint8_t*>(work.block)) != 0) return false;
    memcpy(work.derived, work.block, sizeof(work.derived));

    // Cross-check U1 xor U2 against the v1 provider before accepting a
    // verifier. This also covers key normalization for passwords over 64 bytes.
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    const bool ok = mbedtls_md_setup(&ctx, algorithm, 1) == 0 &&
        mbedtls_pkcs5_pbkdf2_hmac(&ctx, secret, length, salt, sizeof(salt), 2,
                                 sizeof(work.reference), reinterpret_cast<uint8_t*>(work.reference)) == 0;
    mbedtls_md_free(&ctx);
    if (!ok) return false;

    esp_sha_acquire_hardware();
    for (auto& word : work.keyPad) word ^= 0x36363636;
    sha_hal_hash_block(SHA2_256, work.keyPad, 16, true);
    sha_hal_read_digest(SHA2_256, work.inner);
    for (auto& word : work.keyPad) word ^= 0x36363636 ^ 0x5c5c5c5c;
    sha_hal_hash_block(SHA2_256, work.keyPad, 16, true);
    sha_hal_read_digest(SHA2_256, work.outer);
    auto* blockBytes = reinterpret_cast<uint8_t*>(work.block);
    blockBytes[32] = 0x80;
    blockBytes[62] = 3; // SHA-256 padding for (64 + 32) * 8 = 0x0300 bits.
    hmacDigest(work);
    esp_sha_release_hardware();
    for (unsigned i = 0; i < 8; ++i) work.derived[i] ^= work.block[i];
    if (memcmp(work.derived, work.reference, sizeof(work.derived))) return false;

    for (unsigned done = 2; done < kIterations;) {
        const auto end = std::min(done + 128, kIterations);
        esp_sha_acquire_hardware();
        for (; done < end; ++done) {
            hmacDigest(work);
            for (unsigned i = 0; i < 8; ++i) work.derived[i] ^= work.block[i];
        }
        esp_sha_release_hardware(); // Let a waiting TLS/AES user take the shared engine.
    }
    memcpy(hash, work.derived, sizeof(hash));
    return true;
}

} // namespace

WebCredential WebCredential::load() {
    static_assert(sizeof(WebCredential) == 50, "Persistent WebUI credential format");
    WebCredential record;
    nvs_handle_t handle;
    auto status = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (status == ESP_ERR_NVS_NOT_FOUND) return record;
    if (status == ESP_OK) {
        size_t length = sizeof(record);
        status = nvs_get_blob(handle, kKey, &record, &length);
        nvs_close(handle);
        if (status == ESP_ERR_NVS_NOT_FOUND) return {};
        if (status == ESP_OK && length == sizeof(record) && record.format == 1
            && (record.mode == AccessMode::Open || record.mode == AccessMode::Password)) return record;
    }
    record.mode = AccessMode::Unavailable;
    return record;
}

bool WebCredential::save() const {
    nvs_handle_t handle;
    if (mode == AccessMode::Unavailable || nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
    auto status = mode == AccessMode::Setup ? nvs_erase_key(handle, kKey) : nvs_set_blob(handle, kKey, this, sizeof(*this));
    if (mode == AccessMode::Setup && status == ESP_ERR_NVS_NOT_FOUND) status = ESP_OK;
    if (status == ESP_OK) status = nvs_commit(handle);
    nvs_close(handle);
    return status == ESP_OK;
}

void WebCredential::loadLanguage(char (&code)[3]) {
    code[0] = 0;
    nvs_handle_t handle;
    if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return;
    size_t size = sizeof(code);
    if (nvs_get_str(handle, "language", code, &size) != ESP_OK || size != sizeof(code)) code[0] = 0;
    nvs_close(handle);
}

bool WebCredential::saveLanguage(const char* code) {
    nvs_handle_t handle;
    if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
    const bool ok = nvs_set_str(handle, "language", code) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    return ok;
}

bool WebCredential::setPassword(const char* password, size_t length) {
    if (!password || !length || length > 128) return false;
    esp_fill_random(salt, sizeof(salt));
    if (!derive(password, length, salt, verifier)) return false;
    mode = AccessMode::Password;
    return true;
}

AccessResult WebCredential::check(const char* password, size_t length) const {
    if (mode == AccessMode::Unavailable) return AccessResult::Unavailable;
    if (mode == AccessMode::Open) return length == 0 ? AccessResult::Ok : AccessResult::Denied;
    if (mode != AccessMode::Password || !password || !length || length > 128) return AccessResult::Denied;
    uint8_t calculated[32]{};
    const bool ok = derive(password, length, salt, calculated);
    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(calculated); ++i) diff |= calculated[i] ^ verifier[i];
    mbedtls_platform_zeroize(calculated, sizeof(calculated));
    if (!ok) return AccessResult::Unavailable;
    return diff ? AccessResult::Denied : AccessResult::Ok;
}

} // namespace alpha
} // namespace nodus
