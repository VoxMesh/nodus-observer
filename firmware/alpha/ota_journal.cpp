#include "ota_journal.h"
#include <SPIFFS.h>
#include <mbedtls/sha256.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace nodus {
namespace ota {
namespace {

struct Header { uint32_t magic, bytes; uint64_t generation; uint8_t digest[32]; };
constexpr uint32_t kMagic = 0x314f444e;
struct Bank { RecordRead status; uint64_t generation; };
void filename(char (&path)[28], const char* key, char bank) {
    snprintf(path,sizeof(path),"/nd-ota-%s-%c",key,bank);
}
Bank inspect(const char* path, void* copy, size_t bytes) {
    if (!SPIFFS.exists(path)) return {RecordRead::Empty,0};
    auto file = SPIFFS.open(path,FILE_READ);
    Header header{};
    if (!file || file.size() != sizeof(header)+bytes ||
        file.read(reinterpret_cast<uint8_t*>(&header),sizeof(header)) != sizeof(header) ||
        header.magic != kMagic || header.bytes != bytes || !header.generation) return {RecordRead::Damaged,0};
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    bool ok = !mbedtls_sha256_starts_ret(&sha,0) &&
        !mbedtls_sha256_update_ret(&sha,reinterpret_cast<const uint8_t*>(&header),offsetof(Header,digest));
    uint8_t block[256], digest[32];
    for (size_t pos=0; ok && pos<bytes;) {
        const size_t n = std::min(sizeof(block),bytes-pos);
        ok = file.read(block,n) == n && !mbedtls_sha256_update_ret(&sha,block,n);
        if (ok && copy) memcpy(static_cast<uint8_t*>(copy)+pos,block,n);
        pos += n;
    }
    ok = ok && !mbedtls_sha256_finish_ret(&sha,digest) && !memcmp(digest,header.digest,sizeof(digest));
    mbedtls_sha256_free(&sha);
    return {ok ? RecordRead::Ok : RecordRead::Damaged,ok ? header.generation : 0};
}
} // namespace

RecordRead readRecord(const char* key, void* value, size_t bytes) {
    char a[28], b[28]; filename(a,key,'a'); filename(b,key,'b');
    const auto left = inspect(a,nullptr,bytes), right = inspect(b,nullptr,bytes);
    if (left.status == RecordRead::Damaged || right.status == RecordRead::Damaged) return RecordRead::Damaged;
    if (!left.generation && !right.generation) return RecordRead::Empty;
    if (left.generation == right.generation) return RecordRead::Damaged;
    return inspect(left.generation > right.generation ? a : b,value,bytes).status;
}
bool writeRecord(const char* key, const void* value, size_t bytes) {
    char a[28], b[28], temp[28];
    filename(a,key,'a'); filename(b,key,'b'); filename(temp,key,'t');
    const auto left = inspect(a,nullptr,bytes), right = inspect(b,nullptr,bytes);
    if (left.status == RecordRead::Damaged || right.status == RecordRead::Damaged ||
        (left.generation && left.generation == right.generation)) return false;
    const auto generation = std::max(left.generation,right.generation);
    if (generation == UINT64_MAX) return false;
    Header header{kMagic,static_cast<uint32_t>(bytes),generation+1,{}};
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    const bool hashed = !mbedtls_sha256_starts_ret(&sha,0) &&
        !mbedtls_sha256_update_ret(&sha,reinterpret_cast<const uint8_t*>(&header),offsetof(Header,digest)) &&
        !mbedtls_sha256_update_ret(&sha,static_cast<const uint8_t*>(value),bytes) &&
        !mbedtls_sha256_finish_ret(&sha,header.digest);
    mbedtls_sha256_free(&sha);
    if (!hashed) return false;
    auto file = SPIFFS.open(temp,FILE_WRITE);
    if (!file) return false;
    const bool written = file.write(reinterpret_cast<const uint8_t*>(&header),sizeof(header)) == sizeof(header) &&
        file.write(static_cast<const uint8_t*>(value),bytes) == bytes;
    file.flush(); file.close();
    if (!written || inspect(temp,nullptr,bytes).generation != header.generation) return false;
    const char* destination = left.generation <= right.generation ? a : b;
    if (SPIFFS.exists(destination) && !SPIFFS.remove(destination)) return false;
    return SPIFFS.rename(temp,destination) && inspect(destination,nullptr,bytes).generation == header.generation;
}

} // namespace ota
} // namespace nodus
