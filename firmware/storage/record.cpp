#include "record.h"

#include <string.h>

namespace nodus {
namespace storage {
namespace detail {
namespace {

constexpr uint8_t kMagic[] = {'N', 'O', 'D', 'S'};
constexpr uint16_t kFormat = 1;
constexpr size_t kKind = 6;
constexpr size_t kSchema = 8;
constexpr size_t kFlags = 10;
constexpr size_t kGeneration = 12;
constexpr size_t kLength = 20;
constexpr size_t kDevice = 24;
constexpr size_t kCrc = 40;
constexpr size_t kMarker = 44;
constexpr size_t kReadChunk = 256;

size_t payloadLimit(Kind kind) {
    switch (kind) {
        case Kind::Identity: return kIdentityLimit;
        case Kind::Config: return 16384;
        case Kind::Policy: return kPolicySlotSize - kHeaderSize;
        case Kind::Trust: return 65536;
    }
    return 0;
}

bool contains(const Flash& flash, Bank bank, size_t offset, size_t capacity) {
    const size_t size = flash.size(bank);
    return offset <= size && capacity <= size - offset;
}

// CRC-32/ISO-HDLC (IEEE), for accidental corruption only.
uint32_t crc32(uint32_t crc, const uint8_t* data, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            const uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return crc;
}

size_t chunkSize(size_t remaining) {
    return remaining < kReadChunk ? remaining : kReadChunk;
}

bool matches(const Flash& flash, Bank bank, size_t offset, const uint8_t* bytes, size_t length) {
    uint8_t scratch[kReadChunk];
    for (size_t done = 0; done < length;) {
        const size_t count = chunkSize(length - done);
        if (!flash.read(bank, offset + done, scratch, count)
            || memcmp(scratch, bytes + done, count) != 0) {
            return false;
        }
        done += count;
    }
    return true;
}

} // namespace

uint64_t get(const uint8_t* bytes, size_t count) {
    uint64_t value = 0;
    for (size_t i = 0; i < count; ++i) {
        value |= uint64_t(bytes[i]) << (8 * i);
    }
    return value;
}

void put(uint8_t* bytes, size_t count, uint64_t value) {
    for (size_t i = 0; i < count; ++i) {
        bytes[i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

bool filled(const uint8_t* bytes, size_t length, uint8_t value) {
    for (size_t i = 0; i < length; ++i) {
        if (bytes[i] != value) {
            return false;
        }
    }
    return true;
}

bool same(const Record& a, const Record& b) {
    return a.schema == b.schema && a.generation == b.generation && a.length == b.length
        && a.crc == b.crc;
}

Status comparePayload(const Flash& flash, const Record& a, const Record& b) {
    uint8_t left[kReadChunk];
    uint8_t right[kReadChunk];
    for (size_t done = 0; done < a.length;) {
        const size_t count = chunkSize(a.length - done);
        if (!flash.read(a.bank, a.offset + kHeaderSize + done, left, count)
            || !flash.read(b.bank, b.offset + kHeaderSize + done, right, count)) {
            return Status::IoError;
        }
        if (memcmp(left, right, count) != 0) {
            return Status::Damaged;
        }
        done += count;
    }
    return Status::Ok;
}

Bank other(Bank bank) {
    return bank == Bank::A ? Bank::B : Bank::A;
}

Status blank(const Flash& flash, Bank bank, size_t offset, size_t length) {
    uint8_t scratch[kReadChunk];
    for (size_t done = 0; done < length;) {
        const size_t count = chunkSize(length - done);
        if (!flash.read(bank, offset + done, scratch, count)) {
            return Status::IoError;
        }
        if (!filled(scratch, count, 0xff)) {
            return Status::Damaged;
        }
        done += count;
    }
    return Status::Empty;
}

Record inspect(const Flash& flash, Bank bank, size_t offset, size_t capacity,
               Kind kind, const DeviceId& device) {
    Record result{Status::NoSpace, 0, 0, 0, 0, bank, offset, 0, false, false};
    if (capacity < kHeaderSize || !contains(flash, bank, offset, capacity)) {
        return result;
    }
    uint8_t header[kHeaderSize];
    if (!flash.read(bank, offset, header, sizeof(header))) {
        result.status = Status::IoError;
        return result;
    }
    if (filled(header, sizeof(header), 0xff)) {
        result.status = blank(flash, bank, offset + kHeaderSize, capacity - kHeaderSize);
        return result;
    }
    result.status = Status::Damaged;
    if (memcmp(header, kMagic, sizeof(kMagic)) != 0 || get(header + kMarker, 4) != 0) {
        return result;
    }
    const uint64_t flags = get(header + kFlags, 2);
    if (get(header + 4, 2) != kFormat || get(header + kKind, 2) != uint16_t(kind)
        || flags > (kind == Kind::Config ? 2u : 1u)
        || (kind == Kind::Identity && flags != 0)) {
        result.status = Status::Unsupported;
        return result;
    }
    result.schema = static_cast<uint16_t>(get(header + kSchema, 2));
    result.recovery = flags == 1;
    result.migration = flags == 2;
    result.generation = get(header + kGeneration, 8);
    result.length = static_cast<size_t>(get(header + kLength, 4));
    if (result.generation == 0 || result.length > capacity - kHeaderSize
        || result.length > payloadLimit(kind)) {
        return result;
    }
    result.headerCrc = crc32(UINT32_MAX, header, kCrc);
    uint32_t crc = result.headerCrc;
    uint8_t scratch[kReadChunk];
    for (size_t done = 0; done < result.length;) {
        const size_t count = chunkSize(result.length - done);
        if (!flash.read(bank, offset + kHeaderSize + done, scratch, count)) {
            result.status = Status::IoError;
            return result;
        }
        crc = crc32(crc, scratch, count);
        done += count;
    }
    result.crc = crc ^ UINT32_MAX;
    if (get(header + kCrc, 4) != result.crc) {
        return result;
    }
    result.status = memcmp(header + kDevice, device.bytes, sizeof(device.bytes)) == 0
        ? Status::Ok : Status::Foreign;
    return result;
}

bool readPayload(const Flash& flash, const Record& record, void* destination) {
    if (record.length != 0
        && !flash.read(record.bank, record.offset + kHeaderSize, destination, record.length)) {
        return false;
    }
    const auto* bytes = static_cast<const uint8_t*>(destination);
    return (crc32(record.headerCrc, bytes, record.length) ^ UINT32_MAX) == record.crc;
}

Status commit(Flash& flash, Bank bank, size_t offset, size_t capacity, bool erase,
              Kind kind, const DeviceId& device, uint16_t schema, uint64_t generation,
              const void* payload, size_t length, bool recovery, bool migration) {
    if (!contains(flash, bank, offset, capacity) || capacity < kHeaderSize
        || length > capacity - kHeaderSize || length > payloadLimit(kind)) {
        return Status::NoSpace;
    }
    if (generation == 0 || (length != 0 && payload == nullptr)) {
        return Status::Invalid;
    }
    const auto* bytes = static_cast<const uint8_t*>(payload);
    uint8_t header[kHeaderSize] = {};
    memcpy(header, kMagic, sizeof(kMagic));
    put(header + 4, 2, kFormat);
    put(header + kKind, 2, uint16_t(kind));
    put(header + kSchema, 2, schema);
    put(header + kFlags, 2, migration ? 2 : (recovery ? 1 : 0));
    put(header + kGeneration, 8, generation);
    put(header + kLength, 4, length);
    memcpy(header + kDevice, device.bytes, sizeof(device.bytes));
    const uint32_t crc = crc32(crc32(UINT32_MAX, header, kCrc), bytes, length) ^ UINT32_MAX;
    put(header + kCrc, 4, crc);
    memset(header + kMarker, 0xff, 4);

    if ((erase && !flash.erase(bank)) || !flash.write(bank, offset, header, kMarker)
        || (length != 0 && !flash.write(bank, offset + kHeaderSize, bytes, length))
        || !matches(flash, bank, offset, header, sizeof(header))
        || !matches(flash, bank, offset + kHeaderSize, bytes, length)) {
        return Status::IoError;
    }

    memset(header + kMarker, 0, 4);
    if (!flash.write(bank, offset + kMarker, header + kMarker, 4)
        || !matches(flash, bank, offset, header, sizeof(header))
        || !matches(flash, bank, offset + kHeaderSize, bytes, length)) {
        return Status::IoError;
    }
    return Status::Ok;
}

} // namespace detail
} // namespace storage
} // namespace nodus
