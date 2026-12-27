#pragma once

#include "storage.h"

namespace nodus {
namespace storage {
namespace detail {

constexpr size_t kHeaderSize = 48;
constexpr size_t kIdentityLimit = 4096;
constexpr size_t kPolicySlotSize = 64;

enum class Kind : uint16_t { Identity = 1, Config = 2, Policy = 3, Trust = 4 };

struct Record {
    Status status;
    uint16_t schema;
    uint64_t generation;
    size_t length;
    uint32_t crc;
    Bank bank;
    size_t offset;
    uint32_t headerCrc;
    bool recovery;
    bool migration;
};

uint64_t get(const uint8_t* bytes, size_t count);
void put(uint8_t* bytes, size_t count, uint64_t value);
bool filled(const uint8_t* bytes, size_t length, uint8_t value);
bool same(const Record& a, const Record& b);
Status comparePayload(const Flash& flash, const Record& a, const Record& b);
Bank other(Bank bank);
Status blank(const Flash& flash, Bank bank, size_t offset, size_t length);

Record inspect(const Flash& flash, Bank bank, size_t offset, size_t capacity,
               Kind kind, const DeviceId& device);
bool readPayload(const Flash& flash, const Record& record, void* destination);
Status commit(Flash& flash, Bank bank, size_t offset, size_t capacity, bool erase,
              Kind kind, const DeviceId& device, uint16_t schema, uint64_t generation,
              const void* payload, size_t length, bool recovery = false, bool migration = false);

} // namespace detail
} // namespace storage
} // namespace nodus
