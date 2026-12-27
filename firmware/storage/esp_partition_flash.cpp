#include "esp_partition_flash.h"

#include <cstring>
#include <freertos/FreeRTOS.h>

namespace nodus {
namespace storage {
namespace {

constexpr size_t kSectorSize = 4096;

struct Geometry {
    uint32_t addressA;
    uint32_t addressB;
    size_t size;
};

Geometry geometry(PartitionArea area) {
    switch (area) {
    case PartitionArea::Identity: return {0xc90000, 0xca0000, 0x10000};
    case PartitionArea::Config: return {0xcb0000, 0xcd0000, 0x20000};
    case PartitionArea::Policy: return {0xcf0000, 0xcf8000, 0x8000};
    case PartitionArea::Trust: return {0xd00000, 0xd20000, 0x20000};
    }
    return {};
}

bool customSubtype(uint8_t subtype) {
    // IDF 4.4.7 reserves the system DATA subtypes, filesystems and ANY.
    return subtype > ESP_PARTITION_SUBTYPE_DATA_UNDEFINED &&
           subtype != ESP_PARTITION_SUBTYPE_ANY &&
           (subtype < ESP_PARTITION_SUBTYPE_DATA_ESPHTTPD ||
            subtype > ESP_PARTITION_SUBTYPE_DATA_SPIFFS);
}

const esp_partition_t* findBank(const PartitionName& name, uint32_t address, size_t size) {
    if (!name.label || !name.label[0] || std::strlen(name.label) > 16 || !customSubtype(name.subtype)) {
        return nullptr;
    }

    auto match = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, name.label);
    if (!match) return nullptr;
    const auto* partition = esp_partition_get(match);
    match = esp_partition_next(match);
    const bool duplicate = match != nullptr;
    esp_partition_iterator_release(match);

    if (duplicate || partition->type != ESP_PARTITION_TYPE_DATA ||
        partition->subtype != name.subtype || partition->address != address || partition->size != size ||
        partition->encrypted || partition->flash_chip != esp_flash_default_chip) {
        return nullptr;
    }
    return partition;
}

bool inBounds(const esp_partition_t* partition, size_t offset, size_t length) {
    return partition && offset <= partition->size && length <= partition->size - offset;
}

}  // namespace

bool EspPartitionFlash::bind(PartitionArea area, const PartitionNames& names) {
    if (xPortInIsrContext()) return false;
    a_ = nullptr;
    b_ = nullptr;
    const auto layout = geometry(area);
    if (layout.size == 0) return false;

    const auto* a = findBank(names.a, layout.addressA, layout.size);
    const auto* b = findBank(names.b, layout.addressB, layout.size);
    if (!a || !b) return false;
    a_ = a;
    b_ = b;
    return true;
}

const esp_partition_t* EspPartitionFlash::partition(Bank bank) const {
    switch (bank) {
    case Bank::A: return a_;
    case Bank::B: return b_;
    }
    return nullptr;
}

size_t EspPartitionFlash::size(Bank bank) const {
    const auto* entry = partition(bank);
    return entry ? entry->size : 0;
}

bool EspPartitionFlash::read(Bank bank, size_t offset, void* destination, size_t length) const {
    if (xPortInIsrContext()) return false;
    const auto* entry = partition(bank);
    return inBounds(entry, offset, length) &&
           (length == 0 || (destination && esp_partition_read(entry, offset, destination, length) == ESP_OK));
}

bool EspPartitionFlash::erase(Bank bank) {
    if (xPortInIsrContext()) return false;
    const auto* entry = partition(bank);
    return entry && entry->size % kSectorSize == 0 &&
           esp_partition_erase_range(entry, 0, entry->size) == ESP_OK;
}

bool EspPartitionFlash::write(Bank bank, size_t offset, const void* source, size_t length) {
    if (xPortInIsrContext()) return false;
    const auto* entry = partition(bank);
    return inBounds(entry, offset, length) &&
           (length == 0 || (source && esp_partition_write(entry, offset, source, length) == ESP_OK));
}

}  // namespace storage
}  // namespace nodus
