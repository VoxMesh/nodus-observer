#pragma once

#include "flash.h"

#include <esp_partition.h>

namespace nodus {
namespace storage {

enum class PartitionArea : uint8_t { Identity, Config, Policy, Trust };

struct PartitionName {
    const char* label;
    uint8_t subtype;
};

struct PartitionNames {
    PartitionName a;
    PartitionName b;
};

// One StorageOwner task serializes bind and all I/O. Constructing the adapter
// performs no I/O. Bind validates both banks against the nodus-ab-v1 geometry.
class EspPartitionFlash final : public Flash {
public:
    EspPartitionFlash() = default;
    EspPartitionFlash(const EspPartitionFlash&) = delete;
    EspPartitionFlash& operator=(const EspPartitionFlash&) = delete;

    bool bind(PartitionArea area, const PartitionNames& names);
    size_t size(Bank bank) const override;
    bool read(Bank bank, size_t offset, void* destination, size_t length) const override;
    bool erase(Bank bank) override;
    bool write(Bank bank, size_t offset, const void* source, size_t length) override;

private:
    const esp_partition_t* partition(Bank bank) const;
    const esp_partition_t* a_ = nullptr;
    const esp_partition_t* b_ = nullptr;
};

}  // namespace storage
}  // namespace nodus
