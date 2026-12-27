#pragma once

#include <stddef.h>
#include <stdint.h>

namespace nodus {
namespace storage {

enum class Bank : uint8_t { A, B };

// One pair of independent erase regions. A failed operation can have partially
// changed its destination. Erased bytes are 0xff and writes only clear bits.
class Flash {
public:
    virtual ~Flash() = default;
    virtual size_t size(Bank bank) const = 0;
    virtual bool read(Bank bank, size_t offset, void* destination, size_t length) const = 0;
    virtual bool erase(Bank bank) = 0;
    virtual bool write(Bank bank, size_t offset, const void* source, size_t length) = 0;
};

} // namespace storage
} // namespace nodus
