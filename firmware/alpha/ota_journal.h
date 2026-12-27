#pragma once

#include <stddef.h>

namespace nodus {
namespace ota {

// Only the OTA worker accesses these private files on the existing SPIFFS.
enum class RecordRead { Ok, Empty, Damaged };
RecordRead readRecord(const char* key, void* value, size_t bytes);
bool writeRecord(const char* key, const void* value, size_t bytes);

} // namespace ota
} // namespace nodus
