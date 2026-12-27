#pragma once

#include <string.h>

namespace nodus {
namespace ota {

// Keep the signed radio input and the original MeshCore fallback untouched.
// Only ASCII spaces after an OTA command are insignificant.
inline const char* commandText(const char* line, char (&copy)[160]) {
    if (strncmp(line, "update ", 7) && strncmp(line, "ota ", 4) &&
        strncmp(line, "get ota.", 8) && strncmp(line, "get update.", 11) &&
        strncmp(line, "set update.", 11)) return line;
    const size_t length = strlen(line);
    if (length >= sizeof(copy) || line[length-1] != ' ') return line;
    size_t end = length;
    while (end && line[end-1] == ' ') --end;
    memcpy(copy, line, end);
    copy[end] = 0;
    return copy;
}

} // namespace ota
} // namespace nodus
