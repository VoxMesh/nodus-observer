#pragma once

#include <stddef.h>
#include <stdint.h>

namespace nodus {

inline bool validUtf8(const char* value, size_t length) {
  for (size_t i = 0; i < length;) {
    const auto first = static_cast<uint8_t>(value[i++]);
    if (first < 0x80) continue;
    size_t continuation;
    uint32_t code;
    uint32_t minimum;
    if (first >= 0xc2 && first <= 0xdf) {
      continuation = 1;
      code = first & 0x1f;
      minimum = 0x80;
    } else if (first >= 0xe0 && first <= 0xef) {
      continuation = 2;
      code = first & 0x0f;
      minimum = 0x800;
    } else if (first >= 0xf0 && first <= 0xf4) {
      continuation = 3;
      code = first & 0x07;
      minimum = 0x10000;
    } else {
      return false;
    }
    if (continuation > length - i) return false;
    for (size_t end = i + continuation; i < end; ++i) {
      const auto next = static_cast<uint8_t>(value[i]);
      if ((next & 0xc0) != 0x80) return false;
      code = (code << 6) | (next & 0x3f);
    }
    if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
  }
  return true;
}

} // namespace nodus
