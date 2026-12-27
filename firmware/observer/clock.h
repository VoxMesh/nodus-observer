#pragma once

#include <esp_timer.h>
#include <stdint.h>

namespace nodus {

inline uint64_t nowMs() {
  return static_cast<uint64_t>(esp_timer_get_time()) / 1000;
}

}  // namespace nodus
