#pragma once

#include <RadioLib.h>
#include <hal/Arduino/ArduinoHal.h>
#include <string.h>

namespace nodus {

// The SX1262 uses an 8-bit opcode at the start of each SPI transaction.
class RxOnlyHal final : public ArduinoHal {
public:
  explicit RxOnlyHal(SPIClass& spi) : ArduinoHal(spi) {}

  void spiTransfer(uint8_t* out, size_t len, uint8_t* in) override {
    if (len == 0) return;
    switch (out[0]) {
      case RADIOLIB_SX126X_CMD_SET_TX:
      case RADIOLIB_SX126X_CMD_SET_TX_CONTINUOUS_WAVE:
      case RADIOLIB_SX126X_CMD_SET_TX_INFINITE_PREAMBLE:
        ++blocked_;
        if (in) memset(in, 0, len);
        return;  // Do not clock any bytes to the SX1262.
      default:
        ArduinoHal::spiTransfer(out, len, in);
    }
  }

  uint32_t blocked() const { return blocked_; }

private:
  uint32_t blocked_ = 0;
};

}  // namespace nodus
