#pragma once

#include "observer.h"

#include <math.h>
#include <stdint.h>
#include <modules/SX126x/SX126x_commands.h>

namespace nodus {

template <typename SpiModule>
bool readSx1262PacketStatus(SpiModule& module, uint8_t (&status)[3]) {
  return module.SPIreadStream(RADIOLIB_SX126X_CMD_GET_PACKET_STATUS, status, sizeof(status)) ==
         RADIOLIB_ERR_NONE;
}

template <typename SpiModule>
SignalReading readSx1262Rssi(SpiModule& module) {
  uint8_t status[3]{};
  if (!readSx1262PacketStatus(module, status)) return {NAN, SignalState::ReadError};
  // Use the same signal RSSI byte and scale as the pinned SX126x::getRSSI().
  return {-0.5f * status[2], SignalState::Measured};
}

template <typename SpiModule>
SignalReading readSx1262Snr(SpiModule& module) {
  uint8_t modem = 0;
  const auto state = module.SPIreadStream(RADIOLIB_SX126X_CMD_GET_PACKET_TYPE, &modem, sizeof(modem));
  if (state != RADIOLIB_ERR_NONE) return {NAN, SignalState::ReadError};
  if (modem != RADIOLIB_SX126X_PACKET_TYPE_LORA) return {NAN, SignalState::Unavailable};

  uint8_t status[3]{};
  if (!readSx1262PacketStatus(module, status)) return {NAN, SignalState::ReadError};
  const int quarters = status[1] < 128 ? status[1] : status[1] - 256;
  return {0.25f * quarters, SignalState::Measured};
}

}  // namespace nodus
