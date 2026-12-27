#pragma once

#include "storage.h"

namespace nodus {
namespace storage {
namespace detail {

// Schema 3 has a five-byte prefix and six strings. Schema 4 appends one
// node name and repeater byte. Schema 5 adds the operating settings and one DNS name.
constexpr size_t kOperatingPayloadLimit = 5 + 6 + 32 + 63 + 127 + 64 + 64 + 3 + 1 + 31 + 1 + 64 + 7;
// Schema 6 appends two Wi-Fi pairs, one fallback hostname, six signed bounds,
// the GC1109 opt-in and OLED timeout. Each string has a one-byte length.
constexpr size_t kProfilePayloadLimit = kOperatingPayloadLimit + 2 * (33 + 64) + 64 + 15;
// Schema 7 appends two routing choices, independent regions and masks, the custom WSS path and WebUI idle timeout.
constexpr size_t kDestinationPayloadLimit = kProfilePayloadLimit + 2 * (2 + 4) + 49 + 2;
// Schema 8 adds three region bytes and one event mask per receiver, plus the Canadian endpoint choice.
constexpr size_t kNetworkPayloadLimit = kDestinationPayloadLimit + kReceiverCount * 4 + 1
    + 1 + kAudienceCapacity + kCustomNameCapacity; // Auth mode, length-prefixed audience and display name.

size_t encodeNetworkConfig(const NetworkConfig& config, uint8_t (&payload)[kNetworkPayloadLimit]);
bool decodeNetworkConfig(uint16_t schema, const uint8_t* payload, size_t length, NetworkConfig& config);

} // namespace detail
} // namespace storage
} // namespace nodus
