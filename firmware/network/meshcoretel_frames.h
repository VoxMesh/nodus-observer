#pragma once

#include <observer.h>

namespace nodus {
namespace mqtt {

struct PacketFields {
  uint8_t payloadType;
  uint8_t payloadLength;
  uint8_t pathHashCount;
  uint8_t pathHashSize;
  uint8_t pathBytes;
  bool direct;
  uint8_t hash[8];
};

// Called outside Observer hooks. Bounds are checked before copying into the
// pinned MeshCore Packet, whose calculatePacketHash supplies the wire hash.
// That hash correlates frames and provides no sender authentication.
bool extractPacketFields(const Event& event, PacketFields& fields);
bool isOwnAdvert(const Event& event);

}  // namespace mqtt
}  // namespace nodus
