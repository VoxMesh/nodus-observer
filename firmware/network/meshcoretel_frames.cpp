#include "meshcoretel_frames.h"

#include <Packet.h>
#include <cstring>

namespace nodus {
namespace mqtt {

bool extractPacketFields(const Event& event, PacketFields& fields) {
  fields = {};
  const size_t length = event.meta.raw_len;
  if (length < 2 || length > kMaxRaw || event.meta.wire_len != length) return false;
  mesh::Packet packet;
  packet.header = event.raw[0];
  if (packet.getPayloadVer() != PAYLOAD_VER_1) return false;
  size_t offset = packet.hasTransportCodes() ? 5 : 1;
  if (offset >= length) return false;
  packet.path_len = event.raw[offset++];
  if (!mesh::Packet::isValidPathLen(static_cast<uint8_t>(packet.path_len))) return false;
  const size_t pathBytes = packet.getPathByteLen();
  if (pathBytes > length - offset) return false;
  std::memcpy(packet.path, event.raw + offset, pathBytes);
  offset += pathBytes;
  packet.payload_len = static_cast<uint16_t>(length - offset);
  if (packet.payload_len > sizeof(packet.payload)) return false;
  std::memcpy(packet.payload, event.raw + offset, packet.payload_len);
  fields.payloadType = packet.getPayloadType();
  fields.payloadLength = static_cast<uint8_t>(packet.payload_len);
  fields.pathHashCount = packet.getPathHashCount();
  fields.pathHashSize = packet.getPathHashSize();
  fields.pathBytes = static_cast<uint8_t>(pathBytes);
  fields.direct = packet.isRouteDirect();
  packet.calculatePacketHash(fields.hash);
  return true;
}

bool isOwnAdvert(const Event& event) {
  if (event.meta.kind != Kind::TxComplete ||
      (event.meta.origin != Origin::Own && event.meta.origin != Origin::OwnAdvert)) return false;
  PacketFields fields{};
  return extractPacketFields(event, fields) && fields.payloadType == PAYLOAD_TYPE_ADVERT;
}

}  // namespace mqtt
}  // namespace nodus
