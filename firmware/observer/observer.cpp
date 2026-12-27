#include "observer.h"

#include <cmath>
#include <string.h>

namespace nodus {
namespace {

Metadata makeMetadata(uint64_t now_ms, Kind kind) {
  Metadata meta{};
  meta.monotonic_ms = now_ms;
  meta.kind = kind;
  return meta;
}

void setWireLength(Metadata& meta, uint16_t wire_len) {
  if (wire_len > 0 && wire_len <= kMaxRaw) {
    meta.wire_len = wire_len;
    meta.valid_fields |= HasWireLength;
  }
}

void setSignal(Metadata& meta, SignalReading rssi, SignalReading snr) {
  if (rssi.state == SignalState::Measured && std::isfinite(rssi.value)) {
    meta.rssi_dbm = rssi.value;
    meta.valid_fields |= HasRssi;
  } else if (rssi.state == SignalState::ReadError) {
    meta.signal_errors |= RssiReadError;
  }
  if (snr.state == SignalState::Measured && std::isfinite(snr.value)) {
    meta.snr_db = snr.value;
    meta.valid_fields |= HasSnr;
  } else if (snr.state == SignalState::ReadError) {
    meta.signal_errors |= SnrReadError;
  }
}

Metadata makeParsedMetadata(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route,
                            uint8_t payload_type) {
  Metadata meta = makeMetadata(now_ms, Kind::RxParsed);
  meta.reception_id = id;
  meta.route = route;
  meta.payload_type = payload_type;
  meta.valid_fields |= HasRouteAndType;
  setWireLength(meta, wire_len);
  return meta;
}

Metadata makeTxMetadata(uint64_t now_ms, Kind kind, const PacketContext& packet) {
  Metadata meta = makeMetadata(now_ms, kind);
  meta.origin = packet.origin;
  meta.reception_id = packet.reception_id;
  meta.queue_id = packet.queue_id;
  meta.attempt_id = packet.attempt_id;
  setWireLength(meta, packet.wire_len);
  return meta;
}

}  // namespace

Observer observer;

uint64_t Counters::observed(Kind kind) const {
  uint64_t total = 0;
  for (const uint64_t count : observed_[static_cast<size_t>(kind)]) {
    total += count;
  }
  return total;
}

uint64_t Counters::observed(Kind kind, Origin origin) const {
  return observed_[static_cast<size_t>(kind)][static_cast<size_t>(origin)];
}

uint64_t Counters::dropped(Kind kind) const {
  return dropped_[static_cast<size_t>(kind)];
}

void Observer::record(Metadata meta, const uint8_t* raw, size_t length, bool valid) {
  const size_t kind = static_cast<size_t>(meta.kind);
  ++counters_.attempts;
  ++counters_.observed_[kind][static_cast<size_t>(meta.origin)];
  // Dropped observations leave a sequence gap without breaking RX/TX identity.
  meta.event_seq = ++counters_.last_event_seq;
  if (!valid || length > kMaxRaw || (length != 0 && raw == nullptr)) {
    ++counters_.dropped_invalid;
    ++counters_.dropped_[kind];
    return;
  }
  if (size_ == kQueueCapacity) {
    ++counters_.dropped_full;
    ++counters_.dropped_[kind];
    return;
  }

  Event& slot = slots_[(head_ + size_) % kQueueCapacity];
  meta.raw_len = static_cast<uint8_t>(length);
  slot.meta = meta;
  if (length != 0) {
    memcpy(slot.raw, raw, length);
  }
  ++size_;
  ++counters_.accepted;
  if (size_ > counters_.high_water) {
    counters_.high_water = size_;
  }
}

const Metadata* Observer::lastConsumed() const {
  return counters_.consumed == 0 ? nullptr : &last_consumed_;
}

void Observer::releaseFront() {
  last_consumed_ = slots_[head_].meta;
  head_ = (head_ + 1) % kQueueCapacity;
  --size_;
  ++counters_.consumed;
}

bool Observer::tryPop(Event& out) {
  if (size_ == 0) return false;

  const Event& slot = slots_[head_];
  out.meta = slot.meta;
  const size_t length = slot.meta.raw_len;
  memcpy(out.raw, slot.raw, length);
  memset(out.raw + length, 0, kMaxRaw - length);
  releaseFront();
  return true;
}

size_t Observer::consume(size_t budget) {
  size_t consumed = 0;
  while (consumed < budget && size_ != 0) {
    releaseFront();
    ++consumed;
  }
  return consumed;
}

uint64_t Observer::rxRaw(uint64_t now_ms, const uint8_t* raw, size_t length, float rssi, float snr) {
  return rxRaw(now_ms, raw, length, {rssi, SignalState::Measured}, {snr, SignalState::Measured});
}

uint64_t Observer::rxRaw(uint64_t now_ms, const uint8_t* raw, size_t length,
                         SignalReading rssi, SignalReading snr) {
  if (!enabled()) return 0;

  Metadata meta = makeMetadata(now_ms, Kind::RxRaw);
  meta.reception_id = ++counters_.physical_rx;
  if (length <= kMaxRaw) {
    setWireLength(meta, static_cast<uint16_t>(length));
  }
  setSignal(meta, rssi, snr);
  record(meta, raw, length, length != 0);
  return meta.reception_id;
}

void Observer::rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route,
                        uint8_t payload_type) {
  if (!enabled()) return;

  record(makeParsedMetadata(now_ms, id, wire_len, route, payload_type));
}

void Observer::rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route,
                        uint8_t payload_type, float rssi, float snr) {
  rxParsed(now_ms, id, wire_len, route, payload_type,
           {rssi, SignalState::Measured}, {snr, SignalState::Measured});
}

void Observer::rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route,
                        uint8_t payload_type, SignalReading rssi, SignalReading snr,
                        const uint8_t* raw, size_t raw_length) {
  if (!enabled()) return;

  Metadata meta = makeParsedMetadata(now_ms, id, wire_len, route, payload_type);
  setSignal(meta, rssi, snr);
  const bool hasFrame = raw && raw_length == wire_len && raw_length <= kMaxRaw;
  record(meta, hasFrame ? raw : nullptr, hasFrame ? raw_length : 0);
}

void Observer::rxFailure(uint64_t now_ms, Kind kind, uint64_t id) {
  if (!enabled()) return;

  Metadata meta = makeMetadata(now_ms, kind);
  meta.reception_id = id;
  record(meta);
}

void Observer::driverFailure(uint64_t now_ms, Kind kind, int16_t status) {
  if (!enabled()) return;

  // RadioLib 7.8.1 RADIOLIB_ERR_CRC_MISMATCH. Count at the producer even
  // when the observer ring cannot retain the individual diagnostic event.
  if (kind == Kind::RxDriverError && status == -7) ++counters_.rx_crc_errors;
  Metadata meta = makeMetadata(now_ms, kind);
  meta.driver_status = status;
  meta.valid_fields |= HasDriverStatus;
  record(meta);
}

void Observer::txPoolEmpty(uint64_t now_ms) {
  if (!enabled()) return;

  record(makeMetadata(now_ms, Kind::TxPoolEmpty));
}

void Observer::txQueued(uint64_t now_ms, PacketContext& packet, bool accepted, uint8_t priority,
                        uint32_t scheduled_for) {
  if (!enabled()) return;

  // A queue attempt gets an ID even if the underlying queue rejects it.
  packet.queue_id = ++next_queue_id_;
  packet.attempt_id = 0;
  packet.wire_len = 0;
  Metadata meta = makeTxMetadata(now_ms, accepted ? Kind::TxQueued : Kind::TxQueueFull, packet);
  meta.priority = priority;
  meta.scheduled_for_ms = scheduled_for;
  meta.valid_fields |= HasSchedule;
  record(meta);
}

void Observer::txStarted(uint64_t now_ms, PacketContext& packet, bool accepted, uint16_t wire_len,
                         const uint8_t* raw) {
  if (!enabled()) return;

  packet.attempt_id = ++next_attempt_id_;
  packet.wire_len = wire_len;
  active_tx_size_ = 0;
  active_tx_id_ = packet.attempt_id;
  if (accepted && raw && wire_len <= sizeof(active_tx_)) {
    memcpy(active_tx_, raw, wire_len);
    active_tx_size_ = wire_len;
  }
  record(makeTxMetadata(now_ms, accepted ? Kind::TxStarted : Kind::TxStartFailed, packet));
}

void Observer::txFinished(uint64_t now_ms, const PacketContext& packet, bool timed_out) {
  if (!enabled()) return;

  const bool sameAttempt = packet.attempt_id != 0 && packet.attempt_id == active_tx_id_;
  const bool hasFrame = sameAttempt && !timed_out && active_tx_size_ != 0;
  record(makeTxMetadata(now_ms, timed_out ? Kind::TxTimeout : Kind::TxComplete, packet),
         hasFrame ? active_tx_ : nullptr, hasFrame ? active_tx_size_ : 0);
  if (sameAttempt) {
    active_tx_id_ = 0;
    active_tx_size_ = 0;
  }
}

void Observer::txInvalid(uint64_t now_ms, const PacketContext& packet) {
  if (!enabled()) return;

  record(makeTxMetadata(now_ms, Kind::TxInvalid, packet));
}

void Observer::txBlocked(uint64_t now_ms, const PacketContext& packet) {
  if (!enabled()) return;

  record(makeTxMetadata(now_ms, Kind::TxBlocked, packet));
}

}  // namespace nodus
