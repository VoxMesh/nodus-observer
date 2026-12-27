#pragma once

#include <stddef.h>
#include <stdint.h>
#include <type_traits>

namespace nodus {

constexpr size_t kQueueCapacity = 64;
constexpr size_t kMaxRaw = 255;

enum class Kind : uint8_t {
  RxRaw,
  RxParsed,
  RxDriverError,
  RxStartFailed,
  RxPoolEmpty,
  RxParseRejected,
  RxQueueFull,
  TxPoolEmpty,
  TxQueued,
  TxQueueFull,
  TxStarted,
  TxStartFailed,
  TxComplete,
  TxTimeout,
  TxInvalid,
  TxBlocked,
  Count
};

enum class Origin : uint8_t {
  Unknown,
  Own,
  OwnAdvert,
  OwnManagement,
  Forwarded,
  Count
};

enum Field : uint8_t {
  HasWireLength = 1 << 0,
  HasRouteAndType = 1 << 1,
  HasRssi = 1 << 2,
  HasSnr = 1 << 3,
  HasSchedule = 1 << 4,
  HasDriverStatus = 1 << 5
};

enum class SignalState : uint8_t {
  Unavailable,
  Measured,
  ReadError
};

struct SignalReading {
  float value;
  SignalState state;
};

enum SignalError : uint8_t {
  RssiReadError = 1 << 0,
  SnrReadError = 1 << 1
};

// Kept on the radio owner's Packet. Reset on both allocation and release.
struct alignas(8) PacketContext {
  uint64_t reception_id;
  uint64_t queue_id;
  uint64_t attempt_id;
  uint16_t wire_len;
  Origin origin;

  void reset() { *this = {}; }
};

struct alignas(8) Metadata {
  uint64_t event_seq;
  uint64_t monotonic_ms;
  uint64_t reception_id;
  uint64_t queue_id;
  uint64_t attempt_id;
  float rssi_dbm;
  float snr_db;
  uint32_t scheduled_for_ms;
  int16_t driver_status;
  uint16_t wire_len;
  uint8_t route;
  uint8_t payload_type;
  uint8_t priority;
  Kind kind;
  Origin origin;
  uint8_t valid_fields;
  uint8_t raw_len;
  uint8_t signal_errors;
};

struct Event {
  Metadata meta;
  uint8_t raw[kMaxRaw];
};

struct Counters {
  uint64_t attempts;
  uint64_t accepted;
  uint64_t dropped_full;
  uint64_t dropped_invalid;
  uint64_t consumed;
  uint64_t last_event_seq;
  uint64_t physical_rx;
  uint64_t rx_crc_errors;
  size_t high_water;

  uint64_t observed(Kind kind) const;
  uint64_t observed(Kind kind, Origin origin) const;
  uint64_t dropped(Kind kind) const;

private:
  friend class Observer;
  uint64_t observed_[static_cast<size_t>(Kind::Count)][static_cast<size_t>(Origin::Count)];
  uint64_t dropped_[static_cast<size_t>(Kind::Count)];
};

// The producer, consumer, and diagnostics run in the same radio owner task.
class Observer {
public:
  Observer() = default;
  Observer(const Observer&) = delete;
  Observer& operator=(const Observer&) = delete;

  void setEnabled(bool enabled) { disabled_ = !enabled; }
  bool enabled() const { return !disabled_; }
  const Counters& counters() const { return counters_; }
  size_t size() const { return size_; }
  const Metadata* lastConsumed() const;
  bool tryPop(Event& out);
  size_t consume(size_t budget);

  uint64_t rxRaw(uint64_t now_ms, const uint8_t* raw, size_t length, float rssi, float snr);
  uint64_t rxRaw(uint64_t now_ms, const uint8_t* raw, size_t length, SignalReading rssi, SignalReading snr);
  void rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route, uint8_t payload_type);
  void rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route, uint8_t payload_type,
                float rssi, float snr);
  void rxParsed(uint64_t now_ms, uint64_t id, uint16_t wire_len, uint8_t route, uint8_t payload_type,
                SignalReading rssi, SignalReading snr, const uint8_t* raw = nullptr,
                size_t raw_length = 0);
  void rxFailure(uint64_t now_ms, Kind kind, uint64_t id = 0);
  void driverFailure(uint64_t now_ms, Kind kind, int16_t status);
  void txPoolEmpty(uint64_t now_ms);
  void txQueued(uint64_t now_ms, PacketContext& packet, bool accepted, uint8_t priority,
                uint32_t scheduled_for);
  void txStarted(uint64_t now_ms, PacketContext& packet, bool accepted, uint16_t wire_len,
                 const uint8_t* raw = nullptr);
  void txFinished(uint64_t now_ms, const PacketContext& packet, bool timed_out);
  void txInvalid(uint64_t now_ms, const PacketContext& packet);
  void txBlocked(uint64_t now_ms, const PacketContext& packet);

private:
  void record(Metadata meta, const uint8_t* raw = nullptr, size_t length = 0, bool valid = true);
  void releaseFront();

  Event slots_[kQueueCapacity]{};
  Counters counters_{};
  Metadata last_consumed_{};
  // Dispatcher permits one on-air transmission at a time.
  uint8_t active_tx_[kMaxRaw]{};
  uint64_t active_tx_id_ = 0;
  size_t active_tx_size_ = 0;
  uint64_t next_queue_id_ = 0;
  uint64_t next_attempt_id_ = 0;
  size_t head_ = 0;
  size_t size_ = 0;
  bool disabled_ = false;
};

extern Observer observer;

static_assert(std::is_trivially_copyable<Event>::value, "Observer events must be value records");
static_assert(sizeof(PacketContext) == 32, "packet context size");
static_assert(sizeof(Event) == 320 && alignof(Event) == 8, "slot layout");
static_assert(kQueueCapacity * sizeof(Event) <= 24 * 1024, "ingress budget");
static_assert(sizeof(Observer) <= 26 * 1024, "Observer static memory budget");

}  // namespace nodus
