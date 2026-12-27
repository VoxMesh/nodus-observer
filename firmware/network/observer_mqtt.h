#pragma once

#include <observer.h>

namespace nodus {
namespace mqtt {

constexpr size_t kRawQueueCapacity = 16;
constexpr uint64_t kRawTtlMs = 120000;
constexpr size_t kRawTopicCapacity = 96;
constexpr size_t kRawPayloadCapacity = 1536;

enum class EnqueueResult : uint8_t { Accepted, Ignored, Duplicate, Invalid, Expired };

struct QueueCounters {
  uint64_t rawSeen;
  uint64_t accepted;
  uint64_t ignored;
  uint64_t duplicates;
  uint64_t invalid;
  uint64_t expired;
  uint64_t droppedOldest;
  uint64_t removed;
  size_t highWater;
};

// One owner task accesses this queue and the Observer. This class has no locking.
// It covers one boot and receives events in Observer sequence order. A network
// worker needs a separate synchronized handoff before using these values.
class RawQueue {
public:
  EnqueueResult enqueue(const Event& event, uint64_t nowMs);
  // Reading the head leaves it queued for retries. Removal is a local handoff,
  // and its counter makes no claim about MQTT PUBACK or receiver ingestion.
  bool front(uint64_t nowMs, Event& event);
  bool remove(uint64_t eventSeq);
  void clear() { head_ = 0; size_ = 0; }
  size_t size() const { return size_; }
  const QueueCounters& counters() const { return counters_; }

private:
  void expire(uint64_t nowMs);
  void discardFront();

  Event slots_[kRawQueueCapacity]{};
  QueueCounters counters_{};
  uint64_t lastRawSeq_ = 0;
  uint64_t lastReception_ = 0;
  uint64_t lastCaptureMs_ = 0;
  size_t head_ = 0;
  size_t size_ = 0;
};

struct PacketQueueCounters {
  uint64_t rxSeen;
  uint64_t txSeen;
  uint64_t ignored;
  uint64_t duplicates;
  uint64_t invalid;
  uint64_t expired;
  uint64_t droppedOldest;
  uint64_t removed;
  size_t highWater;
};

// Parsed RX and actual completed TX are exported as PACKET. A copied event is
// retained until local removal or expiry. Queue counters do not claim PUBACK.
// One owner task accesses this queue throughout one boot.
class PacketQueue {
public:
  EnqueueResult enqueue(const Event& event, uint64_t nowMs);
  bool front(uint64_t nowMs, Event& event);
  bool remove(uint64_t eventSeq);
  void clear() { head_ = 0; size_ = 0; }
  size_t size() const { return size_; }
  const PacketQueueCounters& counters() const { return counters_; }

private:
  void expire(uint64_t nowMs);
  void discardFront();

  Event slots_[kRawQueueCapacity]{};
  PacketQueueCounters counters_{};
  uint64_t lastSeq_ = 0;
  uint64_t lastReception_ = 0;
  uint64_t lastAttempt_ = 0;
  uint64_t lastCaptureMs_ = 0;
  size_t head_ = 0;
  size_t size_ = 0;
};

struct RawTarget {
  const char* iata;       // Three uppercase ASCII letters.
  const char* publicKey;  // Full 32-byte public identity encoded as 64 hex digits.
  const char* origin;     // Nonempty UTF-8 display name, at most 96 bytes.
};

// Supplied by a caller that has established UTC for the captured event.
// The formatter never reads or invents a wall clock. Wire timestamp is the
// explicit UTC text YYYY-MM-DDTHH:MM:SS.000000, matching the pinned donor's
// timestamp shape. The target receiver still requires an ingestion test.
struct UtcTimestamp {
  uint16_t year;
  uint8_t month;
  uint8_t day;
  uint8_t hour;
  uint8_t minute;
  uint8_t second;
};

// Snapshot of the radio owner's counters and its last successfully applied profile.
struct RadioTelemetry {
  float frequencyMhz, bandwidthKhz;
  uint8_t sf, cr;
  bool profileKnown;
  uint16_t errors;
  unsigned queueLength;
  int noiseDbm;
  uint32_t txAirSeconds, rxAirSeconds, receiveErrors;
  const char* model; // Static manufacturer string supplied by the detected board.
  int8_t powerDbm;
  bool powerKnown;
  uint32_t txAirMs, rxAirMs, txBudgetMs, txWindowMs;
};

struct RawMessage {
  char topic[kRawTopicCapacity];
  char payload[kRawPayloadCapacity];
  uint64_t eventSeq;
  uint64_t receptionId;
  uint8_t qos;
  bool retain;
};

enum class FormatResult : uint8_t { Ok, UnsupportedEvent, InvalidEvent, InvalidTarget, InvalidUtc };

FormatResult formatStatus(const RawTarget& target, const UtcTimestamp& utc, uint64_t uptimeSeconds,
                          const RadioTelemetry* radio, RawMessage& message);

FormatResult formatNodus(const Event& event, const RawTarget& target,
                         const UtcTimestamp& utc, RawMessage& message);

// RAW follows docs/MQTT.md. Parsed RX is deliberately a separate representation.
// Public keys and raw bytes are uppercase hex. Credentials are never inputs.
FormatResult formatRaw(const Event& event, const RawTarget& target,
                       const UtcTimestamp& utc, RawMessage& message);
FormatResult formatPacket(const Event& event, const RawTarget& target,
                          const UtcTimestamp& utc, RawMessage& message);

static_assert(sizeof(RawQueue) <= 6 * 1024, "Single receiver raw queue budget");
static_assert(sizeof(PacketQueue) <= 6 * 1024, "Single receiver packet queue budget");

}  // namespace mqtt
}  // namespace nodus
