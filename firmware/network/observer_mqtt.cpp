#include "observer_mqtt.h"
#include "meshcoretel_frames.h"
#include "utf8.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>

namespace nodus {
namespace mqtt {
namespace {

constexpr char kHex[] = "0123456789ABCDEF";
constexpr size_t kMaxRawJsonBytes =
    sizeof("{\"origin\":\"\",\"origin_id\":\"\",\"timestamp\":\"\",\"type\":\"RAW\",\"data\":\"\"}") - 1 +
    96 * 6 + 64 + 26 + 2 * kMaxRaw;
static_assert(kMaxRawJsonBytes + 1 <= kRawPayloadCapacity, "Bounded RAW JSON must fit its output");
static_assert(kMaxRaw == UINT8_MAX, "The Observer raw length must fit its event buffer");
constexpr size_t kMaxPacketJsonBytes =
    sizeof("{\"origin\":\"\",\"origin_id\":\"\",\"timestamp\":\"\",\"type\":\"PACKET\",\"direction\":\"rx\","
           "\"time\":\"\",\"date\":\"\",\"len\":\"\",\"packet_type\":\"\",\"route\":\"D\","
           "\"payload_len\":\"\",\"raw\":\"\",\"hash\":\"\",\"path\":\"\",\"SNR\":\"\",\"RSSI\":\"\"}") - 1 +
    96 * 6 + 64 + 26 + 8 + 10 + 3 + 2 + 3 + 2 * kMaxRaw + 16 + 16 + 43 + 11;
static_assert(kMaxPacketJsonBytes + 1 <= kRawPayloadCapacity, "Bounded PACKET JSON must fit its output");

bool validRaw(const Event& event) {
  return event.meta.kind == Kind::RxRaw && event.meta.event_seq != 0 &&
         event.meta.reception_id != 0 && event.meta.raw_len != 0 &&
         (event.meta.valid_fields & HasWireLength) != 0 &&
         event.meta.wire_len == event.meta.raw_len;
}

bool validPacketEvent(const Event& event) {
  if (event.meta.event_seq == 0 || event.meta.raw_len == 0 ||
      (event.meta.valid_fields & HasWireLength) == 0 || event.meta.wire_len != event.meta.raw_len) return false;
  if (event.meta.kind == Kind::RxParsed) {
    return event.meta.reception_id != 0 && (event.meta.valid_fields & HasRouteAndType) != 0;
  }
  return event.meta.kind == Kind::TxComplete && event.meta.queue_id != 0 && event.meta.attempt_id != 0;
}

size_t boundedLength(const char* value, size_t maximum) {
  if (!value) return 0;
  size_t length = 0;
  while (length <= maximum && value[length] != '\0') ++length;
  return length;
}

int hexDigit(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

bool prepareTarget(const RawTarget& target, char (&publicKey)[65], size_t& originLength) {
  if (boundedLength(target.iata, 3) != 3 || boundedLength(target.publicKey, 64) != 64) return false;
  for (size_t i = 0; i < 3; ++i) {
    if (target.iata[i] < 'A' || target.iata[i] > 'Z') return false;
  }
  for (size_t i = 0; i < 64; ++i) {
    const int digit = hexDigit(target.publicKey[i]);
    if (digit < 0) return false;
    publicKey[i] = kHex[digit];
  }
  publicKey[64] = '\0';
  originLength = boundedLength(target.origin, 96);
  return originLength != 0 && originLength <= 96 && validUtf8(target.origin, originLength);
}

bool validUtc(const UtcTimestamp& utc) {
  if (utc.year < 1970 || utc.year > 9999 || utc.month == 0 || utc.month > 12 ||
      utc.day == 0 || utc.hour > 23 || utc.minute > 59 || utc.second > 59) return false;
  constexpr uint8_t days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const bool leap = utc.year % 4 == 0 && (utc.year % 100 != 0 || utc.year % 400 == 0);
  const uint8_t limit = static_cast<uint8_t>(days[utc.month - 1] + (utc.month == 2 && leap ? 1 : 0));
  return utc.day <= limit;
}

void append(char*& destination, const char* text) {
  const size_t length = std::strlen(text);
  std::memcpy(destination, text, length);
  destination += length;
}

void appendEscaped(char*& destination, const char* text, size_t length) {
  for (size_t i = 0; i < length; ++i) {
    const auto byte = static_cast<uint8_t>(text[i]);
    if (byte == '"' || byte == '\\') {
      *destination++ = '\\';
      *destination++ = static_cast<char>(byte);
    } else if (byte < 0x20) {
      append(destination, "\\u00");
      *destination++ = kHex[byte >> 4];
      *destination++ = kHex[byte & 0x0f];
    } else {
      *destination++ = static_cast<char>(byte);
    }
  }
}

bool formatTimestamp(const UtcTimestamp& utc, char (&timestamp)[32]) {
  if (!validUtc(utc)) return false;
  return std::snprintf(timestamp, sizeof(timestamp), "%04u-%02u-%02uT%02u:%02u:%02u.000000",
      unsigned(utc.year), unsigned(utc.month), unsigned(utc.day), unsigned(utc.hour),
      unsigned(utc.minute), unsigned(utc.second)) == 26;
}

void appendHex(char*& destination, const uint8_t* bytes, size_t length) {
  for (size_t i = 0; i < length; ++i) {
    *destination++ = kHex[bytes[i] >> 4];
    *destination++ = kHex[bytes[i] & 0x0f];
  }
}

void appendEnvelope(char*& destination, const RawTarget& target, const char* publicKey,
                    size_t originLength, const char* timestamp) {
  append(destination, "{\"origin\":\"");
  appendEscaped(destination, target.origin, originLength);
  append(destination, "\",\"origin_id\":\"");
  append(destination, publicKey);
  append(destination, "\",\"timestamp\":\"");
  append(destination, timestamp);
}

}  // namespace

void RawQueue::discardFront() {
  head_ = (head_ + 1) % kRawQueueCapacity;
  --size_;
}

void RawQueue::expire(uint64_t nowMs) {
  while (size_ != 0) {
    const uint64_t captured = slots_[head_].meta.monotonic_ms;
    if (nowMs < captured || nowMs - captured < kRawTtlMs) return;
    discardFront();
    ++counters_.expired;
  }
}

EnqueueResult RawQueue::enqueue(const Event& event, uint64_t nowMs) {
  if (event.meta.kind != Kind::RxRaw) {
    ++counters_.ignored;
    return EnqueueResult::Ignored;
  }
  if (!validRaw(event) || nowMs < event.meta.monotonic_ms) {
    ++counters_.invalid;
    return EnqueueResult::Invalid;
  }
  if (event.meta.event_seq <= lastRawSeq_ || event.meta.reception_id <= lastReception_) {
    ++counters_.duplicates;
    return EnqueueResult::Duplicate;
  }
  if (event.meta.monotonic_ms < lastCaptureMs_) {
    ++counters_.invalid;
    return EnqueueResult::Invalid;
  }
  lastRawSeq_ = event.meta.event_seq;
  lastReception_ = event.meta.reception_id;
  lastCaptureMs_ = event.meta.monotonic_ms;
  ++counters_.rawSeen;
  expire(nowMs);
  if (nowMs - event.meta.monotonic_ms >= kRawTtlMs) {
    ++counters_.expired;
    return EnqueueResult::Expired;
  }
  if (size_ == kRawQueueCapacity) {
    discardFront();
    ++counters_.droppedOldest;
  }
  slots_[(head_ + size_) % kRawQueueCapacity] = event;
  ++size_;
  ++counters_.accepted;
  if (size_ > counters_.highWater) counters_.highWater = size_;
  return EnqueueResult::Accepted;
}

bool RawQueue::front(uint64_t nowMs, Event& event) {
  expire(nowMs);
  if (size_ == 0 || nowMs < slots_[head_].meta.monotonic_ms) return false;
  event = slots_[head_];
  return true;
}

bool RawQueue::remove(uint64_t eventSeq) {
  if (size_ == 0 || slots_[head_].meta.event_seq != eventSeq) return false;
  discardFront();
  ++counters_.removed;
  return true;
}

void PacketQueue::discardFront() {
  head_ = (head_ + 1) % kRawQueueCapacity;
  --size_;
}

void PacketQueue::expire(uint64_t nowMs) {
  while (size_ != 0) {
    const uint64_t captured = slots_[head_].meta.monotonic_ms;
    if (nowMs < captured || nowMs - captured < kRawTtlMs) return;
    discardFront();
    ++counters_.expired;
  }
}

EnqueueResult PacketQueue::enqueue(const Event& event, uint64_t nowMs) {
  const bool rx = event.meta.kind == Kind::RxParsed;
  if (!rx && event.meta.kind != Kind::TxComplete) {
    ++counters_.ignored;
    return EnqueueResult::Ignored;
  }
  if (!validPacketEvent(event) || nowMs < event.meta.monotonic_ms) {
    ++counters_.invalid;
    return EnqueueResult::Invalid;
  }
  if (event.meta.event_seq <= lastSeq_ || (rx && event.meta.reception_id <= lastReception_) ||
      (!rx && event.meta.attempt_id <= lastAttempt_)) {
    ++counters_.duplicates;
    return EnqueueResult::Duplicate;
  }
  if (event.meta.monotonic_ms < lastCaptureMs_) {
    ++counters_.invalid;
    return EnqueueResult::Invalid;
  }
  lastSeq_ = event.meta.event_seq;
  lastCaptureMs_ = event.meta.monotonic_ms;
  if (rx) {
    lastReception_ = event.meta.reception_id;
    ++counters_.rxSeen;
  } else {
    lastAttempt_ = event.meta.attempt_id;
    ++counters_.txSeen;
  }
  expire(nowMs);
  if (nowMs - event.meta.monotonic_ms >= kRawTtlMs) {
    ++counters_.expired;
    return EnqueueResult::Expired;
  }
  if (size_ == kRawQueueCapacity) {
    discardFront();
    ++counters_.droppedOldest;
  }
  slots_[(head_ + size_) % kRawQueueCapacity] = event;
  ++size_;
  if (size_ > counters_.highWater) counters_.highWater = size_;
  return EnqueueResult::Accepted;
}

bool PacketQueue::front(uint64_t nowMs, Event& event) {
  expire(nowMs);
  if (size_ == 0 || nowMs < slots_[head_].meta.monotonic_ms) return false;
  event = slots_[head_];
  return true;
}

bool PacketQueue::remove(uint64_t eventSeq) {
  if (size_ == 0 || slots_[head_].meta.event_seq != eventSeq) return false;
  discardFront();
  ++counters_.removed;
  return true;
}

FormatResult formatNodus(const Event& event, const RawTarget& target,
                         const UtcTimestamp& utc, RawMessage& message) {
  message = {};
  const bool raw = event.meta.kind == Kind::RxRaw;
  if (!raw && event.meta.kind != Kind::RxParsed && event.meta.kind != Kind::TxComplete) return FormatResult::UnsupportedEvent;
  if (raw ? !validRaw(event) : !validPacketEvent(event)) return FormatResult::InvalidEvent;

  char key[65], timestamp[32];
  size_t nameBytes;
  if (!prepareTarget(target, key, nameBytes)) return FormatResult::InvalidTarget;
  if (!formatTimestamp(utc, timestamp)) return FormatResult::InvalidUtc;
  const char* kind = raw ? "raw" : event.meta.kind == Kind::TxComplete ? "tx" : "rx";
  std::snprintf(message.topic, sizeof(message.topic), "nodus/%s/events/%s", key, kind);
  const int used = std::snprintf(message.payload, sizeof(message.payload),
      "{\"seq\":\"%llu\",\"reception\":\"%llu\",\"ms\":\"%llu\",\"utc\":\"%sZ\",\"kind\":\"%s\",\"frame\":\"",
      static_cast<unsigned long long>(event.meta.event_seq), static_cast<unsigned long long>(event.meta.reception_id),
      static_cast<unsigned long long>(event.meta.monotonic_ms), timestamp, kind);
  if (used < 0 || static_cast<size_t>(used) + 2U * event.meta.raw_len + 3 > sizeof(message.payload)) return FormatResult::InvalidEvent;
  char* out = message.payload + used;
  appendHex(out, event.raw, event.meta.raw_len);
  append(out, "\"}");
  *out = '\0';
  message.eventSeq = event.meta.event_seq;
  message.receptionId = event.meta.reception_id;
  message.qos = 1;
  return FormatResult::Ok;
}

FormatResult formatStatus(const RawTarget& target, const UtcTimestamp& utc, uint64_t uptimeSeconds,
                          const RadioTelemetry* radio, RawMessage& message) {
  message = {};
  char publicKey[65], timestamp[32];
  size_t originLength;
  if (!prepareTarget(target, publicKey, originLength)) return FormatResult::InvalidTarget;
  if (!formatTimestamp(utc, timestamp)) return FormatResult::InvalidUtc;

  char* output = message.payload;
  appendEnvelope(output, target, publicKey, originLength, timestamp);
  // Overwrite previously retained labels without disclosing a private build or naming another client.
  append(output, "\",\"status\":\"online\"");
  const size_t modelLength = radio ? boundedLength(radio->model, 32) : 0;
  if (modelLength && modelLength <= 32 && validUtf8(radio->model, modelLength)) {
    append(output, ",\"model\":\"");
    appendEscaped(output, radio->model, modelLength);
    append(output, "\"");
  }
  append(output, ",\"firmware_version\":\"unspecified\",\"client_version\":\"unspecified\"");
  char text[160];
  if (radio && radio->profileKnown) {
    std::snprintf(text, sizeof(text), ",\"radio\":\"%.6f,%.1f,%u,%u\"",
                  double(radio->frequencyMhz), double(radio->bandwidthKhz), unsigned(radio->sf), unsigned(radio->cr));
    append(output, text);
  }
  std::snprintf(text, sizeof(text), ",\"stats\":{\"uptime_secs\":%llu", static_cast<unsigned long long>(uptimeSeconds));
  append(output, text);
  if (radio) {
    std::snprintf(text, sizeof(text), ",\"errors\":%u,\"queue_len\":%u,\"tx_air_secs\":%lu,"
                  "\"rx_air_secs\":%lu,\"recv_errors\":%lu", unsigned(radio->errors), radio->queueLength,
                  static_cast<unsigned long>(radio->txAirSeconds), static_cast<unsigned long>(radio->rxAirSeconds),
                  static_cast<unsigned long>(radio->receiveErrors));
    append(output, text);
    if (radio->noiseDbm < 0) {
      std::snprintf(text, sizeof(text), ",\"noise_floor\":%d", radio->noiseDbm);
      append(output, text);
    }
  }
  append(output, "}}");
  *output = '\0';
  std::snprintf(message.topic, sizeof(message.topic), "meshcore/%s/%s/status", target.iata, publicKey);
  message.qos = 1;
  message.retain = true;
  return FormatResult::Ok;
}

FormatResult formatRaw(const Event& event, const RawTarget& target,
                       const UtcTimestamp& utc, RawMessage& message) {
  message = {};
  if (event.meta.kind != Kind::RxRaw) return FormatResult::UnsupportedEvent;
  if (!validRaw(event)) return FormatResult::InvalidEvent;
  char publicKey[65];
  size_t originLength;
  if (!prepareTarget(target, publicKey, originLength)) return FormatResult::InvalidTarget;
  char timestamp[32];
  if (!formatTimestamp(utc, timestamp)) return FormatResult::InvalidUtc;
  std::snprintf(message.topic, sizeof(message.topic), "meshcore/%s/%s/raw", target.iata, publicKey);
  // All inputs are bounded above. Even an origin of 96 escaped control bytes
  // and a 255-byte frame fit within kRawPayloadCapacity, including its NUL.
  char* output = message.payload;
  appendEnvelope(output, target, publicKey, originLength, timestamp);
  append(output, "\",\"type\":\"RAW\",\"data\":\"");
  appendHex(output, event.raw, event.meta.raw_len);
  append(output, "\"}");
  *output = '\0';
  message.eventSeq = event.meta.event_seq;
  message.receptionId = event.meta.reception_id;
  message.qos = 1;
  message.retain = false;
  return FormatResult::Ok;
}

FormatResult formatPacket(const Event& event, const RawTarget& target,
                          const UtcTimestamp& utc, RawMessage& message) {
  message = {};
  if (event.meta.kind != Kind::RxParsed && event.meta.kind != Kind::TxComplete) {
    return FormatResult::UnsupportedEvent;
  }
  PacketFields fields{};
  if (!validPacketEvent(event) || !extractPacketFields(event, fields)) return FormatResult::InvalidEvent;
  const bool rx = event.meta.kind == Kind::RxParsed;
  if (rx && (event.meta.route != (event.raw[0] & 3) || event.meta.payload_type != fields.payloadType)) {
    return FormatResult::InvalidEvent;
  }
  if (rx && (((event.meta.valid_fields & HasSnr) != 0 && !std::isfinite(event.meta.snr_db)) ||
      ((event.meta.valid_fields & HasRssi) != 0 && (!std::isfinite(event.meta.rssi_dbm) ||
       double(event.meta.rssi_dbm) < std::numeric_limits<int>::min() ||
       double(event.meta.rssi_dbm) > std::numeric_limits<int>::max())))) return FormatResult::InvalidEvent;
  char publicKey[65];
  size_t originLength;
  if (!prepareTarget(target, publicKey, originLength)) return FormatResult::InvalidTarget;
  char timestamp[32];
  if (!formatTimestamp(utc, timestamp)) return FormatResult::InvalidUtc;
  std::snprintf(message.topic, sizeof(message.topic), "meshcore/%s/%s/packets", target.iata, publicKey);
  char* output = message.payload;
  appendEnvelope(output, target, publicKey, originLength, timestamp);
  append(output, "\",\"type\":\"PACKET\",\"direction\":\"");
  append(output, rx ? "rx" : "tx");
  append(output, "\",\"time\":\"");
  char text[64];
  std::snprintf(text, sizeof(text), "%02u:%02u:%02u", unsigned(utc.hour), unsigned(utc.minute), unsigned(utc.second));
  append(output, text);
  append(output, "\",\"date\":\"");
  std::snprintf(text, sizeof(text), "%02u/%02u/%04u", unsigned(utc.day), unsigned(utc.month), unsigned(utc.year));
  append(output, text);
  append(output, "\",\"len\":\"");
  std::snprintf(text, sizeof(text), "%u", unsigned(event.meta.raw_len));
  append(output, text);
  append(output, "\",\"packet_type\":\"");
  std::snprintf(text, sizeof(text), "%u", unsigned(fields.payloadType));
  append(output, text);
  append(output, "\",\"route\":\"");
  append(output, fields.direct ? "D" : "F");
  append(output, "\",\"payload_len\":\"");
  std::snprintf(text, sizeof(text), "%u", unsigned(fields.payloadLength));
  append(output, text);
  append(output, "\",\"raw\":\"");
  appendHex(output, event.raw, event.meta.raw_len);
  if (rx && (event.meta.valid_fields & HasSnr) != 0) {
    append(output, "\",\"SNR\":\"");
    std::snprintf(text, sizeof(text), "%.1f", double(event.meta.snr_db));
    append(output, text);
  }
  if (rx && (event.meta.valid_fields & HasRssi) != 0) {
    append(output, "\",\"RSSI\":\"");
    std::snprintf(text, sizeof(text), "%d", int(event.meta.rssi_dbm));
    append(output, text);
  }
  append(output, "\",\"hash\":\"");
  appendHex(output, fields.hash, sizeof(fields.hash));
  if (fields.direct && fields.pathHashCount != 0) {
    append(output, "\",\"path\":\"");
    std::snprintf(text, sizeof(text), "path_%ux%u_%ub", unsigned(fields.pathHashCount),
                  unsigned(fields.pathHashSize), unsigned(fields.pathBytes));
    append(output, text);
  }
  append(output, "\"}");
  *output = '\0';
  message.eventSeq = event.meta.event_seq;
  message.receptionId = event.meta.reception_id;
  message.qos = 1;
  message.retain = false;
  return FormatResult::Ok;
}

}  // namespace mqtt
}  // namespace nodus
