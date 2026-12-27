#include "storage.h"
#include "network/broker_presets.h"
#include "alpha/settings.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

using namespace nodus::storage;

constexpr size_t kSector = 4096;
constexpr size_t kHeader = 48;
constexpr size_t kMarker = 44;
constexpr size_t kPolicySlot = 64;
constexpr size_t kMigrationConfirmation = 64;
constexpr size_t kNoFault = std::numeric_limits<size_t>::max();

enum class Operation { Read, Write, Erase };

struct Access {
  Operation operation;
  Bank bank;
  size_t offset;
  size_t length;
};

class NorFlash : public Flash {
 public:
  explicit NorFlash(size_t bytes)
      : banks_{{std::vector<uint8_t>(bytes, 0xff), std::vector<uint8_t>(bytes, 0xff)}} {}

  size_t size(Bank bank) const override { return data(bank).size(); }

  bool read(Bank bank, size_t offset, void* destination, size_t length) const override {
    if (!contains(bank, offset, length)) return false;
    const size_t index = accesses.size();
    size_t copied;
    const bool interrupted = access(Operation::Read, bank, offset, length, copied);
    if (copied != 0) std::memcpy(destination, &data(bank)[offset], copied);
    if (copied != 0 && index == corruptReadIndex_) static_cast<uint8_t*>(destination)[0] ^= 0x80;
    return !interrupted;
  }

  bool erase(Bank bank) override {
    const size_t length = size(bank);
    if (length == 0 || length % kSector != 0) return false;
    size_t erased;
    const bool interrupted = access(Operation::Erase, bank, 0, length, erased);
    auto& bytes = data(bank);
    std::fill_n(bytes.begin(), erased, 0xff);
    return !interrupted;
  }

  bool write(Bank bank, size_t offset, const void* source, size_t length) override {
    if (!contains(bank, offset, length)) return false;
    const auto* input = static_cast<const uint8_t*>(source);
    auto& bytes = data(bank);
    for (size_t i = 0; i < length; ++i) {
      if ((bytes[offset + i] & input[i]) != input[i]) return false;
    }
    size_t written;
    const bool interrupted = access(Operation::Write, bank, offset, length, written);
    if (written != 0) std::copy_n(input, written, bytes.begin() + offset);
    return !interrupted;
  }

  void trace() { arm(kNoFault, 0); }

  void arm(size_t index, size_t prefix) {
    accesses.clear();
    faultIndex_ = index;
    corruptReadIndex_ = kNoFault;
    prefix_ = prefix;
    tracing_ = true;
    interrupted_ = false;
  }

  void corruptReadAt(size_t index) {
    trace();
    corruptReadIndex_ = index;
  }

  bool interrupted() const { return interrupted_; }

  void resume() {
    faultIndex_ = kNoFault;
    corruptReadIndex_ = kNoFault;
    interrupted_ = false;
    tracing_ = false;
    accesses.clear();
  }

  std::vector<uint8_t>& data(Bank bank) { return banks_[static_cast<size_t>(bank)]; }
  const std::vector<uint8_t>& data(Bank bank) const { return banks_[static_cast<size_t>(bank)]; }

  mutable std::vector<Access> accesses;

 private:
  bool contains(Bank bank, size_t offset, size_t length) const {
    return offset <= size(bank) && length <= size(bank) - offset;
  }

  bool access(Operation operation, Bank bank, size_t offset, size_t length, size_t& completed) const {
    completed = length;
    if (interrupted_) {
      completed = 0;
    } else if (tracing_ && accesses.size() == faultIndex_) {
      interrupted_ = true;
      completed = std::min(length, prefix_);
    }
    if (tracing_) accesses.push_back({operation, bank, offset, length});
    return interrupted_;
  }

  std::array<std::vector<uint8_t>, 2> banks_;
  size_t faultIndex_ = kNoFault;
  size_t corruptReadIndex_ = kNoFault;
  size_t prefix_ = 0;
  bool tracing_ = false;
  mutable bool interrupted_ = false;
};

const DeviceId kDevice{{0x4e, 0x6f, 0x64, 0x75, 0x73, 0x2d, 0x50, 0x30,
                       0x34, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x00, 0x01}};
const uint8_t kIdentity[]{0x01, 0x52, 0x41, 0x44, 0x49, 0x4f, 0x2d, 0x54, 0x45, 0x53, 0x54};
const Config kFirst{1, 30, false};
const Config kNext{1, 90, false};
const Policy kGranted{true, true};
const Policy kDenied{false, false};
const Trust kTrust{4, 5, 6, 7};
const Trust kHigherTrust{5, 6, 7, 8};

struct Media {
  NorFlash identity{0x10000};
  NorFlash config{0x20000};
  NorFlash policy{0x8000};
  NorFlash trust{0x20000};

  Storage open(uint16_t maxSchema = 2, uint16_t semantics = 1, const DeviceId& device = kDevice) {
    return Storage(identity, config, policy, trust, device, maxSchema, semantics);
  }

  void initialize() {
    auto storage = open();
    assert(storage.provisionIdentity(kIdentity, sizeof(kIdentity)) == Status::Ok);
    assert(storage.apply(kFirst, 0) == Status::Ok);
  }
};

void expectConfig(const Snapshot& snapshot, uint16_t schema, uint16_t seconds, uint64_t revision) {
  assert(snapshot.config.status == Status::Ok);
  assert(snapshot.config.revision == revision);
  assert(snapshot.config.value.schema == schema);
  assert(snapshot.config.value.reportSeconds == seconds);
}

void expectDenied(const Snapshot& snapshot) {
  assert(!snapshot.policy.value.autoUpdate);
  assert(!snapshot.policy.value.telemetry);
}

void expectTrust(const Snapshot& snapshot, uint64_t revision, const Trust& value) {
  assert(snapshot.trust.status == Status::Ok && snapshot.trust.revision == revision);
  const auto& trust = snapshot.trust.value;
  assert(trust.root == value.root && trust.targets == value.targets &&
         trust.snapshot == value.snapshot && trust.timestamp == value.timestamp);
}

void expectNoTrust(const Snapshot& snapshot) {
  assert(snapshot.trust.status != Status::Ok);
  const auto& trust = snapshot.trust.value;
  assert(trust.root == 0 && trust.targets == 0 && trust.snapshot == 0 && trust.timestamp == 0);
}

void expectIdentity(Media& media) {
  uint8_t material[sizeof(kIdentity)]{};
  size_t length = 0;
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::Ok);
  assert(length == sizeof(kIdentity) && std::memcmp(material, kIdentity, length) == 0);
}

bool isMarker(const Access& access) {
  return access.operation == Operation::Write && access.offset % kPolicySlot == kMarker &&
         access.length == 4;
}

std::vector<size_t> cutPrefixes(const Access& access) {
  if (access.operation == Operation::Read) return {0};
  std::vector<size_t> prefixes{0, 1, access.length / 2, access.length - 1, access.length};
  if (access.operation == Operation::Erase) prefixes.push_back(kSector);
  std::sort(prefixes.begin(), prefixes.end());
  prefixes.erase(std::unique(prefixes.begin(), prefixes.end()), prefixes.end());
  return prefixes;
}

struct Cut {
  size_t operation;
  size_t prefix;
  const Access& access;

  bool completes(size_t index) const {
    return operation > index || (operation == index && prefix == access.length);
  }

  bool starts(size_t index) const {
    return operation > index || (operation == index && prefix != 0);
  }
};

std::vector<size_t> exhaustivePrefixes(const Access& access) {
  if (access.operation == Operation::Read) return {0};
  std::vector<size_t> prefixes;
  if (access.operation == Operation::Write) {
    for (size_t prefix = 0; prefix <= access.length; ++prefix) prefixes.push_back(prefix);
  } else {
    prefixes.push_back(1);  // A partially erased sector can damage its old header.
    for (size_t prefix = 0; prefix <= access.length; prefix += kSector) prefixes.push_back(prefix);
  }
  return prefixes;
}

size_t findAccess(const std::vector<Access>& accesses, Operation operation, Bank bank,
                  size_t offset) {
  const auto found = std::find_if(accesses.begin(), accesses.end(), [&](const Access& access) {
    return access.operation == operation && access.bank == bank && access.offset == offset;
  });
  assert(found != accesses.end());
  return static_cast<size_t>(found - accesses.begin());
}

template <typename Action, typename Verify>
size_t runCuts(const Media& baseline, NorFlash Media::*partition, Action perform, Verify verify) {
  Media successful = baseline;
  (successful.*partition).trace();
  assert(perform(successful) == Status::Ok);
  const auto& accesses = (successful.*partition).accesses;
  assert(!accesses.empty());
  size_t cases = 0;
  for (size_t index = 0; index < accesses.size(); ++index) {
    const auto& access = accesses[index];
    for (size_t prefix : exhaustivePrefixes(access)) {
      Media interrupted = baseline;
      auto& flash = interrupted.*partition;
      flash.arm(index, prefix);
      const Status result = perform(interrupted);
      if (!flash.interrupted() || result == Status::Ok) {
        std::fprintf(stderr, "expected failed cut at operation %zu, bank %d, offset %zu, prefix %zu/%zu\n",
                     index, static_cast<int>(access.bank), access.offset, prefix, access.length);
        assert(false);
      }
      flash.resume();
      verify(interrupted, accesses, Cut{index, prefix, access});
      ++cases;
    }
  }
  return cases;
}

template <typename Action>
void cutHeader(Media& media, NorFlash Media::*partition, Action perform, Bank bank, size_t offset) {
  Media successful = media;
  (successful.*partition).trace();
  assert(perform(successful) == Status::Ok);
  const auto& accesses = (successful.*partition).accesses;
  const auto header = findAccess(accesses, Operation::Write, bank, offset);
  auto& flash = media.*partition;
  flash.arm(header, 12);
  assert(perform(media) == Status::IoError);
  assert(flash.interrupted());
  flash.resume();
}

// Record CRC-32/ISO-HDLC, calculated independently using a nibble table.
uint32_t recordCrc(const std::vector<uint8_t>& bytes, size_t payloadLength) {
  constexpr uint32_t table[] = {
      0,          0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4,
      0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
      0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c};
  uint32_t crc = 0xffffffff;
  for (size_t i = 0; i < 40 + payloadLength; ++i) {
    crc ^= bytes[i < 40 ? i : kHeader + i - 40];
    crc = (crc >> 4) ^ table[crc & 0xf];
    crc = (crc >> 4) ^ table[crc & 0xf];
  }
  return ~crc;
}

void put32(std::vector<uint8_t>& bytes, size_t offset, uint32_t value) {
  for (size_t i = 0; i < 4; ++i) bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

void put64(std::vector<uint8_t>& bytes, size_t offset, uint64_t value) {
  for (size_t i = 0; i < 8; ++i) bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

size_t payloadLength(const std::vector<uint8_t>& bytes) {
  uint32_t length = 0;
  for (size_t i = 0; i < 4; ++i) length |= static_cast<uint32_t>(bytes[20 + i]) << (8 * i);
  return length;
}

void setMirroredRevision(NorFlash& flash, uint64_t revision) {
  for (Bank bank : {Bank::A, Bank::B}) {
    auto& bytes = flash.data(bank);
    put64(bytes, 12, revision);
    put32(bytes, 40, recordCrc(bytes, payloadLength(bytes)));
  }
}

template <typename Action>
void expectNoMutation(Media& media, Status expected, Action perform) {
  const Media before = media;
  NorFlash* regions[] = {&media.identity, &media.config, &media.policy, &media.trust};
  const NorFlash* originals[] = {&before.identity, &before.config, &before.policy, &before.trust};
  for (NorFlash* region : regions) region->trace();
  assert(perform(media) == expected);
  for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i) {
    for (const auto& access : regions[i]->accesses) assert(access.operation == Operation::Read);
    for (Bank bank : {Bank::A, Bank::B}) assert(regions[i]->data(bank) == originals[i]->data(bank));
    regions[i]->resume();
  }
}

void testNorModel() {
  NorFlash flash(kSector);
  const uint8_t values[]{0x00, 0x0f};
  const uint8_t erased[]{0xff, 0xff};
  uint8_t readback[2]{};
  assert(flash.write(Bank::A, kSector - 2, values, sizeof(values)));
  assert(!flash.write(Bank::A, kSector - 2, erased, sizeof(erased)));
  assert(!flash.read(Bank::A, kSector - 1, readback, sizeof(readback)));
  assert(!flash.write(Bank::B, kSector - 1, values, sizeof(values)));
  assert(!flash.read(Bank::A, kNoFault, readback, sizeof(readback)));
  assert(flash.read(Bank::A, kSector - 2, readback, sizeof(readback)));
  assert(std::memcmp(readback, values, sizeof(values)) == 0);
  assert(flash.read(Bank::B, kSector - 2, readback, sizeof(readback)));
  assert(std::memcmp(readback, erased, sizeof(erased)) == 0);
  assert(flash.erase(Bank::A));
  assert(flash.read(Bank::A, kSector - 2, readback, sizeof(readback)));
  assert(std::memcmp(readback, erased, sizeof(erased)) == 0);
  NorFlash unaligned(kSector + 1);
  assert(!unaligned.erase(Bank::A));
}

void testGenerations() {
  Media media;
  assert(media.open().load().identity == Status::Empty);
  expectDenied(media.open().load());
  media.initialize();
  expectConfig(media.open().load(), 1, 30, 1);
  uint8_t material[sizeof(kIdentity)]{};
  size_t length = 0;
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::Ok);
  assert(length == sizeof(kIdentity) && std::memcmp(material, kIdentity, length) == 0);

  Config draft = media.open().load().config.value;
  draft.reportSeconds = 90;
  expectConfig(media.open().load(), 1, 30, 1);
  assert(media.open().apply(draft, 1) == Status::Ok);
  assert(media.open().apply(kFirst, 1) == Status::Stale);
  assert(media.open().apply(Config{1, 0, false}, 2) == Status::Invalid);
  assert(media.open().apply(Config{1, 30, true}, 2) == Status::Invalid);
  assert(media.open().apply(Config{1, 3601, false}, 2) == Status::Invalid);
  expectConfig(media.open().load(), 1, 90, 2);
  assert(media.open().apply(kFirst, 2) == Status::Ok);
  expectConfig(media.open().load(), 1, 30, 3);
}

size_t testConfigFaults(bool previous) {
  Media baseline;
  auto storage = baseline.open();
  assert(storage.provisionIdentity(kIdentity, sizeof(kIdentity)) == Status::Ok);
  if (previous) {
    assert(storage.apply(kNext, 0) == Status::Ok);
    assert(storage.apply(kFirst, 1) == Status::Ok);
  }
  const uint64_t revision = previous ? 2 : 0;
  Media probe = baseline;
  probe.config.trace();
  assert(probe.open().apply(kNext, revision) == Status::Ok);
  const auto& accesses = probe.config.accesses;
  const auto marker = std::find_if(accesses.begin(), accesses.end(), isMarker);
  assert(marker != accesses.end());
  const size_t commit = static_cast<size_t>(marker - accesses.begin());
  assert(commit + 1 < accesses.size());
  size_t scenarios = 0;
  bool started = false;
  for (size_t i = 0; i < accesses.size(); ++i) {
    const auto& access = accesses[i];
    // Reads during the initial scan can be numerous. Exercise scan entry and all readbacks.
    if (access.operation != Operation::Read) started = true;
    if (i != 0 && !started) continue;
    for (size_t prefix : cutPrefixes(access)) {
      Media interrupted = baseline;
      interrupted.config.arm(i, prefix);
      assert(interrupted.open().apply(kNext, revision) != Status::Ok);
      assert(interrupted.config.interrupted());
      interrupted.config.resume();
      const auto recovered = interrupted.open().load();
      if (i > commit || (i == commit && prefix == access.length)) {
        expectConfig(recovered, 1, 90, revision + 1);
      } else if (previous) {
        expectConfig(recovered, 1, 30, revision);
      } else {
        assert(recovered.config.status == Status::Empty || recovered.config.status == Status::Damaged);
      }
      expectDenied(recovered);
      ++scenarios;
    }
  }
  return scenarios;
}

void testDamagedRecords() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().apply(kNext, 1) == Status::Ok);
  for (size_t damagedOffset : {size_t{0}, size_t{20}, size_t{40}, kMarker, kHeader}) {
    Media damaged = baseline;
    damaged.config.data(Bank::B)[damagedOffset] ^= 0x80;
    expectConfig(damaged.open().load(), 1, 30, 1);
    assert(damaged.open().apply(kNext, 1) != Status::Ok);
    damaged.config.data(Bank::A)[damagedOffset] ^= 0x80;
    assert(damaged.open().load().config.status == Status::Damaged);
  }
  Media outOfBounds = baseline;
  put32(outOfBounds.config.data(Bank::B), 20, UINT32_MAX);
  expectConfig(outOfBounds.open().load(), 1, 30, 1);
  Media erasedLatest = baseline;
  assert(erasedLatest.config.erase(Bank::B));
  expectConfig(erasedLatest.open().load(), 1, 30, 1);
  assert(erasedLatest.open().apply(kNext, 1) == Status::ReadOnly);
  assert(erasedLatest.open().apply(kNext, 2) == Status::ReadOnly);
  Media conflicting = baseline;
  auto& conflict = conflicting.config.data(Bank::B);
  put32(conflict, 12, 1);
  put32(conflict, 40, recordCrc(conflict, payloadLength(conflict)));
  assert(conflicting.open().load().config.status == Status::Damaged);
  Media invalidPayload = baseline;
  auto& invalid = invalidPayload.config.data(Bank::B);
  std::fill_n(invalid.begin() + kHeader, payloadLength(invalid), 0);
  put32(invalid, 40, recordCrc(invalid, payloadLength(invalid)));
  expectConfig(invalidPayload.open().load(), 1, 30, 1);
  assert(invalidPayload.open().apply(kNext, 1) != Status::Ok);

  auto& latest = baseline.config.data(Bank::B);
  const size_t length = payloadLength(latest);
  assert(length != 0 && length < kSector);
  assert(recordCrc(latest, length) ==
         (static_cast<uint32_t>(latest[40]) | (static_cast<uint32_t>(latest[41]) << 8) |
          (static_cast<uint32_t>(latest[42]) << 16) | (static_cast<uint32_t>(latest[43]) << 24)));
  latest[8] = 99;
  put32(latest, 40, recordCrc(latest, length));
  assert(baseline.open().load().config.status == Status::Unsupported);
  assert(baseline.open().apply(kFirst, 2) != Status::Ok);
  auto& older = baseline.config.data(Bank::A);
  older[8] = 99;
  put32(older, 40, recordCrc(older, payloadLength(older)));
  assert(baseline.open().load().config.status == Status::Unsupported);
}

void testIdentityAndCapacity() {
  Media media;
  NorFlash tinyIdentity(kSector);
  Storage tiny(tinyIdentity, media.config, media.policy, media.trust, kDevice, 2, 1);
  const std::vector<uint8_t> identity(kSector, 0x42);
  assert(tiny.provisionIdentity(identity.data(), identity.size()) == Status::NoSpace);
  assert(tiny.load().identity == Status::Empty);

  media.initialize();
  auto snapshot = media.open().load();
  assert(snapshot.identity == Status::Ok && snapshot.identityRevision != 0);
  assert(media.open().provisionIdentity(kIdentity, sizeof(kIdentity)) != Status::Ok);
  DeviceId foreign = kDevice;
  foreign.bytes[15] ^= 1;
  assert(media.open(2, 1, foreign).load().identity == Status::Foreign);
  Media corrupt = media;
  corrupt.identity.data(Bank::A)[0] ^= 1;
  corrupt.identity.data(Bank::B)[0] ^= 1;
  assert(corrupt.open().load().identity == Status::Damaged);
  assert(corrupt.open().provisionIdentity(kIdentity, sizeof(kIdentity)) != Status::Ok);
  Media unknown = media;
  for (Bank bank : {Bank::A, Bank::B}) {
    auto& bytes = unknown.identity.data(bank);
    bytes[4] = 99;
    put32(bytes, 40, recordCrc(bytes, payloadLength(bytes)));
  }
  assert(unknown.open().load().identity == Status::Unsupported);
  assert(unknown.open().provisionIdentity(kIdentity, sizeof(kIdentity)) != Status::Ok);

  assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(media.open().advanceTrust(kTrust, 0) == Status::Ok);
  Media orphaned = media;
  assert(orphaned.identity.erase(Bank::A) && orphaned.identity.erase(Bank::B));
  const auto orphan = orphaned.open().load();
  assert(orphan.identity == Status::Damaged);
  expectDenied(orphan);
  assert(orphaned.open().provisionIdentity(kIdentity, sizeof(kIdentity)) != Status::Ok);

  snapshot = media.open().load();
  assert(media.open().resetIdentity(snapshot.identityRevision - 1, snapshot.policy.revision) == Status::Stale);
  assert(media.open().resetIdentity(snapshot.identityRevision, snapshot.policy.revision) == Status::Ok);
  snapshot = media.open().load();
  assert(snapshot.identity == Status::OwnerReset);
  expectDenied(snapshot);
  uint8_t material[sizeof(kIdentity)]{};
  size_t length = 0;
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::OwnerReset);
  assert(length == 0);
  for (Bank bank : {Bank::A, Bank::B}) {
    Media oneBankLost = media;
    assert(oneBankLost.identity.erase(bank));
    assert(oneBankLost.open().load().identity == Status::OwnerReset);
    expectDenied(oneBankLost.open().load());
  }
}

void testIdentityReadback() {
  Media media;
  media.initialize();
  uint8_t material[sizeof(kIdentity)]{};
  size_t length = 0;
  media.identity.trace();
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::Ok);
  assert(length == sizeof(kIdentity));
  const auto& accesses = media.identity.accesses;
  assert(!accesses.empty() && accesses.back().operation == Operation::Read);
  assert(accesses.back().offset == kHeader && accesses.back().length == sizeof(kIdentity));
  media.identity.corruptReadAt(accesses.size() - 1);
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::IoError);
  assert(length == 0);
  media.identity.resume();
  assert(media.open().readIdentity(material, sizeof(material), length) == Status::Ok);
  assert(length == sizeof(kIdentity) && std::memcmp(material, kIdentity, length) == 0);
}

size_t testIdentityProvisionCuts() {
  const Media fresh;
  const auto provision = [](Media& media) {
    return media.open().provisionIdentity(kIdentity, sizeof(kIdentity));
  };
  return runCuts(fresh, &Media::identity, provision,
                 [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t headerA = findAccess(accesses, Operation::Write, Bank::A, 0);
    const size_t markerA = findAccess(accesses, Operation::Write, Bank::A, kMarker);
    const size_t markerB = findAccess(accesses, Operation::Write, Bank::B, kMarker);
    const auto recovered = media.open().load();
    expectDenied(recovered);
    if (cut.completes(markerA)) {
      assert(recovered.identity == Status::Ok && recovered.identityRevision == 1);
      assert(recovered.identityHealth == (cut.completes(markerB) ? Health::Normal : Health::Degraded));
      expectIdentity(media);
      const uint8_t differentMaterial[]{0x81, 0x3f};
      assert(media.open().provisionIdentity(differentMaterial, sizeof(differentMaterial)) != Status::Ok);
    } else if (cut.starts(headerA)) {
      assert(recovered.identity == Status::Damaged);
      assert(recovered.identityHealth == Health::RecoveryRequired);
      assert(provision(media) != Status::Ok);
    } else {
      assert(recovered.identity == Status::Empty);
      assert(provision(media) == Status::Ok);
      expectIdentity(media);
    }
  });
}

size_t testIdentityRepairCuts() {
  Media baseline;
  baseline.initialize();
  assert(baseline.identity.erase(Bank::B));
  const auto degraded = baseline.open().load();
  assert(degraded.identity == Status::Ok && degraded.identityHealth == Health::Degraded);
  expectIdentity(baseline);
  const auto repair = [](Media& media, uint64_t revision) {
    uint8_t scratch[sizeof(kIdentity)]{};
    return media.open().repairIdentity(revision, scratch, sizeof(scratch));
  };
  assert(repair(baseline, degraded.identityRevision - 1) == Status::Stale);
  return runCuts(baseline, &Media::identity,
                 [&](Media& media) { return repair(media, degraded.identityRevision); },
                 [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto recovered = media.open().load();
    assert(recovered.identity == Status::Ok);
    assert(recovered.identityRevision == degraded.identityRevision);
    expectIdentity(media);
    if (recovered.identityHealth == Health::Degraded) {
      assert(repair(media, recovered.identityRevision) == Status::Ok);
    }
    assert(media.open().load().identityHealth == Health::Normal);
    assert(media.identity.erase(Bank::A));
    expectIdentity(media);
  });
}

size_t testTrustCuts(bool previous) {
  Media baseline;
  baseline.initialize();
  if (previous) assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  return runCuts(baseline, &Media::trust,
                 [&](Media& media) { return media.open().advanceTrust(kHigherTrust, previous ? 1 : 0); },
                 [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t firstChange = previous ? findAccess(accesses, Operation::Erase, Bank::B, 0)
                                        : findAccess(accesses, Operation::Write, Bank::A, 0);
    const size_t lastMarker = findAccess(accesses, Operation::Write, Bank::B, kMarker);
    const auto restored = media.open().load();
    expectConfig(restored, 1, 30, 1);
    if (cut.completes(lastMarker)) {
      expectTrust(restored, previous ? 2 : 1, kHigherTrust);
      assert(restored.trustHealth == Health::Normal);
    } else if (cut.starts(firstChange)) {
      expectNoTrust(restored);
      assert(restored.trustHealth == Health::RecoveryRequired);
      assert(media.open().advanceTrust(kHigherTrust, previous ? 1 : 0) != Status::Ok);
    } else if (previous) {
      expectTrust(restored, 1, kTrust);
      assert(restored.trustHealth == Health::Normal);
    } else {
      assert(restored.trust.status == Status::Empty);
      assert(media.open().advanceTrust(kHigherTrust, 0) == Status::Ok);
      expectTrust(media.open().load(), 1, kHigherTrust);
    }
  });
}

void testResumeOwnerReset() {
  Media media;
  media.initialize();
  assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
  const auto before = media.open().load();

  Media probe = media;
  probe.identity.trace();
  assert(probe.open().resetIdentity(before.identityRevision, before.policy.revision) == Status::Ok);
  const auto& accesses = probe.identity.accesses;
  const auto lastErase = std::find_if(accesses.rbegin(), accesses.rend(), [](const Access& access) {
    return access.operation == Operation::Erase;
  });
  assert(lastErase != accesses.rend());
  const size_t index = static_cast<size_t>(lastErase.base() - accesses.begin() - 1);
  media.identity.arm(index, 1);
  assert(media.open().resetIdentity(before.identityRevision, before.policy.revision) != Status::Ok);
  assert(media.identity.interrupted());
  media.identity.resume();

  const auto pending = media.open().load();
  assert(pending.identity == Status::OwnerReset && pending.identityRevision == before.identityRevision + 1);
  expectDenied(pending);
  assert(media.open().resetIdentity(before.identityRevision, before.policy.revision) == Status::Stale);
  assert(media.open().resetIdentity(pending.identityRevision, pending.policy.revision) == Status::Ok);
  assert(media.identity.erase(lastErase->bank == Bank::A ? Bank::B : Bank::A));
  const auto repaired = media.open().load();
  assert(repaired.identity == Status::OwnerReset && repaired.identityRevision == pending.identityRevision);
  expectDenied(repaired);
}

void testMigrationAndTrust() {
  Media media;
  media.initialize();
  assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(media.open().advanceTrust(kTrust, 0) == Status::Ok);
  const auto initial = media.open().load();
  assert(initial.policy.status == Status::Ok && initial.policy.value.autoUpdate && initial.policy.value.telemetry);
  assert(initial.trust.status == Status::Ok && initial.trust.value.root == kTrust.root);
  assert(media.open().advanceTrust(Trust{3, 5, 6, 7}, initial.trust.revision) != Status::Ok);
  const Trust advanced{5, 6, 7, 8};
  assert(media.open().advanceTrust(advanced, initial.trust.revision) == Status::Ok);
  const auto newestTrust = media.open().load().trust;
  assert(newestTrust.status == Status::Ok && newestTrust.value.root == advanced.root);

  assert(media.open().migrateToV2(initial.config.revision, initial.policy.revision, true) == Status::Ok);
  const auto migrated = media.open().load();
  expectConfig(migrated, 2, 30, initial.config.revision + 1);
  assert(migrated.policy.revision == initial.policy.revision);
  assert(migrated.policy.value.autoUpdate && migrated.policy.value.telemetry);
  assert(migrated.trust.revision == newestTrust.revision && migrated.trust.value.root == advanced.root);
  expectDenied(media.open(2, 2).load());

  const auto rollback = media.open(1).load();
  assert(rollback.rollbackConfig && rollback.config.status == Status::Ok);
  assert(rollback.config.value.schema == 1 && rollback.config.value.reportSeconds == 30);
  expectDenied(rollback);
  assert(media.open(1).apply(kNext, rollback.config.revision) != Status::Ok);
  assert(media.open(1).setPolicy(kGranted, rollback.policy.revision) != Status::Ok);
  assert(media.open(1).setPolicy(kDenied, rollback.policy.revision) == Status::Ok);
  expectDenied(media.open().load());
  assert(media.open().apply(Config{2, 90, false}, migrated.config.revision) != Status::Ok);
  expectConfig(media.open().load(), 2, 30, migrated.config.revision);

  for (Bank bank : {Bank::A, Bank::B}) {
    Media oneBankLost = media;
    assert(oneBankLost.trust.erase(bank));
    const auto state = oneBankLost.open().load();
    assert(state.trust.status != Status::Ok);
    assert(state.trust.value.root == 0 && state.trust.value.targets == 0);
  }

  Media defaultConsent;
  defaultConsent.initialize();
  assert(defaultConsent.open().setPolicy(kGranted, 0) == Status::Ok);
  const auto before = defaultConsent.open().load();
  assert(defaultConsent.open().migrateToV2(before.config.revision, before.policy.revision, false) == Status::Ok);
  expectDenied(defaultConsent.open().load());
  expectConfig(defaultConsent.open().load(), 2, 30, 2);

  Media selectiveConsent;
  selectiveConsent.initialize();
  assert(selectiveConsent.open().setPolicy(Policy{true, false}, 0) == Status::Ok);
  const auto selective = selectiveConsent.open().load();
  assert(selectiveConsent.open().migrateToV2(selective.config.revision, selective.policy.revision, true) == Status::Ok);
  const auto preserved = selectiveConsent.open().load();
  assert(preserved.policy.value.autoUpdate && !preserved.policy.value.telemetry);
}

void expectPendingMigration(Media& media) {
  const auto candidate = media.open().load();
  expectConfig(candidate, 2, 30, 2);
  assert(candidate.migrationPending && candidate.configHealth == Health::Normal);
  const auto rollback = media.open(1).load();
  expectConfig(rollback, 1, 30, 1);
  assert(rollback.rollbackConfig);
  expectDenied(rollback);
}

size_t testMigrationCuts(bool preserveConsent) {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  const auto migrate = [&](Media& media) { return media.open().migrateToV2(1, 1, preserveConsent); };
  const auto configCases = runCuts(baseline, &Media::config, migrate,
      [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t erase = findAccess(accesses, Operation::Erase, Bank::B, 0);
    const size_t marker = findAccess(accesses, Operation::Write, Bank::B, kMarker);
    const auto recovered = media.open().load();
    expectTrust(recovered, 1, kTrust);
    if (cut.completes(marker)) {
      expectPendingMigration(media);
      if (preserveConsent) {
        assert(recovered.policy.value.autoUpdate && recovered.policy.value.telemetry);
      } else {
        expectDenied(recovered);
        assert(recovered.policy.revision == 2);
      }
    } else {
      expectConfig(recovered, 1, 30, 1);
      assert(!recovered.migrationPending);
      assert(recovered.configHealth == (cut.starts(erase) ? Health::Degraded : Health::Normal));
      if (cut.starts(erase)) {
        expectDenied(recovered);
        assert(media.open().apply(kNext, 1) != Status::Ok);
      } else if (preserveConsent) {
        assert(recovered.policy.value.autoUpdate && recovered.policy.value.telemetry);
      }
    }
    if (!preserveConsent && cut.operation >= erase) {
      expectDenied(recovered);
      assert(recovered.policy.revision == 2);
    }
  });
  if (preserveConsent) return configCases;

  return configCases + runCuts(baseline, &Media::policy, migrate,
      [](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t firstWrite = findAccess(accesses, Operation::Write, Bank::A, kPolicySlot);
    const auto recovered = media.open().load();
    expectConfig(recovered, 1, 30, 1);
    expectTrust(recovered, 1, kTrust);
    assert(!recovered.migrationPending);
    if (cut.starts(firstWrite)) {
      expectDenied(recovered);
    } else {
      assert(recovered.policy.value.autoUpdate && recovered.policy.value.telemetry);
    }
  });
}

size_t testMigrationConfirmationCuts() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  assert(baseline.open().migrateToV2(1, 1, true) == Status::Ok);
  expectPendingMigration(baseline);
  assert(baseline.open().confirmMigration(1, 1) == Status::Stale);
  assert(baseline.open().confirmMigration(2, 0) == Status::Stale);
  assert(baseline.open().apply(Config{2, 90, true}, 2) == Status::ReadOnly);
  const auto confirm = [](Media& media) { return media.open().confirmMigration(2, 1); };
  return runCuts(baseline, &Media::config, confirm,
                 [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t marker = findAccess(accesses, Operation::Write, Bank::B, kMigrationConfirmation);
    assert(std::none_of(accesses.begin(), accesses.end(), [](const Access& access) {
      return access.operation == Operation::Erase;
    }));
    assert(media.config.data(Bank::A) == baseline.config.data(Bank::A));
    const auto restored = media.open().load();
    expectTrust(restored, 1, kTrust);
    const auto previousApp = media.open(1).load();
    expectConfig(previousApp, 1, 30, 1);
    assert(previousApp.rollbackConfig);
    expectDenied(previousApp);
    if (cut.completes(marker)) {
      assert(!restored.migrationPending && restored.configHealth == Health::Normal);
      expectConfig(restored, 2, 30, 3);
      expectNoMutation(media, Status::Ok, confirm);
      expectNoMutation(media, Status::Stale, [](Media& fixture) {
        return fixture.open().confirmMigration(3, 1);
      });
    } else {
      expectPendingMigration(media);
      assert(confirm(media) == Status::Ok);
    }
    const auto confirmed = media.open().load();
    assert(!confirmed.migrationPending && confirmed.configHealth == Health::Normal);
    expectTrust(confirmed, 1, kTrust);
    expectConfig(confirmed, 2, 30, 3);
    assert(media.open().apply(Config{2, 90, true}, 2) == Status::Stale);
    assert(media.open().apply(Config{2, 90, true}, confirmed.config.revision) == Status::Ok);
    expectConfig(media.open().load(), 2, 90, 4);
    assert(media.open(1).load().config.status == Status::Unsupported);
    expectNoMutation(media, Status::Stale, confirm);
  });
}

void testMigrationPredecessorLoss() {
  Media candidate;
  candidate.initialize();
  assert(candidate.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(candidate.open().migrateToV2(1, 1, true) == Status::Ok);

  Media noRollback = candidate;
  assert(noRollback.config.erase(Bank::A));
  const auto pending = noRollback.open().load();
  expectConfig(pending, 2, 30, 2);
  assert(pending.configHealth == Health::Degraded && pending.migrationPending);
  expectDenied(pending);
  assert(noRollback.open().confirmMigration(2, 1) == Status::ReadOnly);
  assert(noRollback.open().recoverConfig(2, 3) == Status::ReadOnly);
  assert(noRollback.open().apply(Config{2, 90, true}, 2) == Status::ReadOnly);

  assert(candidate.open().confirmMigration(2, 1) == Status::Ok);
  assert(candidate.open().apply(Config{2, 90, true}, 3) == Status::Ok);
  expectConfig(candidate.open().load(), 2, 90, 4);

  const auto update = [](Media& media) { return media.open().apply(Config{2, 150, false}, 4); };
  Media probe = candidate;
  probe.config.trace();
  assert(update(probe) == Status::Ok);
  const auto erase = findAccess(probe.config.accesses, Operation::Erase, Bank::B, 0);
  candidate.config.arm(erase, 0);
  assert(update(candidate) == Status::IoError);
  assert(candidate.config.interrupted());
  candidate.config.resume();
  auto& tornBank = candidate.config.data(Bank::B);
  assert(tornBank[kMigrationConfirmation] == 0);
  tornBank[kMigrationConfirmation] = 0xff;
  expectConfig(candidate.open().load(), 2, 90, 4);
  assert(!candidate.open().load().migrationPending);
  assert(update(candidate) == Status::Ok);
  expectConfig(candidate.open().load(), 2, 150, 5);
}

void expectConfigRecovered(Media& media, uint64_t oldRevision) {
  const auto recovered = media.open().load();
  assert(recovered.configHealth == Health::Normal && recovered.config.revision > oldRevision);
  expectConfig(recovered, 1, 30, recovered.config.revision);
  assert(media.open().apply(kNext, oldRevision) == Status::Stale);
  assert(media.open().apply(kNext, recovered.config.revision) == Status::Ok);
  expectConfig(media.open().load(), 1, 90, recovered.config.revision + 1);
}

size_t testConfigRecoveryCuts() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  cutHeader(baseline, &Media::config,
            [](Media& media) { return media.open().apply(kNext, 1); }, Bank::B, 0);
  const auto degraded = baseline.open().load();
  assert(degraded.configHealth == Health::Degraded);
  expectConfig(degraded, 1, 30, degraded.config.revision);
  expectDenied(degraded);
  assert(baseline.open().apply(kNext, degraded.config.revision) == Status::ReadOnly);
  assert(baseline.open().recoverConfig(0, 2) == Status::Stale);
  assert(baseline.open().recoverConfig(degraded.config.revision, 0) != Status::Ok);
  const auto recover = [&](Media& media) { return media.open().recoverConfig(degraded.config.revision, 2); };
  const auto configCases = runCuts(baseline, &Media::config, recover,
                                  [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto interrupted = media.open().load();
    expectConfig(interrupted, 1, 30, interrupted.config.revision);
    expectDenied(interrupted);
    if (interrupted.configHealth != Health::Normal) {
      assert(media.open().apply(kNext, interrupted.config.revision) == Status::ReadOnly);
      assert(media.open().recoverConfig(interrupted.config.revision,
                                       std::max<uint64_t>(3, interrupted.config.revision)) == Status::Ok);
    }
    expectConfigRecovered(media, 2);
    expectDenied(media.open().load());
  });
  return configCases + runCuts(baseline, &Media::policy, recover,
                               [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto interrupted = media.open().load();
    expectConfig(interrupted, 1, 30, degraded.config.revision);
    assert(interrupted.configHealth == Health::Degraded);
    expectDenied(interrupted);
    assert(media.open().apply(kNext, interrupted.config.revision) == Status::ReadOnly);
    if (interrupted.policyHealth == Health::RecoveryRequired) {
      assert(recover(media) != Status::Ok);
      assert(media.open().recoverPolicy(interrupted.policy.revision, 2) == Status::Ok);
    }
    assert(recover(media) == Status::Ok);
    expectConfigRecovered(media, 2);
    expectDenied(media.open().load());
  });
}

size_t testTrustRecoveryCuts() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  cutHeader(baseline, &Media::trust,
            [](Media& media) { return media.open().advanceTrust(kHigherTrust, 1); }, Bank::B, 0);
  const auto damaged = baseline.open().load();
  expectNoTrust(damaged);
  assert(damaged.trustHealth == Health::RecoveryRequired);
  const Trust externalFloor{6, 8, 9, 10};
  const Trust verified{7, 8, 10, 11};
  const Trust higher{8, 9, 11, 12};
  assert(baseline.open().recoverTrust(kHigherTrust, externalFloor, damaged.trust.revision, 2) != Status::Ok);
  assert(baseline.open().recoverTrust(verified, externalFloor, 0, 2) == Status::Stale);
  return runCuts(baseline, &Media::trust,
                 [&](Media& media) { return media.open().recoverTrust(verified, externalFloor, damaged.trust.revision, 2); },
                 [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const size_t firstMarker = findAccess(accesses, Operation::Write, Bank::B, kMarker);
    const size_t secondErase = findAccess(accesses, Operation::Erase, Bank::A, 0);
    const auto interrupted = media.open().load();
    if (cut.completes(firstMarker) && !cut.starts(secondErase)) {
      assert(interrupted.trustHealth == Health::RecoveryRequired && interrupted.trust.revision == 3);
      expectNoTrust(interrupted);
      assert(media.open().recoverTrust(verified, externalFloor, damaged.trust.revision, 3) == Status::Stale);
      assert(media.open().recoverTrust(verified, externalFloor, interrupted.trust.revision, 2) != Status::Ok);
    }
    if (interrupted.trustHealth == Health::RecoveryRequired) {
      expectNoTrust(interrupted);
      assert(media.open().advanceTrust(verified, interrupted.trust.revision) != Status::Ok);
      assert(media.open().recoverTrust(verified, externalFloor, interrupted.trust.revision,
                                      std::max<uint64_t>(3, interrupted.trust.revision)) == Status::Ok);
    }
    const auto repaired = media.open().load();
    expectTrust(repaired, repaired.trust.revision, verified);
    assert(repaired.trustHealth == Health::Normal && repaired.trust.revision > 2);
    assert(media.open().advanceTrust(higher, 1) == Status::Stale);
    assert(media.open().advanceTrust(higher, 2) == Status::Stale);
    assert(media.open().advanceTrust(higher, repaired.trust.revision) == Status::Ok);
    expectTrust(media.open().load(), repaired.trust.revision + 1, higher);
  });
}

size_t testPolicyRecoveryCuts() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  cutHeader(baseline, &Media::policy,
            [](Media& media) { return media.open().setPolicy(kDenied, 1); }, Bank::A, kPolicySlot);
  const auto damaged = baseline.open().load();
  assert(damaged.policy.status == Status::Damaged && damaged.policyHealth == Health::RecoveryRequired);
  expectDenied(damaged);
  assert(baseline.open().setPolicy(kDenied, damaged.policy.revision) != Status::Ok);
  assert(baseline.open().recoverPolicy(0, 2) == Status::Stale);
  return runCuts(baseline, &Media::policy,
                 [&](Media& media) { return media.open().recoverPolicy(damaged.policy.revision, 2); },
                 [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto interrupted = media.open().load();
    expectDenied(interrupted);
    if (interrupted.policyHealth == Health::RecoveryRequired) {
      assert(media.open().setPolicy(kGranted, interrupted.policy.revision) != Status::Ok);
      assert(media.open().recoverPolicy(interrupted.policy.revision,
                                       std::max<uint64_t>(3, interrupted.policy.revision)) == Status::Ok);
    }
    const auto repaired = media.open().load();
    expectDenied(repaired);
    assert(repaired.policyHealth == Health::Normal && repaired.policy.revision > 2);
    assert(media.open().setPolicy(kGranted, 1) == Status::Stale);
    assert(media.open().setPolicy(kGranted, 2) == Status::Stale);
    assert(media.open().setPolicy(kGranted, repaired.policy.revision) == Status::Ok);
    const auto granted = media.open().load();
    assert(granted.policy.revision == repaired.policy.revision + 1);
    assert(granted.policy.value.autoUpdate && granted.policy.value.telemetry);
  });
}

void testRecoveryEvidence() {
  Media media;
  media.initialize();
  assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(media.open().advanceTrust(kTrust, 0) == Status::Ok);
  const auto trusted = media.open().load();
  assert(trusted.identityHealth == Health::Normal && trusted.configHealth == Health::Normal);
  assert(trusted.policyHealth == Health::Normal && trusted.trustHealth == Health::Normal);

  assert(media.open().recoverConfig(1, 2) != Status::Ok);
  assert(media.open().recoverPolicy(1, 2) != Status::Ok);
  assert(media.open().recoverTrust(kHigherTrust, kTrust, 1, 2) != Status::Ok);
  expectConfig(media.open().load(), 1, 30, 1);
  expectTrust(media.open().load(), 1, kTrust);
  assert(media.open().load().policy.revision == 1);

  cutHeader(media, &Media::config, [](Media& fixture) { return fixture.open().apply(kNext, 1); },
            Bank::B, 0);
  cutHeader(media, &Media::policy, [](Media& fixture) { return fixture.open().setPolicy(kDenied, 1); },
            Bank::A, kPolicySlot);
  const auto degraded = media.open().load();
  assert(degraded.configHealth == Health::Degraded && degraded.policyHealth == Health::RecoveryRequired);
  assert(media.open().recoverConfig(degraded.config.revision, 2) != Status::Ok);
  assert(media.open().recoverPolicy(degraded.policy.revision, 2) == Status::Ok);
  assert(media.open().recoverConfig(degraded.config.revision, 2) == Status::Ok);
  expectDenied(media.open().load());

  for (Bank bank : {Bank::A, Bank::B}) {
    media.identity.data(bank)[0] ^= 1;
    media.policy.data(bank)[0] ^= 1;
    media.trust.data(bank)[0] ^= 1;
  }
  const auto orphan = media.open().load();
  assert(orphan.identityHealth == Health::RecoveryRequired);
  uint8_t scratch[sizeof(kIdentity)]{};
  assert(media.open().repairIdentity(orphan.identityRevision, scratch, sizeof(scratch)) != Status::Ok);
  assert(media.open().recoverPolicy(orphan.policy.revision, 4) != Status::Ok);
  assert(media.open().recoverTrust(kHigherTrust, kTrust, orphan.trust.revision, 4) != Status::Ok);
  expectDenied(media.open().load());
  expectNoTrust(media.open().load());

  Media oneBank;
  oneBank.initialize();
  assert(oneBank.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(oneBank.open().advanceTrust(kTrust, 0) == Status::Ok);
  assert(oneBank.policy.erase(Bank::B) && oneBank.trust.erase(Bank::A));
  const auto lost = oneBank.open().load();
  assert(lost.policyHealth == Health::RecoveryRequired && lost.trustHealth == Health::RecoveryRequired);
  expectDenied(lost);
  expectNoTrust(lost);
  assert(oneBank.open().recoverPolicy(lost.policy.revision, 1) == Status::Ok);
  assert(oneBank.open().recoverTrust(kHigherTrust, kTrust, lost.trust.revision, 1) == Status::Ok);
  const auto recovered = oneBank.open().load();
  expectDenied(recovered);
  expectTrust(recovered, 2, kHigherTrust);
  assert(recovered.policyHealth == Health::Normal && recovered.policy.revision == 2);
  assert(oneBank.open().recoverPolicy(2, 3) == Status::ReadOnly);
  assert(oneBank.open().recoverTrust(kHigherTrust, kTrust, 2, 3) == Status::ReadOnly);
}

void testConfirmedRevisionFloor() {
  Media media;
  media.initialize();
  assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(media.open().apply(kNext, 1) == Status::Ok);
  assert(media.open().apply(kFirst, 2) == Status::Ok);
  assert(media.open().apply(kNext, 3) == Status::Ok);
  assert(media.open().apply(kFirst, 4) == Status::Ok);
  assert(media.config.erase(Bank::A));
  const auto degraded = media.open().load();
  assert(degraded.configHealth == Health::Degraded);
  expectConfig(degraded, 1, 90, 4);
  assert(media.open().recoverConfig(4, 3) != Status::Ok);
  assert(media.open().recoverConfig(4, UINT64_MAX) != Status::Ok);
  assert(media.open().recoverConfig(4, 17) == Status::Ok);
  const auto repaired = media.open().load();
  expectConfig(repaired, 1, 90, 18);
  expectDenied(repaired);
  for (uint64_t stale : {4u, 5u, 17u}) {
    assert(media.open().apply(kFirst, stale) == Status::Stale);
    assert(media.open().importConfig(kFirst, stale, repaired.policy.revision) == Status::Stale);
  }
  assert(media.open().apply(kFirst, 18) == Status::Ok);
  expectConfig(media.open().load(), 1, 30, 19);
}

void expectPolicy(const Snapshot& snapshot, Policy expected, uint64_t revision) {
  assert(snapshot.policy.status == Status::Ok && snapshot.policyHealth == Health::Normal);
  assert(snapshot.policy.revision == revision);
  assert(snapshot.policy.value.autoUpdate == expected.autoUpdate);
  assert(snapshot.policy.value.telemetry == expected.telemetry);
}

size_t testPolicyRevisionBoundary() {
  const Policy permissions[] = {{true, false}, {false, true}, kGranted};
  size_t scenarios = 0;
  for (Policy granted : permissions) {
    for (uint64_t revision : {UINT64_MAX - 2, UINT64_MAX - 1, UINT64_MAX}) {
      Media active;
      active.initialize();
      assert(active.open().setPolicy(granted, 0) == Status::Ok);
      setMirroredRevision(active.policy, revision);
      const auto reopened = active.open().load();
      assert(reopened.policy.revision == revision);
      if (revision == UINT64_MAX) {
        expectDenied(reopened);
        assert(reopened.policy.status == Status::ReadOnly &&
               reopened.policyHealth == Health::RecoveryRequired);
        expectNoMutation(active, Status::ReadOnly, [&](Media& media) {
          return media.open().setPolicy(granted, revision);
        });
        expectNoMutation(active, Status::ReadOnly, [&](Media& media) {
          return media.open().setPolicy(kDenied, revision);
        });
        for (bool preserve : {false, true}) {
          expectNoMutation(active, Status::ReadOnly, [&](Media& media) {
            return media.open().migrateToV2(1, revision, preserve);
          });
        }
        expectDenied(active.open().load());
      } else {
        expectPolicy(reopened, granted, revision);
        expectNoMutation(active, Status::Ok, [&](Media& media) {
          return media.open().setPolicy(granted, revision);
        });
        if (revision == UINT64_MAX - 1) {
          for (Policy changed : permissions) {
            if (changed.autoUpdate == granted.autoUpdate && changed.telemetry == granted.telemetry) continue;
            expectNoMutation(active, Status::ReadOnly, [&](Media& media) {
              return media.open().setPolicy(changed, revision);
            });
          }
        }
        assert(active.open().setPolicy(kDenied, revision) == Status::Ok);
        expectPolicy(active.open().load(), kDenied, revision + 1);
        expectNoMutation(active, Status::Ok, [&](Media& media) {
          return media.open().setPolicy(kDenied, revision + 1);
        });
      }
      ++scenarios;

      for (Bank lost : {Bank::A, Bank::B}) {
        Media damaged;
        damaged.initialize();
        assert(damaged.open().setPolicy(granted, 0) == Status::Ok);
        setMirroredRevision(damaged.policy, revision);
        damaged.policy.data(lost)[0] ^= 1;
        const auto snapshot = damaged.open().load();
        expectDenied(snapshot);
        assert(snapshot.policy.status == Status::Damaged &&
               snapshot.policyHealth == Health::RecoveryRequired &&
               snapshot.policy.revision == revision);
        expectNoMutation(damaged, Status::Damaged, [&](Media& media) {
          return media.open().setPolicy(granted, revision);
        });
        expectNoMutation(damaged, Status::Damaged, [&](Media& media) {
          return media.open().setPolicy(kDenied, revision);
        });
        if (revision == UINT64_MAX) {
          expectNoMutation(damaged, Status::ReadOnly, [&](Media& media) {
            return media.open().recoverPolicy(revision, revision);
          });
        }
        ++scenarios;
      }
    }

    for (uint64_t revision : {UINT64_MAX - 2, UINT64_MAX - 1, UINT64_MAX}) {
      Media denied;
      denied.initialize();
      assert(denied.open().setPolicy(kDenied, 0) == Status::Ok);
      setMirroredRevision(denied.policy, revision);
      expectPolicy(denied.open().load(), kDenied, revision);
      expectNoMutation(denied, Status::Ok, [&](Media& media) {
        return media.open().setPolicy(kDenied, revision);
      });
      if (revision == UINT64_MAX - 2) {
        assert(denied.open().setPolicy(granted, revision) == Status::Ok);
        expectPolicy(denied.open().load(), granted, UINT64_MAX - 1);
        assert(denied.open().setPolicy(kDenied, UINT64_MAX - 1) == Status::Ok);
        expectPolicy(denied.open().load(), kDenied, UINT64_MAX);
        expectNoMutation(denied, Status::Ok, [](Media& media) {
          return media.open().setPolicy(kDenied, UINT64_MAX);
        });
      } else {
        expectNoMutation(denied, Status::ReadOnly, [&](Media& media) {
          return media.open().setPolicy(granted, revision);
        });
        expectPolicy(denied.open().load(), kDenied, revision);
      }
      ++scenarios;
    }
  }
  return scenarios;
}

size_t testTerminalPolicyRepair() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  setMirroredRevision(baseline.policy, UINT64_MAX - 1);
  cutHeader(baseline, &Media::policy, [](Media& media) {
    return media.open().setPolicy(kDenied, UINT64_MAX - 1);
  }, Bank::B, kPolicySlot);
  const auto interrupted = baseline.open().load();
  expectDenied(interrupted);
  assert(interrupted.policy.revision == UINT64_MAX &&
         interrupted.policyHealth == Health::RecoveryRequired);
  expectNoMutation(baseline, Status::Stale, [](Media& media) {
    return media.open().recoverPolicy(UINT64_MAX - 1, UINT64_MAX);
  });
  const auto repair = [](Media& media) { return media.open().recoverPolicy(UINT64_MAX, UINT64_MAX); };
  return runCuts(baseline, &Media::policy, repair,
                 [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto recovered = media.open().load();
    expectDenied(recovered);
    assert(recovered.policy.revision == UINT64_MAX);
    if (recovered.policyHealth == Health::RecoveryRequired) assert(repair(media) == Status::Ok);
    expectPolicy(media.open().load(), kDenied, UINT64_MAX);
    expectNoMutation(media, Status::Ok, [](Media& fixture) {
      return fixture.open().setPolicy(kDenied, UINT64_MAX);
    });
    expectNoMutation(media, Status::ReadOnly, [](Media& fixture) {
      return fixture.open().setPolicy(kGranted, UINT64_MAX);
    });
  });
}

size_t testTerminalTrustRepair() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  cutHeader(baseline, &Media::trust, [](Media& media) {
    return media.open().advanceTrust(kHigherTrust, 1);
  }, Bank::B, 0);
  cutHeader(baseline, &Media::trust, [](Media& media) {
    return media.open().recoverTrust(kHigherTrust, kTrust, 1, UINT64_MAX - 1);
  }, Bank::A, 0);
  const auto interrupted = baseline.open().load();
  assert(interrupted.trust.revision == UINT64_MAX &&
         interrupted.trustHealth == Health::RecoveryRequired);
  const Trust newer{kHigherTrust.root + 1, kHigherTrust.targets,
                    kHigherTrust.snapshot, kHigherTrust.timestamp};
  expectNoMutation(baseline, Status::Stale, [](Media& media) {
    return media.open().recoverTrust(kHigherTrust, kTrust, UINT64_MAX - 1, UINT64_MAX);
  });
  expectNoMutation(baseline, Status::ReadOnly, [&](Media& media) {
    return media.open().recoverTrust(newer, kTrust, UINT64_MAX, UINT64_MAX);
  });
  expectNoMutation(baseline, Status::Invalid, [&](Media& media) {
    return media.open().recoverTrust(kHigherTrust, newer, UINT64_MAX, UINT64_MAX);
  });
  const auto repair = [](Media& media) {
    return media.open().recoverTrust(kHigherTrust, kTrust, UINT64_MAX, UINT64_MAX);
  };
  return runCuts(baseline, &Media::trust, repair,
                 [&](Media& media, const std::vector<Access>&, const Cut&) {
    const auto recovered = media.open().load();
    assert(recovered.trust.revision == UINT64_MAX);
    if (recovered.trustHealth == Health::RecoveryRequired) {
      assert(recovered.trust.value.root == 0 && recovered.trust.value.targets == 0 &&
             recovered.trust.value.snapshot == 0 && recovered.trust.value.timestamp == 0);
      assert(repair(media) == Status::Ok);
    }
    expectTrust(media.open().load(), UINT64_MAX, kHigherTrust);
    expectNoMutation(media, Status::ReadOnly, [&](Media& fixture) {
      return fixture.open().advanceTrust(newer, UINT64_MAX);
    });
    expectNoMutation(media, Status::Ok, [](Media& fixture) {
      return fixture.open().advanceTrust(kHigherTrust, UINT64_MAX);
    });
  });
}

void testTerminalIdentityReset() {
  Media media;
  media.initialize();
  setMirroredRevision(media.identity, UINT64_MAX - 1);
  cutHeader(media, &Media::identity, [](Media& fixture) {
    return fixture.open().resetIdentity(UINT64_MAX - 1, 0);
  }, Bank::A, 0);
  const auto interrupted = media.open().load();
  assert(interrupted.identity == Status::OwnerReset &&
         interrupted.identityHealth == Health::Degraded &&
         interrupted.identityRevision == UINT64_MAX);
  expectNoMutation(media, Status::Stale, [](Media& fixture) {
    return fixture.open().resetIdentity(UINT64_MAX - 1, 0);
  });
  assert(media.open().resetIdentity(UINT64_MAX, 0) == Status::Ok);
  const auto restored = media.open().load();
  assert(restored.identity == Status::OwnerReset && restored.identityHealth == Health::Normal &&
         restored.identityRevision == UINT64_MAX);
  expectNoMutation(media, Status::Ok, [](Media& fixture) {
    return fixture.open().resetIdentity(UINT64_MAX, 0);
  });
}

size_t testMigrationRevisionBoundary() {
  size_t scenarios = 0;
  for (bool preserve : {false, true}) {
    for (uint64_t revision : {UINT64_MAX - 3, UINT64_MAX - 2, UINT64_MAX - 1, UINT64_MAX}) {
      Media media;
      media.initialize();
      assert(media.open().setPolicy(kGranted, 0) == Status::Ok);
      setMirroredRevision(media.config, revision);
      if (revision == UINT64_MAX - 3) {
        assert(media.open().migrateToV2(revision, 1, preserve) == Status::Ok);
        expectConfig(media.open().load(), 2, 30, revision + 1);
        expectConfig(media.open(1).load(), 1, 30, revision);
        assert(media.open().confirmMigration(revision + 1, revision) == Status::Ok);
        expectConfig(media.open().load(), 2, 30, revision + 2);
        expectNoMutation(media, Status::Ok, [&](Media& fixture) {
          return fixture.open().confirmMigration(revision + 1, revision);
        });
        expectNoMutation(media, Status::Stale, [&](Media& fixture) {
          return fixture.open().confirmMigration(revision + 1, revision - 1);
        });
        assert(media.open().apply(Config{2, 90, true}, revision + 2) == Status::Ok);
        expectConfig(media.open().load(), 2, 90, UINT64_MAX);
        expectNoMutation(media, Status::Stale, [&](Media& fixture) {
          return fixture.open().confirmMigration(revision + 1, revision);
        });
        expectNoMutation(media, Status::ReadOnly, [](Media& fixture) {
          return fixture.open().apply(Config{2, 150, false}, UINT64_MAX);
        });
      } else {
        expectNoMutation(media, Status::ReadOnly, [&](Media& fixture) {
          return fixture.open().migrateToV2(revision, 1, preserve);
        });
        expectConfig(media.open().load(), 1, 30, revision);
        expectPolicy(media.open().load(), kGranted, 1);
      }
      ++scenarios;
    }
  }
  return scenarios;
}

size_t testMigrationBoundaryCuts() {
  const uint64_t rollbackRevision = UINT64_MAX - 3;
  const uint64_t candidateRevision = rollbackRevision + 1;
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  setMirroredRevision(baseline.config, rollbackRevision);
  const auto migrate = [&](Media& media) {
    return media.open().migrateToV2(rollbackRevision, 1, false);
  };
  const auto configCuts = runCuts(baseline, &Media::config, migrate,
      [&](Media& media, const std::vector<Access>& accesses, const Cut& cut) {
    const auto restored = media.open().load();
    const auto marker = findAccess(accesses, Operation::Write, Bank::B, kMarker);
    if (cut.completes(marker)) {
      expectConfig(restored, 2, 30, candidateRevision);
      expectConfig(media.open(1).load(), 1, 30, rollbackRevision);
      assert(restored.migrationPending);
      assert(media.open().confirmMigration(candidateRevision, rollbackRevision) == Status::Ok);
      assert(media.open().apply(Config{2, 90, true}, candidateRevision + 1) == Status::Ok);
      expectConfig(media.open().load(), 2, 90, UINT64_MAX);
    } else {
      expectConfig(restored, 1, 30, rollbackRevision);
      if (restored.configHealth == Health::Degraded) {
        expectDenied(restored);
        expectNoMutation(media, Status::ReadOnly, [&](Media& fixture) {
          return fixture.open().migrateToV2(rollbackRevision, restored.policy.revision, false);
        });
      }
    }
  });
  const auto policyCuts = runCuts(baseline, &Media::policy, migrate,
      [&](Media& media, const std::vector<Access>&, const Cut&) {
    expectConfig(media.open().load(), 1, 30, rollbackRevision);
    assert(!media.open().load().migrationPending);
  });

  Media pending = baseline;
  assert(migrate(pending) == Status::Ok);
  const auto confirm = [&](Media& media) {
    return media.open().confirmMigration(candidateRevision, rollbackRevision);
  };
  const auto confirmCuts = runCuts(pending, &Media::config, confirm,
      [&](Media& media, const std::vector<Access>&, const Cut&) {
    expectConfig(media.open(1).load(), 1, 30, rollbackRevision);
    if (media.open().load().migrationPending) assert(confirm(media) == Status::Ok);
    expectConfig(media.open().load(), 2, 30, candidateRevision + 1);
    expectNoMutation(media, Status::Ok, confirm);
    expectNoMutation(media, Status::Stale, [&](Media& fixture) {
      return fixture.open().confirmMigration(candidateRevision + 1, rollbackRevision);
    });
    assert(media.open().apply(Config{2, 90, true}, candidateRevision + 1) == Status::Ok);
    expectConfig(media.open().load(), 2, 90, UINT64_MAX);
    expectNoMutation(media, Status::Stale, confirm);
  });
  return configCuts + policyCuts + confirmCuts;
}

size_t testRevocation() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(baseline.open().apply(kNext, 1) == Status::Ok);
  const auto active = baseline.open().load();
  assert(active.policy.value.autoUpdate && active.policy.value.telemetry);

  Media probe = baseline;
  probe.policy.trace();
  assert(probe.open().setPolicy(kDenied, active.policy.revision) == Status::Ok);
  const auto& accesses = probe.policy.accesses;
  const auto firstMutation = std::find_if(accesses.begin(), accesses.end(), [](const Access& access) {
    return access.operation != Operation::Read;
  });
  assert(firstMutation != accesses.end());
  const size_t first = static_cast<size_t>(firstMutation - accesses.begin());
  size_t scenarios = 0;
  for (size_t i = first; i < accesses.size(); ++i) {
    const auto& access = accesses[i];
    for (size_t prefix : cutPrefixes(access)) {
      Media interrupted = baseline;
      interrupted.policy.arm(i, prefix);
      assert(interrupted.open().setPolicy(kDenied, active.policy.revision) != Status::Ok);
      assert(interrupted.policy.interrupted());
      interrupted.policy.resume();
      const auto recovered = interrupted.open().load();
      if (i == first && prefix == 0) {
        assert(recovered.policy.value.autoUpdate && recovered.policy.value.telemetry);
      } else {
        expectDenied(recovered);
      }
      expectConfig(recovered, 1, 90, 2);
      ++scenarios;
    }
  }

  const auto revoked = probe.open().load();
  expectDenied(revoked);
  assert(revoked.policy.revision > active.policy.revision);
  assert(probe.open().setPolicy(kGranted, active.policy.revision) == Status::Stale);
  Media oldConfig;
  oldConfig.initialize();
  probe.config = oldConfig.config;
  expectConfig(probe.open().load(), 1, 30, 1);
  expectDenied(probe.open().load());
  for (Bank bank : {Bank::A, Bank::B}) {
    Media lost = probe;
    assert(lost.policy.erase(bank));
    expectDenied(lost.open().load());
    Media erasedTail = probe;
    auto& bytes = erasedTail.policy.data(bank);
    std::fill_n(bytes.begin() + kPolicySlot, kPolicySlot, 0xff);
    expectDenied(erasedTail.open().load());
  }
  Media bothDamaged = probe;
  bothDamaged.policy.data(Bank::A)[kPolicySlot + kHeader] ^= 1;
  bothDamaged.policy.data(Bank::B)[kPolicySlot + kHeader] ^= 1;
  expectDenied(bothDamaged.open().load());
  return scenarios;
}

size_t testPolicyCompaction() {
  Media baseline;
  baseline.initialize();
  const size_t slots = baseline.policy.size(Bank::A) / kPolicySlot;
  assert(slots % 2 == 0);
  for (size_t i = 0; i < slots; ++i) {
    const Policy policy = i % 2 == 0 ? kDenied : kGranted;
    assert(baseline.open().setPolicy(policy, i) == Status::Ok);
  }
  const auto full = baseline.open().load();
  assert(full.policy.revision == slots && full.policy.value.autoUpdate && full.policy.value.telemetry);

  Media probe = baseline;
  probe.policy.trace();
  assert(probe.open().setPolicy(kDenied, slots) == Status::Ok);
  const auto& accesses = probe.policy.accesses;
  size_t scenarios = 0;
  size_t erasures = 0;
  for (size_t i = 0; i < accesses.size(); ++i) {
    const auto& access = accesses[i];
    if (access.operation == Operation::Read) continue;
    if (access.operation == Operation::Erase) ++erasures;
    for (size_t prefix : cutPrefixes(access)) {
      Media interrupted = baseline;
      interrupted.policy.arm(i, prefix);
      assert(interrupted.open().setPolicy(kDenied, slots) != Status::Ok);
      assert(interrupted.policy.interrupted());
      interrupted.policy.resume();
      const auto recovered = interrupted.open().load();
      if (access.operation == Operation::Erase && erasures == 1 && prefix == 0) {
        assert(recovered.policy.value.autoUpdate && recovered.policy.value.telemetry);
      } else {
        expectDenied(recovered);
      }
      ++scenarios;
    }
  }
  assert(erasures == 2);
  probe.policy.resume();
  const auto compacted = probe.open().load();
  expectDenied(compacted);
  assert(compacted.policy.status == Status::Ok && compacted.policy.revision == slots + 1);
  for (Bank bank : {Bank::A, Bank::B}) {
    const auto& bytes = probe.policy.data(bank);
    assert(std::all_of(bytes.begin() + kPolicySlot, bytes.end(), [](uint8_t byte) { return byte == 0xff; }));
  }
  assert(probe.open().setPolicy(kGranted, slots) == Status::Stale);
  assert(probe.open().setPolicy(kGranted, slots + 1) == Status::Ok);
  assert(probe.open().load().policy.revision == slots + 2);
  return scenarios;
}

void testImportOrdering() {
  Media baseline;
  baseline.initialize();
  assert(baseline.open().setPolicy(kGranted, 0) == Status::Ok);
  assert(baseline.open().advanceTrust(kTrust, 0) == Status::Ok);
  const auto before = baseline.open().load();

  Media probe = baseline;
  probe.config.trace();
  assert(probe.open().importConfig(kNext, before.config.revision, before.policy.revision) == Status::Ok);
  expectConfig(probe.open().load(), 1, 90, 2);
  expectDenied(probe.open().load());

  const auto& accesses = probe.config.accesses;
  const auto erase = std::find_if(accesses.begin(), accesses.end(), [](const Access& access) {
    return access.operation == Operation::Erase;
  });
  assert(erase != accesses.end());
  baseline.config.arm(static_cast<size_t>(erase - accesses.begin()), kSector / 2);
  assert(baseline.open().importConfig(kNext, before.config.revision, before.policy.revision) != Status::Ok);
  assert(baseline.config.interrupted());
  baseline.config.resume();
  const auto recovered = baseline.open().load();
  expectConfig(recovered, 1, 30, 1);
  expectDenied(recovered);
  assert(recovered.trust.status == Status::Ok && recovered.trust.revision == before.trust.revision);
}

NetworkConfig networkDraft() {
  return {{kNetworkConfigSchema, 30, false}, "NODUS-TEST", "synthetic-test",
          "broker.example.test", 8883, "fixture", "fixture-only", "XYZ", {}, false, {}, {}, {}, {}};
}

void expectNetwork(Media& media, uint64_t revision, const NetworkConfig& draft) {
  NetworkConfig read{};
  assert(media.open(draft.common.schema).readNetworkConfig(read, revision) == Status::Ok);
  assert(read.common.schema == draft.common.schema && read.common.reportSeconds == draft.common.reportSeconds);
  assert(read.common.localDisplay == draft.common.localDisplay);
  assert(std::strcmp(read.ssid, draft.ssid) == 0 && std::strcmp(read.wifiPassphrase, draft.wifiPassphrase) == 0);
  assert(std::strcmp(read.brokerHost, draft.brokerHost) == 0 && read.brokerPort == draft.brokerPort);
  assert(std::strcmp(read.brokerUser, draft.brokerUser) == 0 &&
         std::strcmp(read.brokerPassword, draft.brokerPassword) == 0);
  assert(std::strcmp(read.region, draft.region) == 0);
  assert(std::strcmp(read.nodeName, draft.nodeName) == 0 && read.repeater == draft.repeater);
  expectDenied(media.open(draft.common.schema).load());
}

void testNetworkConfigStorage() {
  Media media;
  auto draft = networkDraft();
  NetworkConfig read = draft;
  assert(media.open(3).readNetworkConfig(read, 0) == Status::Unavailable);
  assert(read.ssid[0] == '\0' && read.brokerPassword[0] == '\0');
  assert(media.open(3).provisionIdentity(kIdentity, sizeof(kIdentity)) == Status::Ok);
  expectNoMutation(media, Status::Invalid, [&](Media& fixture) {
    return fixture.open(3).apply(draft.common, 0);
  });
  expectNoMutation(media, Status::Stale, [&](Media& fixture) {
    return fixture.open(3).applyNetworkConfig(draft, 1);
  });
  assert(media.open(3).applyNetworkConfig(draft, 0) == Status::Ok);
  expectConfig(media.open(3).load(), kNetworkConfigSchema, 30, 1);
  expectNetwork(media, 1, draft);
  assert(media.open(2).load().config.status == Status::Unsupported);
  read = draft;
  assert(media.open(2).readNetworkConfig(read, 1) == Status::Unsupported);
  assert(read.ssid[0] == '\0' && read.brokerPassword[0] == '\0');
  read = draft;
  assert(media.open(3).readNetworkConfig(read, 0) == Status::Stale);
  assert(read.wifiPassphrase[0] == '\0' && read.brokerPassword[0] == '\0');
  media.config.trace();
  assert(media.open(3).readNetworkConfig(read, 1) == Status::Ok);
  const size_t finalPayloadRead = media.config.accesses.size() - 1;
  assert(media.config.accesses.back().operation == Operation::Read &&
         media.config.accesses.back().offset == kHeader);
  media.config.corruptReadAt(finalPayloadRead);
  assert(media.open(3).readNetworkConfig(read, 1) == Status::IoError);
  assert(read.ssid[0] == '\0' && read.brokerPassword[0] == '\0');
  media.config.resume();

  Media old;
  old.initialize();
  expectNoMutation(old, Status::Invalid, [&](Media& fixture) {
    return fixture.open(3).applyNetworkConfig(draft, 1);
  });
  expectConfig(old.open(3).load(), 1, 30, 1);

  auto max = draft;
  std::memset(max.ssid, 's', sizeof(max.ssid) - 1);
  std::memset(max.wifiPassphrase, 'p', sizeof(max.wifiPassphrase) - 1);
  std::memset(max.brokerHost, 'h', sizeof(max.brokerHost) - 1);
  max.brokerHost[63] = '.';
  std::memset(max.brokerUser, 'u', sizeof(max.brokerUser) - 1);
  std::memset(max.brokerPassword, 'p', sizeof(max.brokerPassword) - 1);
  assert(media.open(3).applyNetworkConfig(max, 1) == Status::Ok);
  expectNetwork(media, 2, max);

  auto bad = draft;
  const auto expectInvalid = [&](const NetworkConfig& invalid) {
    expectNoMutation(media, Status::Invalid, [&](Media& fixture) {
      return fixture.open(3).applyNetworkConfig(invalid, 2);
    });
  };
  std::memset(bad.ssid, 's', sizeof(bad.ssid));
  expectInvalid(bad);
  bad = draft;
  bad.wifiPassphrase[0] = '\r';
  expectInvalid(bad);
  bad = draft;
  std::strcpy(bad.brokerHost, "mqtts://broker.example.test");
  expectInvalid(bad);
  bad = draft;
  bad.brokerUser[0] = '\0';
  expectInvalid(bad);
  bad = draft;
  bad.region[0] = '/';
  expectInvalid(bad);
  bad = draft;
  bad.brokerPort = 0;
  expectInvalid(bad);
  expectNetwork(media, 2, max);
  auto& bank = media.config.data(Bank::B);
  bank[kHeader + 5] = 255; // Invalid first field length, with a valid record CRC.
  put32(bank, 40, recordCrc(bank, payloadLength(bank)));
  assert(media.open(3).load().configHealth == Health::Degraded);
  assert(media.open(3).readNetworkConfig(read, 1) == Status::ReadOnly);
  assert(read.wifiPassphrase[0] == '\0' && read.brokerPassword[0] == '\0');
}

void testNetworkConfigInterruption() {
  Media media;
  const NetworkConfig first = networkDraft();
  NetworkConfig next = first;
  next.common.reportSeconds = 90;
  std::strcpy(next.brokerHost, "next.example.test");
  assert(media.open(3).provisionIdentity(kIdentity, sizeof(kIdentity)) == Status::Ok);
  assert(media.open(3).applyNetworkConfig(first, 0) == Status::Ok);
  auto commit = [&](Media& fixture) { return fixture.open(3).applyNetworkConfig(next, 1); };

  Media completeMarker = media;
  Media trace = media;
  trace.config.trace();
  assert(commit(trace) == Status::Ok);
  const size_t marker = findAccess(trace.config.accesses, Operation::Write, Bank::B, kMarker);
  completeMarker.config.arm(marker, 4);
  assert(commit(completeMarker) == Status::IoError);
  completeMarker.config.resume();
  expectNetwork(completeMarker, 2, next);
  assert(commit(completeMarker) == Status::Stale);

  cutHeader(media, &Media::config, commit, Bank::B, 0);
  assert(media.open(3).load().configHealth == Health::Degraded);
  NetworkConfig out = next;
  assert(media.open(3).readNetworkConfig(out, 1) == Status::ReadOnly);
  assert(out.ssid[0] == '\0' && out.brokerPassword[0] == '\0');
  assert(commit(media) == Status::ReadOnly);

  // Synthetic history evidence, supplied only by the test fixture.
  assert(media.open(3).recoverConfig(1, 2) == Status::Ok);
  expectNetwork(media, 3, first);
  assert(commit(media) == Status::Stale);
  assert(media.open(3).applyNetworkConfig(next, 3) == Status::Ok);
  expectNetwork(media, 4, next);
}

void testAlphaSettingsOwner() {
  using nodus::alpha::PublicSettings;
  using nodus::alpha::SecretAction;
  using nodus::alpha::SettingsDraft;
  using nodus::alpha::SettingsOwner;

  Media media;
  auto storage = media.open(kAlphaConfigSchema);
  SettingsOwner settings(storage);
  assert(storage.provisionIdentity(kIdentity, sizeof(kIdentity)) == Status::Ok);
  SettingsDraft draft{};
  draft.config = networkDraft();
  draft.wifiSecretAction = draft.brokerSecretAction = SecretAction::Replace;
  draft.config.common.schema = kAlphaConfigSchema;
  std::strcpy(draft.config.nodeName, "Nodus-Fixture");
  SettingsDraft nonAscii = draft;
  std::strcpy(nonAscii.config.ssid, "SSID-\xc3\xa9");
  assert(settings.validate(nonAscii, 0) == Status::Invalid);
  nonAscii.config.common.schema = kNetworkConfigSchema;
  nonAscii.config.nodeName[0] = '\0';
  assert(validNetworkConfig(nonAscii.config));
  assert(settings.validate(draft, 0) == Status::Ok);
  assert(storage.load().config.status == Status::Empty);
  assert(settings.apply(draft, 0) == Status::Ok);
  assert(media.open(kNetworkConfigSchema).load().config.status == Status::Unsupported);
  // The v1 form can still carry a name. Network revisions must never own it.
  auto expected = draft.config;
  std::memset(expected.nodeName, 0, sizeof(expected.nodeName));
  expectNetwork(media, 1, expected);

  SettingsDraft next = draft;
  next.config.repeater = true;
  next.config.common.reportSeconds = 90;
  next.config.wifiPassphrase[0] = '\0';
  next.config.brokerUser[0] = '\0';
  next.config.brokerPassword[0] = '\0';
  next.wifiSecretAction = next.brokerSecretAction = SecretAction::Keep;
  assert(settings.apply(next, 0) == Status::Stale);
  assert(settings.validate(next, 1) == Status::Ok);
  std::strcpy(next.config.ssid, "OTHER-SSID");
  assert(settings.apply(next, 1) == Status::Invalid);
  std::strcpy(next.config.ssid, draft.config.ssid);
  std::strcpy(next.config.brokerHost, "other.example.test");
  assert(settings.apply(next, 1) == Status::Invalid);
  std::strcpy(next.config.brokerHost, draft.config.brokerHost);
  next.wifiSecretAction = SecretAction::Clear;
  assert(settings.apply(next, 1) == Status::Invalid);
  next.wifiSecretAction = SecretAction::Keep;
  std::strcpy(next.config.wifiPassphrase, draft.config.wifiPassphrase);
  assert(settings.apply(next, 1) == Status::Invalid);
  next.config.wifiPassphrase[0] = '\0';
  next.brokerSecretAction = SecretAction::Replace;
  assert(settings.apply(next, 1) == Status::Invalid);
  next.brokerSecretAction = SecretAction::Keep;
  assert(storage.load().config.revision == 1);
  assert(settings.apply(next, 1) == Status::Ok);
  expected.repeater = true;
  expectNetwork(media, 2, expected);
  auto reopened = media.open(kAlphaConfigSchema);
  PublicSettings view{};
  assert(SettingsOwner(reopened).read(view) == Status::Ok);
  assert(view.revision == 2 && view.repeater && view.wifiSecretConfigured && view.brokerAuthConfigured);
  assert(view.nodeName[0] == '\0');
  next.brokerSecretAction = SecretAction::Clear;
  assert(settings.apply(next, 2) == Status::Ok);
  expected.brokerUser[0] = '\0';
  expected.brokerPassword[0] = '\0';
  expectNetwork(media, 3, expected);
  assert(SettingsOwner(reopened).read(view) == Status::Ok);
  assert(view.revision == 3 && view.wifiSecretConfigured && !view.brokerAuthConfigured);

  auto current = media.open(kOperatingConfigSchema);
  SettingsOwner operating(current);
  assert(operating.read(view) == Status::Ok && !view.operation.txAllowed && view.operation.customMeshFormat);
  next.hasOperation = true;
  next.config.operation = view.operation;
  next.config.operation.utcOffsetMinutes = 180;
  next.config.operation.txAllowed = true;
  next.config.operation.meshcoretelEnabled = true;
  next.config.operation.clockHome = true;
  next.config.operation.customMeshFormat = false;
  next.config.operation.contrastStep = 3;
  assert(operating.validate(next, 3) == Status::Invalid);
  next.config.operation.frontEnd = RadioFrontEnd::Kct8103l;
  assert(operating.apply(next, 3) == Status::Ok);
  auto afterBoot = media.open(kOperatingConfigSchema);
  SettingsOwner after(afterBoot);
  assert(after.read(view) == Status::Ok && view.revision == 4 && view.operation.txAllowed
         && view.operation.meshcoretelEnabled && view.operation.utcOffsetMinutes == 180
         && view.operation.clockHome && view.operation.contrastStep == 3 && !view.operation.customMeshFormat);
  next.hasOperation = false;
  next.config.operation = {};
  assert(after.apply(next, 4) == Status::Ok);
  assert(after.read(view) == Status::Ok && view.operation.txAllowed && view.operation.contrastStep == 3);
  assert(view.wifiSecretConfigured && !view.brokerAuthConfigured);

  auto latest = media.open(kProfileConfigSchema);
  SettingsOwner profiles(latest);
  assert(profiles.read(view) == Status::Ok && view.revision == 5 && !view.backupSsid[0][0]);
  assert(view.profiles.temperatureWarn == 60 && view.profiles.kctNoiseHot == -70 && view.profiles.gcNoiseEnabled);
  assert(view.profiles.gcNoiseWarn == -83 && view.profiles.gcNoiseHot == -76);
  next.hasOperation = next.hasProfiles = true;
  next.config.operation = view.operation;
  next.config.profiles = view.profiles;
  next.config.profiles.temperatureWarn = 58;
  next.config.profiles.gcNoiseEnabled = false;
  next.config.backupWifi[0] = {"second", "second-fixture-key"};
  next.config.backupWifi[1] = {"third", "third-fixture-key"};
  next.backupAction[0] = next.backupAction[1] = SecretAction::Replace;
  assert(profiles.apply(next, 5) == Status::Ok);
  assert(profiles.read(view) == Status::Ok && !strcmp(view.backupSsid[1], "third"));
  const std::string firstSsid(view.ssid);
  strcpy(next.config.ssid, "third");
  strcpy(next.config.backupWifi[1].ssid, firstSsid.c_str());
  next.config.backupWifi[0].passphrase[0] = next.config.backupWifi[1].passphrase[0] = 0;
  next.backupAction[0] = next.backupAction[1] = next.wifiSecretAction = SecretAction::Keep;
  assert(profiles.apply(next, 6) == Status::Ok);
  NetworkConfig reread{};
  assert(latest.readNetworkConfig(reread, 7) == Status::Ok && !strcmp(reread.wifiPassphrase, "third-fixture-key"));
  assert(!strcmp(reread.backupWifi[0].passphrase, "second-fixture-key") && reread.profiles.temperatureWarn == 58);
  assert(!reread.profiles.gcNoiseEnabled);
  strcpy(next.config.backupWifi[1].ssid, "unknown-network");
  assert(profiles.validate(next, 7) == Status::Invalid);
  next.hasProfiles = false;
  assert(profiles.apply(next, 7) == Status::Ok);
  assert(latest.readNetworkConfig(reread, 8) == Status::Ok && reread.common.schema == kProfileConfigSchema
    && !strcmp(reread.backupWifi[1].ssid, firstSsid.c_str()) && reread.profiles.temperatureWarn == 58);

  auto dual = media.open(kDestinationConfigSchema);
  SettingsOwner routes(dual);
  assert(routes.read(view) == Status::Ok && view.destinations.service[0] == BrokerService::MeshCoreTel);
  next.hasProfiles = next.hasDestinations = true;
  next.config.profiles = reread.profiles;
  memcpy(next.config.backupWifi, reread.backupWifi, sizeof(reread.backupWifi));
  next.config.backupWifi[0].passphrase[0] = next.config.backupWifi[1].passphrase[0] = 0;
  auto& d = next.config.destinations;
  d = defaultDestinations();
  d.service[1] = BrokerService::Waev;
  next.config.operation.meshcoretelEnabled = next.config.operation.customEnabled = true;
  assert(routes.validate(next, 8) == Status::Invalid); // Waev accepts RX only.
  d.events[1] = 1;
  d.service[1] = BrokerService::MeshCoreTel;
  assert(routes.validate(next, 8) == Status::Invalid);
  d.service[1] = BrokerService::Waev;
  strcpy(d.region[1], "XYZ");
  strcpy(d.customPath, "/observer");
  d.webIdleMinutes = 15;
  assert(routes.apply(next, 8) == Status::Ok);
  auto reboot = media.open(kDestinationConfigSchema);
  assert(reboot.readNetworkConfig(reread, 9) == Status::Ok && reread.destinations.events[1] == 1
    && reread.destinations.service[1] == BrokerService::Waev && !strcmp(reread.destinations.region[1], "XYZ")
    && !strcmp(reread.destinations.customPath, "/observer") && reread.destinations.webIdleMinutes == 15
    && reread.profiles.temperatureWarn == 58 && !strcmp(reread.wifiPassphrase, "third-fixture-key"));

  // USB legacy TLS, Analyzer, native JSON and fixed presets have separate delivery contracts.
  NetworkConfig mask{};
  mask.destinations = defaultDestinations();
  mask.operation.customMeshFormat = true;
  mask.common.schema = kAlphaConfigSchema;
  assert(nodus::network::deliveryMask(1, mask) == 7);
  mask.common.schema = kServicePreferencesSchema;
  assert(nodus::network::deliveryMask(1, mask) == 3);
  mask.destinations.events[1] = 4;
  assert(nodus::network::deliveryMask(1, mask) == 0);
  mask.destinations.events[1] = 7;
  mask.operation.customMeshFormat = false;
  assert(nodus::network::deliveryMask(1, mask) == 7);
  mask.destinations.customJwt = true;
  assert(nodus::network::deliveryMask(1, mask) == 3);
  mask.destinations.service[1] = BrokerService::LetsMeshEu;
  assert(nodus::network::deliveryMask(1, mask) == 7);
  mask.destinations.service[1] = BrokerService::MeshCoreTel;
  assert(nodus::network::deliveryMask(1, mask) == 3);
  assert(nodus::network::deliveryMask(0, mask) == 1); // No change to a fresh or preserved RX-only slot.
  d.events[0] = 3;
  assert(routes.validate(next, 9) == Status::Ok);
  d.events[0] = 5;
  assert(routes.validate(next, 9) == Status::Invalid);

  auto serviceStore = media.open(kCustomLoginSchema);
  SettingsOwner hub(serviceStore);
  next.hasServicePreferences = true;
  d = reread.destinations;
  assert(hub.apply(next, 9) == Status::Ok);
  assert(serviceStore.readNetworkConfig(reread, 10) == Status::Ok && reread.common.schema == kServicePreferencesSchema);
  const auto saved = reread.destinations;
  next.hasCustomLogin = true;
  next.config.operation.customTransport = BrokerTransport::Wss;
  d.customJwt = true;
  assert(hub.validate(next, 10) == Status::Invalid);
  strcpy(d.customAudience, "collector.example.test");
  next.config.operation.customTransport = BrokerTransport::Tcp;
  assert(hub.validate(next, 10) == Status::Invalid);
  next.config.operation.customTransport = BrokerTransport::Wss;
  assert(hub.apply(next, 10) == Status::Ok);
  auto again = media.open(kCustomLoginSchema);
  assert(again.readNetworkConfig(reread, 11) == Status::Ok && reread.common.schema == kCustomLoginSchema);
  assert(reread.destinations.customJwt && !strcmp(reread.destinations.customAudience, "collector.example.test"));
  assert(!memcmp(saved.preferences, reread.destinations.preferences, sizeof(saved.preferences)));
  next.hasCustomLogin = false;  // A web client predating schema 9 omits these fields on SAVE.
  d.customJwt = false;
  d.customAudience[0] = 0;
  assert(hub.apply(next, 11) == Status::Ok);
  assert(again.readNetworkConfig(reread, 12) == Status::Ok && reread.destinations.customJwt);
  assert(!strcmp(reread.destinations.customAudience, "collector.example.test"));

  auto previous = media;
  auto nameStore = media.open(kNamedReceiverSchema);
  SettingsOwner named(nameStore);
  next.hasCustomName = true;
  assert(named.validate(next, 12) == Status::Ok);
  strcpy(d.customName, "bad\xc0\xaf");
  assert(named.validate(next, 12) == Status::Invalid);
  strcpy(d.customName, "Monitor\n");
  assert(named.validate(next, 12) == Status::Invalid);
  strcpy(d.customName, "Монитор");
  assert(named.apply(next, 12) == Status::Ok);
  assert(nameStore.readNetworkConfig(reread, 13) == Status::Ok && reread.common.schema == kNamedReceiverSchema);
  assert(!strcmp(reread.destinations.customName, "Монитор") && reread.destinations.customJwt);
  assert(again.readNetworkConfig(reread, 13) != Status::Ok);

  next.hasCustomName = false;
  next.hasCustomLogin = true;
  d.customName[0] = 0;
  d.customJwt = true;
  strcpy(d.customAudience, "collector.example.test");
  assert(named.apply(next, 13) == Status::Ok);
  assert(named.read(view) == Status::Ok && !strcmp(view.destinations.customName, "Монитор"));
  nodus::alpha::WifiRecoveryDraft recovery{};
  strcpy(recovery.ssid, "wifi-recovery");
  strcpy(recovery.wifiPassphrase, "fixture-passphrase");
  assert(named.recoverWifi(recovery, 14) == Status::Ok);
  assert(nameStore.readNetworkConfig(reread, 15) == Status::Ok && !strcmp(reread.destinations.customName, "Монитор"));
  strcpy(next.config.ssid, recovery.ssid);
  next.hasCustomName = true;
  assert(named.apply(next, 15) == Status::Ok);
  assert(nameStore.readNetworkConfig(reread, 16) == Status::Ok && reread.common.schema == kNamedReceiverSchema);
  assert(!reread.destinations.customName[0] && reread.destinations.customJwt);
  assert(!strcmp(reread.wifiPassphrase, recovery.wifiPassphrase));
  assert(!memcmp(saved.preferences, reread.destinations.preferences, sizeof(saved.preferences)));

  auto restored = previous.open(kCustomLoginSchema);
  assert(restored.readNetworkConfig(reread, 12) == Status::Ok && reread.common.schema == kCustomLoginSchema);
  assert(!reread.destinations.customName[0] && !strcmp(reread.wifiPassphrase, "third-fixture-key"));
}

void testAlphaEditWindow() {
  nodus::alpha::EditGate gate;
  constexpr char token[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  constexpr char header[] = "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  assert(!gate.authorizes(header, sizeof(header) - 1, 100));
  assert(gate.unlock(token, sizeof(token) - 1, 100));
  assert(!gate.authorizes(header, sizeof(header) - 1, 99));
  assert(gate.authorizes(header, sizeof(header) - 1, 600099));
  assert(!gate.authorizes(header, sizeof(header) - 1, 600100));
  char wrong[sizeof(header)];
  std::memcpy(wrong, header, sizeof(header));
  wrong[7] = '1';
  assert(!gate.authorizes(wrong, sizeof(wrong) - 1, 101));
  gate.lock();
  assert(!gate.authorizes(header, sizeof(header) - 1, 101));
}

}  // namespace

