#include "storage.h"

#include "network_config_codec.h"
#include "record.h"

namespace nodus {
namespace storage {
namespace {

using namespace detail;

constexpr size_t kPolicyBytes = 12;
constexpr size_t kTrustBytes = 16;
constexpr size_t kConfirmOffset = 64;
constexpr size_t kConfirmBytes = 4;
// Candidate, durable confirmation, and the first subsequent settings write.
constexpr uint64_t kMigrationRevisions = 3;

struct Pair {
    Record head;
    Record peer;
};

struct PolicyValue {
    uint16_t semantics;
    Policy flags;
    uint64_t revokedAt;
};

struct PolicyBank {
    Record head;
    PolicyValue value;
    size_t next;
};

struct PolicyPair {
    PolicyBank a;
    PolicyBank b;
    Status status;
};

Status unusable(Status a, Status b) {
    const Status errors[] = {Status::IoError, Status::NoSpace, Status::Unsupported, Status::Foreign};
    for (Status status : errors) {
        if (a == status || b == status) {
            return status;
        }
    }
    return a == Status::Empty && b == Status::Empty ? Status::Empty : Status::Damaged;
}

Record inspectBank(const Flash& flash, Bank bank, Kind kind, const DeviceId& device) {
    return inspect(flash, bank, 0, flash.size(bank), kind, device);
}

bool ordinaryPeer(Status status) {
    return status == Status::Ok || status == Status::Empty;
}

Pair select(Record a, Record b, bool allowFallback) {
    if (a.status == Status::Ok && b.status == Status::Ok) {
        Pair pair = a.generation >= b.generation ? Pair{a, b} : Pair{b, a};
        const uint64_t distance = pair.head.generation - pair.peer.generation;
        if (!(distance == 1 || (distance == 0 && same(a, b))
              || (distance > 1 && pair.head.recovery))) {
            pair.head.status = Status::Damaged;
        }
        return pair;
    }
    if (b.status == Status::Ok) {
        const Record temporary = a;
        a = b;
        b = temporary;
    }
    if (!(allowFallback && a.status == Status::Ok
          && (b.status == Status::Empty || b.status == Status::Damaged))) {
        a.status = unusable(a.status, b.status);
    }
    return {a, b};
}

Record identityBank(const Flash& flash, Bank bank, const DeviceId& device) {
    Record record = inspectBank(flash, bank, Kind::Identity, device);
    if (record.status == Status::Ok) {
        if (record.schema != 1 && record.schema != 2) {
            record.status = Status::Unsupported;
        } else if ((record.schema == 1 && record.length == 0)
                   || (record.schema == 2 && record.length != 0)) {
            record.status = Status::Damaged;
        }
    }
    return record;
}

Pair identityPair(const Flash& flash, const DeviceId& device) {
    Pair pair = select(identityBank(flash, Bank::A, device), identityBank(flash, Bank::B, device),
                       true);
    if (pair.head.status == Status::Ok && pair.peer.status == Status::Ok
        && pair.head.generation == pair.peer.generation) {
        pair.head.status = comparePayload(flash, pair.head, pair.peer);
    }
    return pair;
}

Status identityStatus(const Record& record) {
    return record.status == Status::Ok && record.schema == 2 ? Status::OwnerReset : record.status;
}

bool networkSchema(uint16_t schema) {
    return schema >= kNetworkConfigSchema && schema <= kNamedReceiverSchema;
}

bool validConfig(const Config& config) {
    return (config.schema == 2 || networkSchema(config.schema)
            || (config.schema == 1 && !config.localDisplay))
        && config.reportSeconds >= 1 && config.reportSeconds <= 3600;
}

Status readNetworkRecord(const Flash& flash, const Record& record, NetworkConfig& config) {
    uint8_t payload[kNetworkPayloadLimit];
    if (record.migration || record.length > sizeof(payload)) {
        return Status::Damaged;
    }
    if (!readPayload(flash, record, payload)) {
        return Status::IoError;
    }
    return decodeNetworkConfig(record.schema, payload, record.length, config) ? Status::Ok : Status::Damaged;
}

Record configBank(const Flash& flash, Bank bank, const DeviceId& device, Config& value,
                  bool& confirmed) {
    Record record = inspectBank(flash, bank, Kind::Config, device);
    if (record.status != Status::Ok) {
        return record;
    }
    if (networkSchema(record.schema)) {
        NetworkConfig network{};
        record.status = readNetworkRecord(flash, record, network);
        if (record.status == Status::Ok) {
            value = network.common;
        }
        return record;
    }
    if (record.schema != 1 && record.schema != 2) {
        record.status = Status::Unsupported;
        return record;
    }
    uint8_t payload[3] = {};
    const size_t length = record.schema == 1 ? 2 : 3;
    if (record.length != length) {
        record.status = Status::Damaged;
    } else if (!readPayload(flash, record, payload)) {
        record.status = Status::IoError;
    } else {
        value = {record.schema, static_cast<uint16_t>(get(payload, 2)), payload[2] == 1};
        if (payload[2] > 1 || !validConfig(value) || (record.migration && record.schema != 2)) {
            record.status = Status::Damaged;
        } else if (record.schema == 2 && !record.recovery) {
            uint8_t marker[kConfirmBytes];
            if (flash.size(bank) < kConfirmOffset + sizeof(marker)) {
                record.status = Status::NoSpace;
            } else if (!flash.read(bank, kConfirmOffset, marker, sizeof(marker))) {
                record.status = Status::IoError;
            } else {
                confirmed = filled(marker, sizeof(marker), 0);
                if (confirmed && record.generation == UINT64_MAX) {
                    record.status = Status::Damaged;
                }
            }
        }
    }
    return record;
}

struct ConfigView {
    Pair pair;
    State<Config> state;
    bool rollback;
    bool pending;
};

ConfigView configView(const Flash& flash, const DeviceId& device, uint16_t reader) {
    Config aValue{}, bValue{};
    bool aConfirmed = false, bConfirmed = false;
    const Record a = configBank(flash, Bank::A, device, aValue, aConfirmed);
    const Record b = configBank(flash, Bank::B, device, bValue, bConfirmed);
    Pair pair = select(a, b, true);
    if (pair.head.status == Status::Ok && a.status == Status::Ok && b.status == Status::Ok
        && a.generation == b.generation) {
        if (aValue.reportSeconds != bValue.reportSeconds || aValue.localDisplay != bValue.localDisplay) {
            pair.head.status = Status::Damaged;
        } else if (networkSchema(pair.head.schema)) {
            pair.head.status = comparePayload(flash, a, b);
        }
    }
    if (pair.head.status != Status::Ok) {
        return {pair, {pair.head.status, 0, {}}, false, false};
    }
    if (pair.head.schema <= reader) {
        const Config value = pair.head.bank == Bank::A ? aValue : bValue;
        const bool confirmed = pair.head.bank == Bank::A ? aConfirmed : bConfirmed;
        const bool olderSchema = pair.head.schema == 2 && pair.peer.status == Status::Ok
            && pair.peer.schema == 1;
        const bool pending = (pair.head.migration || olderSchema) && !confirmed;
        return {pair, {Status::Ok, pair.head.generation + (confirmed ? 1u : 0u), value}, false, pending};
    }
    if (pair.peer.status == Status::Ok && pair.peer.schema <= reader) {
        const Config value = pair.peer.bank == Bank::A ? aValue : bValue;
        return {pair, {Status::Ok, pair.peer.generation, value}, true, false};
    }
    return {pair, {Status::Unsupported, 0, {}}, false, false};
}

PolicyBank scanPolicy(const Flash& flash, Bank bank, const DeviceId& device) {
    PolicyBank scan{{Status::NoSpace, 0, 0, 0, 0, bank, 0, 0, false, false}, {}, 0};
    const size_t size = flash.size(bank);
    if (size < kPolicySlotSize || size % kPolicySlotSize != 0) {
        return scan;
    }
    scan.head.status = Status::Empty;
    for (size_t offset = 0; offset < size; offset += kPolicySlotSize) {
        const Record record = inspect(flash, bank, offset, kPolicySlotSize, Kind::Policy, device);
        if (record.status == Status::Empty) {
            const size_t tail = offset + kPolicySlotSize;
            const Status end = blank(flash, bank, tail, size - tail);
            if (end != Status::Empty) {
                scan.head.status = end;
            }
            return scan;
        }
        if (record.status != Status::Ok || record.schema != 1) {
            scan.head.status = record.status == Status::Ok ? Status::Unsupported : record.status;
            return scan;
        }
        uint8_t payload[kPolicyBytes];
        if (record.length != sizeof(payload)) {
            scan.head.status = Status::Damaged;
            return scan;
        }
        if (!readPayload(flash, record, payload)) {
            scan.head.status = Status::IoError;
            return scan;
        }
        const PolicyValue value{
            static_cast<uint16_t>(get(payload, 2)),
            {(payload[2] & 1) != 0, (payload[2] & 2) != 0},
            get(payload + 4, 8),
        };
        if (value.semantics == 0 || payload[2] > 3 || payload[3] != 0
            || value.revokedAt > record.generation
            || (record.recovery && (offset != 0 || payload[2] != 0
                                    || value.revokedAt != record.generation))
            || (offset != 0 && (record.generation <= scan.head.generation
                || record.generation - scan.head.generation != 1
                || value.revokedAt < scan.value.revokedAt))) {
            scan.head.status = Status::Damaged;
            return scan;
        }
        scan = {record, value, offset + kPolicySlotSize};
    }
    return scan;
}

bool samePolicy(Policy a, Policy b) {
    return a.autoUpdate == b.autoUpdate && a.telemetry == b.telemetry;
}

bool enablesPolicy(Policy flags) {
    return flags.autoUpdate || flags.telemetry;
}

bool exhaustedGrant(const PolicyBank& bank) {
    return bank.head.generation == UINT64_MAX && enablesPolicy(bank.value.flags);
}

void encodePolicy(uint8_t* payload, const PolicyValue& value) {
    put(payload, 2, value.semantics);
    payload[2] = (value.flags.autoUpdate ? 1 : 0) | (value.flags.telemetry ? 2 : 0);
    payload[3] = 0;
    put(payload + 4, 8, value.revokedAt);
}

PolicyPair policyPair(const Flash& flash, const DeviceId& device) {
    const PolicyBank a = scanPolicy(flash, Bank::A, device);
    const PolicyBank b = scanPolicy(flash, Bank::B, device);
    if (a.head.status == Status::Ok && b.head.status == Status::Ok && same(a.head, b.head)
        && a.value.semantics == b.value.semantics && a.value.revokedAt == b.value.revokedAt
        && samePolicy(a.value.flags, b.value.flags)) {
        return {a, b, Status::Ok};
    }
    return {a, b, unusable(a.head.status, b.head.status)};
}

Status writePolicy(Flash& flash, const DeviceId& device, const PolicyPair& current,
                   Policy flags, uint16_t semantics, uint64_t expected) {
    if (!ordinaryPeer(current.status)) {
        return current.status;
    }
    const uint64_t revision = current.a.head.generation;
    if (expected != revision) {
        return Status::Stale;
    }
    if (exhaustedGrant(current.a)) {
        return Status::ReadOnly;
    }
    const PolicyValue& before = current.a.value;
    if (current.status == Status::Ok && before.semantics == semantics
        && samePolicy(before.flags, flags)) {
        return Status::Ok;
    }
    // The last revision can record an unconditional denial only.
    if (revision == UINT64_MAX || (revision == UINT64_MAX - 1 && enablesPolicy(flags))) {
        return Status::ReadOnly;
    }
    const uint64_t generation = revision + 1;
    const bool revoking = current.status == Status::Ok && (before.semantics != semantics
        || (before.flags.autoUpdate && !flags.autoUpdate) || (before.flags.telemetry && !flags.telemetry));
    uint8_t payload[kPolicyBytes];
    encodePolicy(payload, {semantics, flags, revoking ? generation : before.revokedAt});
    const PolicyBank* banks[] = {&current.a, &current.b};
    for (const PolicyBank* bank : banks) {
        const bool compact = bank->next == flash.size(bank->head.bank);
        const Status status = commit(flash, bank->head.bank, compact ? 0 : bank->next,
                                     kPolicySlotSize, compact, Kind::Policy, device, 1,
                                     generation, payload, sizeof(payload));
        if (status != Status::Ok) {
            return status;
        }
    }
    const PolicyPair confirmed = policyPair(flash, device);
    return confirmed.status == Status::Ok && confirmed.a.head.generation == generation
        && confirmed.a.value.semantics == semantics && samePolicy(confirmed.a.value.flags, flags)
        ? Status::Ok : Status::IoError;
}

bool atLeast(const Trust& value, const Trust& floor) {
    return value.root >= floor.root && value.targets >= floor.targets
        && value.snapshot >= floor.snapshot && value.timestamp >= floor.timestamp;
}

bool validTrust(const Trust& trust) {
    return trust.root != 0 && trust.targets != 0 && trust.snapshot != 0 && trust.timestamp != 0;
}

Record trustBank(const Flash& flash, Bank bank, const DeviceId& device, Trust& value) {
    Record record = inspectBank(flash, bank, Kind::Trust, device);
    if (record.status != Status::Ok) {
        return record;
    }
    uint8_t payload[kTrustBytes];
    if (record.schema != 1) {
        record.status = Status::Unsupported;
    } else if (record.length != sizeof(payload)) {
        record.status = Status::Damaged;
    } else if (!readPayload(flash, record, payload)) {
        record.status = Status::IoError;
    } else {
        value = {static_cast<uint32_t>(get(payload, 4)), static_cast<uint32_t>(get(payload + 4, 4)),
                 static_cast<uint32_t>(get(payload + 8, 4)), static_cast<uint32_t>(get(payload + 12, 4))};
        if (!validTrust(value)) {
            record.status = Status::Damaged;
        }
    }
    return record;
}

Pair selectTrust(Record a, Record b, const Trust& aValue, const Trust& bValue, Trust& value) {
    Pair pair = select(a, b, false);
    if (pair.head.status == Status::Ok) {
        const Trust& latest = pair.head.bank == Bank::A ? aValue : bValue;
        const Trust& older = pair.head.bank == Bank::A ? bValue : aValue;
        if ((pair.head.recovery && pair.head.generation != pair.peer.generation)
            || !atLeast(latest, older)
            || (pair.head.generation == pair.peer.generation && !atLeast(older, latest))) {
            pair.head.status = Status::Damaged;
        } else {
            value = latest;
        }
    }
    return pair;
}

Pair trustPair(const Flash& flash, const DeviceId& device, Trust& value) {
    Trust aValue{}, bValue{};
    const Record a = trustBank(flash, Bank::A, device, aValue);
    const Record b = trustBank(flash, Bank::B, device, bValue);
    return selectTrust(a, b, aValue, bValue, value);
}

Status writeBank(Flash& flash, Bank bank, Kind kind, const DeviceId& device, uint16_t schema,
                 uint64_t generation, const void* payload, size_t length,
                 bool recovery = false, bool migration = false) {
    return commit(flash, bank, 0, flash.size(bank), true, kind, device, schema, generation,
                  payload, length, recovery, migration);
}

bool room(const Flash& flash, Bank bank, size_t payload) {
    return flash.size(bank) >= kHeaderSize + payload;
}

bool configRoom(const Flash& flash, Bank bank, uint16_t schema, size_t length) {
    return room(flash, bank, length)
        && (schema != 2 || flash.size(bank) >= kConfirmOffset + kConfirmBytes);
}

bool lostPeer(Status status) {
    return status == Status::Damaged || status == Status::Empty;
}

Health health(Status status, bool peerMissing = false) {
    if (status == Status::Ok || status == Status::OwnerReset) {
        return peerMissing ? Health::Degraded : Health::Normal;
    }
    return status == Status::Empty ? Health::Normal : Health::RecoveryRequired;
}

uint64_t observed(const Record& a, const Record& b) {
    const uint64_t ar = a.status == Status::Ok ? a.generation : 0;
    const uint64_t br = b.status == Status::Ok ? b.generation : 0;
    return ar > br ? ar : br;
}

Status recoveryRevision(uint64_t actual, uint64_t expected, uint64_t floor,
                        bool canMirrorTerminal = false) {
    if (actual != expected) {
        return Status::Stale;
    }
    if (floor < actual || (floor == UINT64_MAX && !(canMirrorTerminal && actual == floor))) {
        return Status::Invalid;
    }
    return Status::Ok;
}

void encodeConfig(uint8_t* payload, const Config& draft) {
    put(payload, 2, draft.reportSeconds);
    payload[2] = draft.localDisplay ? 1 : 0;
}

void encodeTrust(uint8_t* payload, const Trust& value) {
    put(payload, 4, value.root);
    put(payload + 4, 4, value.targets);
    put(payload + 8, 4, value.snapshot);
    put(payload + 12, 4, value.timestamp);
}

Status cleanWithoutIdentity(const Flash& config, const Flash& policy, const Flash& trust,
                            const DeviceId& device, uint16_t reader) {
    Trust ignored{};
    const Status configStatus = configView(config, device, reader).state.status;
    const Status policyStatus = policyPair(policy, device).status;
    const Status trustStatus = trustPair(trust, device, ignored).head.status;
    return unusable(unusable(configStatus, policyStatus), trustStatus);
}

} // namespace

Storage::Storage(Flash& identity, Flash& config, Flash& policy, Flash& trust, const DeviceId& device,
                 uint16_t maxConfigSchema, uint16_t policySemantics)
    : identity_(identity), config_(config), policy_(policy), trust_(trust), device_(device),
      maxConfigSchema_(maxConfigSchema), policySemantics_(policySemantics),
      valid_(maxConfigSchema >= 1 && maxConfigSchema <= kNamedReceiverSchema && policySemantics != 0
             && !filled(device.bytes, sizeof(device.bytes), 0)
             && !filled(device.bytes, sizeof(device.bytes), 0xff)) {}

Snapshot Storage::load() const {
    Snapshot result{Status::Invalid, 0, {Status::Unavailable, 0, {}},
                    {Status::Unavailable, 0, {}}, {Status::Unavailable, 0, {}}, false,
                    Health::RecoveryRequired, Health::RecoveryRequired, Health::RecoveryRequired,
                    Health::RecoveryRequired, false};
    if (!valid_) {
        return result;
    }
    const Pair identity = identityPair(identity_, device_);
    result.identity = identityStatus(identity.head);
    if (result.identity == Status::Empty) {
        result.identity = cleanWithoutIdentity(config_, policy_, trust_, device_, maxConfigSchema_);
    }
    result.identityHealth = health(result.identity, identity.peer.status != Status::Ok
        || (result.identity == Status::OwnerReset && identity.peer.schema != 2));
    if (identity.head.status != Status::Ok) {
        return result;
    }
    result.identityRevision = identity.head.generation;
    if (result.identity != Status::Ok) {
        return result;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    result.config = config.state;
    result.rollbackConfig = config.rollback;
    result.migrationPending = config.pending;
    result.configHealth = health(config.state.status, config.pair.peer.status != Status::Ok);

    const PolicyPair policy = policyPair(policy_, device_);
    result.policy.status = policy.status;
    result.policyHealth = health(policy.status);
    result.policy.revision = observed(policy.a.head, policy.b.head);
    if (policy.status == Status::Ok) {
        result.policy.revision = policy.a.head.generation;
        if (exhaustedGrant(policy.a)) {
            result.policy.status = Status::ReadOnly;
            result.policyHealth = Health::RecoveryRequired;
        } else if (policy.a.value.semantics != policySemantics_) {
            result.policy.status = Status::Unsupported;
            result.policyHealth = Health::RecoveryRequired;
        } else if (config.state.status != Status::Ok || config.rollback
                   || config.pair.peer.status != Status::Ok) {
            result.policy.status = Status::Unavailable;
        } else {
            result.policy.value = policy.a.value.flags;
        }
    }
    const Pair trust = trustPair(trust_, device_, result.trust.value);
    result.trust.status = trust.head.status;
    result.trustHealth = health(trust.head.status);
    if (trust.head.status == Status::Ok) {
        result.trust.revision = trust.head.generation;
    } else {
        Trust ignored{};
        result.trust.revision = observed(trustBank(trust_, Bank::A, device_, ignored),
                                         trustBank(trust_, Bank::B, device_, ignored));
    }
    return result;
}

Status Storage::provisionIdentity(const void* material, size_t length) {
    if (!valid_ || material == nullptr || length == 0 || length > kIdentityLimit) {
        return Status::Invalid;
    }
    const Pair identity = identityPair(identity_, device_);
    if (identity.head.status != Status::Empty) {
        return identity.head.status == Status::Ok ? Status::ReadOnly : identity.head.status;
    }
    if (!room(identity_, Bank::A, length) || !room(identity_, Bank::B, length)) {
        return Status::NoSpace;
    }
    const Status clean = cleanWithoutIdentity(config_, policy_, trust_, device_, maxConfigSchema_);
    if (clean != Status::Empty) {
        return clean;
    }
    const Status first = writeBank(identity_, Bank::A, Kind::Identity, device_, 1, 1, material, length);
    return first == Status::Ok
        ? writeBank(identity_, Bank::B, Kind::Identity, device_, 1, 1, material, length) : first;
}

Status Storage::readIdentity(void* destination, size_t capacity, size_t& length) const {
    length = 0;
    if (!valid_ || destination == nullptr) {
        return Status::Invalid;
    }
    const Record identity = identityPair(identity_, device_).head;
    const Status status = identityStatus(identity);
    if (status == Status::Empty) {
        return cleanWithoutIdentity(config_, policy_, trust_, device_, maxConfigSchema_);
    }
    if (status != Status::Ok) {
        return status;
    }
    if (identity.length > capacity) {
        return Status::NoSpace;
    }
    if (!readPayload(identity_, identity, destination)) {
        return Status::IoError;
    }
    length = identity.length;
    return Status::Ok;
}

Status Storage::repairIdentity(uint64_t expected, void* scratch, size_t capacity) {
    if (!valid_ || scratch == nullptr) {
        return Status::Invalid;
    }
    const Pair pair = identityPair(identity_, device_);
    const Status current = identityStatus(pair.head);
    if (current != Status::Ok) {
        return current;
    }
    if (pair.head.generation != expected) {
        return Status::Stale;
    }
    if (!lostPeer(pair.peer.status)) {
        return Status::ReadOnly;
    }
    if (capacity < pair.head.length) {
        return Status::NoSpace;
    }
    if (!readPayload(identity_, pair.head, scratch)) {
        return Status::IoError;
    }
    return writeBank(identity_, pair.peer.bank, Kind::Identity, device_, 1,
                     expected, scratch, pair.head.length);
}

Status Storage::resetIdentity(uint64_t expectedIdentity, uint64_t expectedPolicy) {
    if (!valid_) {
        return Status::Invalid;
    }
    const Pair identity = identityPair(identity_, device_);
    const Status current = identityStatus(identity.head);
    if (current != Status::Ok && current != Status::OwnerReset) {
        return current;
    }
    if (expectedIdentity != identity.head.generation) {
        return Status::Stale;
    }
    if (current == Status::OwnerReset) {
        if (identity.peer.status == Status::Ok && identity.peer.generation == expectedIdentity) {
            return Status::Ok;
        }
        // The first tombstone is already durable. Retrying only repairs its mirror.
        return writeBank(identity_, identity.peer.bank, Kind::Identity, device_, 2,
                         expectedIdentity, nullptr, 0);
    }
    if (identity.head.generation == UINT64_MAX) {
        return Status::ReadOnly;
    }
    const PolicyPair policy = policyPair(policy_, device_);
    const Status deny = writePolicy(policy_, device_, policy, {}, policySemantics_, expectedPolicy);
    if (deny != Status::Ok) {
        return deny;
    }
    const uint64_t generation = identity.head.generation + 1;
    const Status first = writeBank(identity_, identity.peer.bank, Kind::Identity, device_, 2,
                                   generation, nullptr, 0);
    return first == Status::Ok
        ? writeBank(identity_, identity.head.bank, Kind::Identity, device_, 2, generation, nullptr, 0)
        : first;
}

Status Storage::apply(const Config& draft, uint64_t expected) {
    return changeConfig(draft, expected, 0, ConfigChange::Apply);
}

Status Storage::applyNetworkConfig(const NetworkConfig& draft, uint64_t expected) {
    uint8_t payload[kNetworkPayloadLimit];
    const size_t length = encodeNetworkConfig(draft, payload);
    if (length == 0) {
        return Status::Invalid;
    }
    return changeConfig(draft.common, expected, 0, ConfigChange::Apply, payload, length);
}

Status Storage::readNetworkConfig(NetworkConfig& out, uint64_t expected) const {
    out = {};
    if (!valid_ || maxConfigSchema_ < kNetworkConfigSchema) {
        return Status::Unsupported;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    if (config.state.status != Status::Ok) {
        return config.state.status;
    }
    if (!networkSchema(config.state.value.schema)) {
        return Status::Unsupported;
    }
    if (config.state.revision != expected) {
        return Status::Stale;
    }
    if (config.pair.peer.status != Status::Ok) {
        return Status::ReadOnly;
    }
    const Status status = readNetworkRecord(config_, config.rollback ? config.pair.peer : config.pair.head, out);
    if (status != Status::Ok) {
        out = {};
    }
    return status;
}

Status Storage::migrateToV2(uint64_t expectedConfig, uint64_t expectedPolicy, bool preserveConsent) {
    const ConfigChange action = preserveConsent ? ConfigChange::MigratePreserve : ConfigChange::MigrateDeny;
    return changeConfig({}, expectedConfig, expectedPolicy, action);
}

Status Storage::confirmMigration(uint64_t expectedCandidate, uint64_t expectedRollback) {
    if (!valid_ || maxConfigSchema_ < 2) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    if (config.state.status != Status::Ok) {
        return config.state.status;
    }
    const Record& candidate = config.pair.head;
    const Record& rollback = config.pair.peer;
    if (candidate.generation != expectedCandidate || (rollback.status == Status::Ok
        && rollback.generation != expectedRollback)) {
        return Status::Stale;
    }
    if (candidate.schema != 2 || rollback.status != Status::Ok || rollback.schema != 1) {
        return Status::ReadOnly;
    }
    if (config.state.revision != candidate.generation) {
        // A matching replay acknowledges the marker already persisted by the first call.
        return Status::Ok;
    }
    if (!config.pending || expectedCandidate > UINT64_MAX - (kMigrationRevisions - 1)) {
        return Status::ReadOnly;
    }
    uint8_t marker[kConfirmBytes] = {};
    const Bank bank = candidate.bank;
    if (!config_.write(bank, kConfirmOffset, marker, sizeof(marker))
        || !config_.read(bank, kConfirmOffset, marker, sizeof(marker))
        || !filled(marker, sizeof(marker), 0)) {
        return Status::IoError;
    }
    return Status::Ok;
}

Status Storage::importConfig(const Config& draft, uint64_t expectedConfig, uint64_t expectedPolicy) {
    return changeConfig(draft, expectedConfig, expectedPolicy, ConfigChange::Import);
}

Status Storage::changeConfig(Config draft, uint64_t expectedConfig, uint64_t expectedPolicy,
                             ConfigChange action, const uint8_t* networkPayload, size_t networkLength) {
    const bool migration = action == ConfigChange::MigrateDeny || action == ConfigChange::MigratePreserve;
    if (!valid_ || (migration && maxConfigSchema_ < 2)
        || (!migration && (!validConfig(draft) || draft.schema > maxConfigSchema_
            || networkSchema(draft.schema) != (networkPayload != nullptr)))) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    if (!ordinaryPeer(config.state.status)) {
        return config.state.status;
    }
    if (config.rollback || (config.state.status == Status::Ok && config.pair.peer.status != Status::Ok)
        || config.state.revision == UINT64_MAX) {
        return Status::ReadOnly;
    }
    if (config.state.revision != expectedConfig) {
        return Status::Stale;
    }
    if (migration) {
        if (config.state.status != Status::Ok || config.state.value.schema != 1) {
            return Status::Invalid;
        }
        if (config.state.revision > UINT64_MAX - kMigrationRevisions) {
            return Status::ReadOnly;
        }
        draft = {2, config.state.value.reportSeconds, false};
    } else if (config.state.status == Status::Ok && config.state.value.schema != draft.schema
               && !(networkPayload && config.state.value.schema >= kAlphaConfigSchema
                    && config.state.value.schema < draft.schema && draft.schema <= kNamedReceiverSchema)) {
        return Status::Invalid;
    }
    if (config.pending) {
        return Status::ReadOnly;
    }
    const bool initial = config.state.status == Status::Empty;
    const Bank target = initial ? Bank::A : other(config.pair.head.bank);
    const size_t length = networkPayload ? networkLength : (draft.schema == 1 ? 2 : 3);
    if (!configRoom(config_, target, draft.schema, length)
        || (initial && !configRoom(config_, Bank::B, draft.schema, length))) {
        return Status::NoSpace;
    }
    if (action != ConfigChange::Apply) {
        const PolicyPair policy = policyPair(policy_, device_);
        if (action == ConfigChange::MigratePreserve) {
            if (!ordinaryPeer(policy.status)) {
                return policy.status;
            }
            if (policy.a.head.generation != expectedPolicy) {
                return Status::Stale;
            }
            if (exhaustedGrant(policy.a)) {
                return Status::ReadOnly;
            }
            if (policy.status == Status::Ok && policy.a.value.semantics != policySemantics_) {
                return Status::Unsupported;
            }
        } else {
            const Status deny = writePolicy(policy_, device_, policy, {}, policySemantics_, expectedPolicy);
            if (deny != Status::Ok) {
                return deny;
            }
        }
    }
    uint8_t payload[3];
    encodeConfig(payload, draft);
    const uint8_t* bytes = networkPayload ? networkPayload : payload;
    const Status first = writeBank(config_, target, Kind::Config, device_, draft.schema,
                                   config.state.revision + 1, bytes, length,
                                   !initial && config.state.revision != config.pair.head.generation,
                                   migration);
    return first == Status::Ok && initial
        ? writeBank(config_, Bank::B, Kind::Config, device_, draft.schema, 1, bytes, length) : first;
}

Status Storage::setPolicy(const Policy& policy, uint64_t expected) {
    if (!valid_) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    if (config.rollback && enablesPolicy(policy)) {
        return Status::ReadOnly;
    }
    if (enablesPolicy(policy)
        && (config.state.status != Status::Ok || config.pair.peer.status != Status::Ok)) {
        return Status::Unavailable;
    }
    return writePolicy(policy_, device_, policyPair(policy_, device_), policy, policySemantics_, expected);
}

Status Storage::advanceTrust(const Trust& verified, uint64_t expected) {
    if (!valid_ || !validTrust(verified)) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    Trust floor{};
    const Pair trust = trustPair(trust_, device_, floor);
    if (!ordinaryPeer(trust.head.status)) {
        return trust.head.status;
    }
    const bool initial = trust.head.status == Status::Empty;
    const uint64_t revision = initial ? 0 : trust.head.generation;
    if (revision != expected) {
        return Status::Stale;
    }
    if (!atLeast(verified, floor)) {
        return Status::Invalid;
    }
    if (atLeast(floor, verified)) {
        return Status::Ok;
    }
    if (revision == UINT64_MAX) {
        return Status::ReadOnly;
    }
    uint8_t payload[kTrustBytes];
    encodeTrust(payload, verified);
    const Bank bank = initial ? Bank::A : trust.peer.bank;
    if (!room(trust_, bank, sizeof(payload)) || (initial && !room(trust_, Bank::B, sizeof(payload)))) {
        return Status::NoSpace;
    }
    const Status first = writeBank(trust_, bank, Kind::Trust, device_, 1, revision + 1,
                                   payload, sizeof(payload));
    return first == Status::Ok && initial
        ? writeBank(trust_, Bank::B, Kind::Trust, device_, 1, 1, payload, sizeof(payload)) : first;
}

Status Storage::recoverConfig(uint64_t expected, uint64_t confirmedRevisionFloor) {
    if (!valid_) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const ConfigView config = configView(config_, device_, maxConfigSchema_);
    if (config.state.status != Status::Ok) {
        return config.state.status;
    }
    if (!lostPeer(config.pair.peer.status) || config.pending) {
        return Status::ReadOnly;
    }
    const Status checked = recoveryRevision(config.state.revision, expected, confirmedRevisionFloor);
    if (checked != Status::Ok) {
        return checked;
    }
    const Config& draft = config.state.value;
    const Bank target = config.pair.peer.bank;
    const size_t length = config.pair.head.length;
    if (!configRoom(config_, target, draft.schema, length)) {
        return Status::NoSpace;
    }
    uint8_t payload[kNetworkPayloadLimit];
    if (length > sizeof(payload) || !readPayload(config_, config.pair.head, payload)) {
        return Status::IoError;
    }
    const PolicyPair policy = policyPair(policy_, device_);
    const Status deny = writePolicy(policy_, device_, policy, {}, policySemantics_, policy.a.head.generation);
    if (deny != Status::Ok) {
        return deny;
    }
    return writeBank(config_, target, Kind::Config, device_, draft.schema, confirmedRevisionFloor + 1,
                     payload, length, true);
}

Status Storage::recoverPolicy(uint64_t expected, uint64_t confirmedRevisionFloor) {
    if (!valid_) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    const PolicyPair policy = policyPair(policy_, device_);
    if (policy.status != Status::Damaged) {
        return ordinaryPeer(policy.status) ? Status::ReadOnly : policy.status;
    }
    const Record& a = policy.a.head;
    const Record& b = policy.b.head;
    const uint64_t revision = observed(a, b);
    if (revision == 0) {
        return Status::Damaged;
    }
    const Status checked = recoveryRevision(revision, expected, confirmedRevisionFloor, true);
    if (checked != Status::Ok) {
        return checked;
    }
    const PolicyBank& anchor = a.status == Status::Ok && a.generation == revision
        ? policy.a : policy.b;
    const Bank bank = anchor.head.bank;
    uint8_t payload[kPolicyBytes];
    if (revision == UINT64_MAX) {
        // Relay the exact, already committed denial. There is no new revision.
        if (exhaustedGrant(anchor)
            || (a.status == Status::Ok && b.status == Status::Ok && a.generation == b.generation)) {
            return Status::ReadOnly;
        }
        encodePolicy(payload, anchor.value);
        return writeBank(policy_, other(bank), Kind::Policy, device_, 1, revision,
                         payload, sizeof(payload), anchor.head.recovery);
    }
    const uint64_t generation = confirmedRevisionFloor + 1;
    encodePolicy(payload, {policySemantics_, {}, generation});
    const Status first = writeBank(policy_, other(bank), Kind::Policy, device_, 1, generation,
                                   payload, sizeof(payload), true);
    return first == Status::Ok
        ? writeBank(policy_, bank, Kind::Policy, device_, 1, generation, payload, sizeof(payload), true)
        : first;
}

Status Storage::recoverTrust(const Trust& verified, const Trust& externallyConfirmedFloor,
                             uint64_t expected, uint64_t confirmedRevisionFloor) {
    if (!valid_ || !validTrust(verified) || !validTrust(externallyConfirmedFloor)
        || !atLeast(verified, externallyConfirmedFloor)) {
        return Status::Invalid;
    }
    if (identityStatus(identityPair(identity_, device_).head) != Status::Ok) {
        return Status::Unavailable;
    }
    Trust aValue{}, bValue{};
    const Record a = trustBank(trust_, Bank::A, device_, aValue);
    const Record b = trustBank(trust_, Bank::B, device_, bValue);
    Trust ignored{};
    const Status current = selectTrust(a, b, aValue, bValue, ignored).head.status;
    if (current != Status::Damaged) {
        return ordinaryPeer(current) ? Status::ReadOnly : current;
    }
    const uint64_t revision = observed(a, b);
    if (revision == 0) {
        return Status::Damaged;
    }
    if ((a.status == Status::Ok && !atLeast(verified, aValue))
        || (b.status == Status::Ok && !atLeast(verified, bValue))) {
        return Status::Invalid;
    }
    const Status checked = recoveryRevision(revision, expected, confirmedRevisionFloor, true);
    if (checked != Status::Ok) {
        return checked;
    }
    const Record& anchor = a.status == Status::Ok && a.generation == revision ? a : b;
    uint8_t payload[kTrustBytes];
    encodeTrust(payload, verified);
    if (!room(trust_, Bank::A, sizeof(payload)) || !room(trust_, Bank::B, sizeof(payload))) {
        return Status::NoSpace;
    }
    if (revision == UINT64_MAX) {
        const Trust& anchorValue = anchor.bank == Bank::A ? aValue : bValue;
        if (!atLeast(anchorValue, verified)
            || (a.status == Status::Ok && b.status == Status::Ok && a.generation == b.generation)) {
            return Status::ReadOnly;
        }
        return writeBank(trust_, other(anchor.bank), Kind::Trust, device_, 1, revision,
                         payload, sizeof(payload), anchor.recovery);
    }
    const uint64_t generation = confirmedRevisionFloor + 1;
    const Status first = writeBank(trust_, other(anchor.bank), Kind::Trust, device_, 1, generation,
                                   payload, sizeof(payload), true);
    return first == Status::Ok
        ? writeBank(trust_, anchor.bank, Kind::Trust, device_, 1, generation, payload, sizeof(payload), true)
        : first;
}

} // namespace storage
} // namespace nodus
