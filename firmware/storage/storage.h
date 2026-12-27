#pragma once

#include "flash.h"

namespace nodus {
namespace storage {

struct DeviceId { uint8_t bytes[16]; };

struct Config {
    uint16_t schema;
    uint16_t reportSeconds;
    bool localDisplay;
};

constexpr uint16_t kNetworkConfigSchema = 3;
constexpr uint16_t kAlphaConfigSchema = 4;
constexpr uint16_t kOperatingConfigSchema = 5;
constexpr uint16_t kProfileConfigSchema = 6;
constexpr uint16_t kDestinationConfigSchema = 7;
constexpr uint16_t kServicePreferencesSchema = 8;
constexpr uint16_t kCustomLoginSchema = 9;
constexpr uint16_t kNamedReceiverSchema = 10;
constexpr size_t kCustomNameCapacity = 49;
constexpr size_t kAudienceCapacity = 64;

enum class BrokerService : uint8_t {
    MeshCoreTel, Custom, LetsMeshEu, LetsMeshUs, AnalyzerEu, CanadaPrimary, CanadaBackup, MeshMapper, Waev
};

constexpr size_t kReceiverCount = 8; // Canada has two endpoints for one receiver.
constexpr size_t receiverIndex(BrokerService service) {
    return static_cast<unsigned>(service) - (service >= BrokerService::CanadaBackup ? 1u : 0u);
}
constexpr BrokerService receiverService(size_t index, bool canadaBackup) {
    return static_cast<BrokerService>(index + (index > 5 || (index == 5 && canadaBackup) ? 1u : 0u));
}
struct ReceiverPreference {
    char region[4];
    uint8_t events;
};

struct DestinationSettings {
    BrokerService service[2];
    char region[2][4]; // Empty inherits the device's service region.
    uint8_t events[2]; // Bit 0 RX packets, bit 1 completed TX, bit 2 raw RX.
    char customPath[49];
    uint16_t webIdleMinutes;
    ReceiverPreference preferences[kReceiverCount];
    bool canadaBackup;
    bool customJwt;
    char customAudience[kAudienceCapacity];
    char customName[kCustomNameCapacity];
};

DestinationSettings defaultDestinations();

enum class BrokerTransport : uint8_t { Tls, Tcp, Wss };
enum class RadioFrontEnd : uint8_t { Unselected, Gc1109, Kct8103l };

struct OperatingConfig {
    char ntpServer[64];
    int16_t utcOffsetMinutes;
    RadioFrontEnd frontEnd;
    bool txAllowed;
    bool meshcoretelEnabled;
    bool customEnabled;
    bool customMeshFormat;
    BrokerTransport customTransport;
    uint8_t customEvents;  // Bit 0 RX, bit 1 completed TX, bit 2 raw RX.
    bool clockHome;
    bool displayAlwaysOn;
    uint8_t contrastStep;  // 0..3, SSD1306 contrast presets.
};

OperatingConfig defaultOperation();
void rememberDestinationSlots(DestinationSettings&, const OperatingConfig&, const DestinationSettings* previous = nullptr);

struct WifiProfile {
    char ssid[33];
    char passphrase[64];
};

// Board-local operating thresholds. Stored owner choices take precedence over defaults.
struct ProfileSettings {
    char ntpFallback[64];
    int16_t temperatureWarn, temperatureHot;
    int16_t kctNoiseWarn, kctNoiseHot, gcNoiseWarn, gcNoiseHot;
    bool gcNoiseEnabled;
    uint16_t oledTimeoutSeconds;
};

ProfileSettings defaultProfiles();

// Credentials are only accessible through the explicit owner API. Snapshot
// intentionally contains only settings that are safe to show in diagnostics.
struct NetworkConfig {
    Config common;
    char ssid[33];
    char wifiPassphrase[64];
    char brokerHost[128];
    uint16_t brokerPort;
    char brokerUser[65];
    char brokerPassword[65];
    char region[4];
    char nodeName[32]; // Legacy Config input only. Empty once NodePrefs owns the name.
    bool repeater;
    OperatingConfig operation;
    WifiProfile backupWifi[2];
    ProfileSettings profiles;
    DestinationSettings destinations;
};

bool validNetworkConfig(const NetworkConfig& config);

struct Policy {
    bool autoUpdate;
    bool telemetry;
};

// The updater owns verification and key material. These are its version floors.
struct Trust {
    uint32_t root;
    uint32_t targets;
    uint32_t snapshot;
    uint32_t timestamp;
};

enum class Status : uint8_t {
    Ok, Empty, Damaged, Unsupported, Foreign, IoError, NoSpace, Invalid, Stale,
    ReadOnly, OwnerReset, Unavailable,
};

enum class Health : uint8_t { Normal, Degraded, RecoveryRequired };

template <typename T>
struct State {
    Status status;
    uint64_t revision;
    T value;
};

struct Snapshot {
    Status identity;
    uint64_t identityRevision;
    State<Config> config;
    State<Policy> policy;
    State<Trust> trust;
    bool rollbackConfig;
    Health identityHealth;
    Health configHealth;
    Health policyHealth;
    Health trustHealth;
    bool migrationPending;
};

// Calls are serialized by the storage owner in task context. The four Flash
// instances must refer to disjoint regions. Pass a stable, independently known
// device binding. An IoError during commit requires a fresh load before retry.
class Storage {
public:
    Storage(Flash& identity, Flash& config, Flash& policy, Flash& trust,
            const DeviceId& device, uint16_t maxConfigSchema, uint16_t policySemantics);

    Snapshot load() const;
    Status provisionIdentity(const void* material, size_t length);
    Status readIdentity(void* destination, size_t capacity, size_t& length) const;
    Status resetIdentity(uint64_t expectedIdentity, uint64_t expectedPolicy);
    Status repairIdentity(uint64_t expected, void* scratch, size_t capacity);

    // The caller owns the draft. Only a validated, committed record is applied.
    Status apply(const Config& draft, uint64_t expected);
    Status applyNetworkConfig(const NetworkConfig& draft, uint64_t expected);
    // Call in the storage owner after a fresh load of a healthy schema-3 pair.
    Status readNetworkConfig(NetworkConfig& out, uint64_t expected) const;
    Status migrateToV2(uint64_t expectedConfig, uint64_t expectedPolicy, bool preserveConsent);
    // Only the updater/app owner may call after independently confirming the
    // running candidate and its local self-test. Exact replay acknowledges the
    // existing marker while the same candidate and rollback copy are present.
    Status confirmMigration(uint64_t expectedCandidate, uint64_t expectedRollback);
    Status importConfig(const Config& draft, uint64_t expectedConfig, uint64_t expectedPolicy);
    Status setPolicy(const Policy& policy, uint64_t expected);
    Status advanceTrust(const Trust& verified, uint64_t expected);

    // Recovery is an owner operation. A trusted external record must bound all
    // previously issued revisions, including those lost with a bank. For trust
    // it must also attest every lost floor; the caller verifies the new bundle.
    // With partial recovery, reload and refresh the evidence before retrying.
    Status recoverConfig(uint64_t expected, uint64_t confirmedRevisionFloor);
    Status recoverPolicy(uint64_t expected, uint64_t confirmedRevisionFloor);
    Status recoverTrust(const Trust& verified, const Trust& externallyConfirmedFloor,
                        uint64_t expected, uint64_t confirmedRevisionFloor);

private:
    enum class ConfigChange { Apply, Import, MigrateDeny, MigratePreserve };
    Status changeConfig(Config draft, uint64_t expectedConfig, uint64_t expectedPolicy,
                        ConfigChange action, const uint8_t* networkPayload = nullptr,
                        size_t networkLength = 0);

    Flash& identity_;
    Flash& config_;
    Flash& policy_;
    Flash& trust_;
    DeviceId device_;
    uint16_t maxConfigSchema_;
    uint16_t policySemantics_;
    bool valid_;
};

} // namespace storage
} // namespace nodus
