#include "settings.h"

#include <string.h>
#include <memory>
#include <new>

namespace nodus {
namespace alpha {
namespace {

using storage::NetworkConfig;
using storage::Status;

constexpr uint64_t kEditWindowMs = 10 * 60 * 1000;
constexpr char kBearer[] = "Bearer ";
constexpr size_t kHexLength = 64;

void clear(void* memory, size_t length) {
    auto* bytes = static_cast<volatile uint8_t*>(memory);
    for (size_t i = 0; i < length; ++i) {
        bytes[i] = 0;
    }
}

int nibble(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
    return -1;
}

bool decodeToken(const char* hex, size_t length, uint8_t (&token)[32]) {
    if (!hex || length != kHexLength) return false;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < sizeof(token); ++i) {
        const int high = nibble(hex[2 * i]);
        const int low = nibble(hex[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        token[i] = static_cast<uint8_t>((high << 4) | low);
        nonzero |= token[i];
    }
    return nonzero != 0;
}

} // namespace

static bool alphaSchema(uint16_t schema) {
    return schema >= storage::kAlphaConfigSchema && schema <= storage::kNamedReceiverSchema;
}

// Former releases always overlaid the saved Config name onto the repeater.
// Inspect the previous field read-only. Never start a network settings
// transaction at boot just to mark the migration as complete.
bool SettingsOwner::migrateName(NodePrefs& active, bool (*adopt)(NodePrefs&,const char*)) const {
    const auto state = store_.load();
    if (state.config.status == Status::Empty) return true;
    if (state.config.status != Status::Ok || !alphaSchema(state.config.value.schema) ||
        state.configHealth != storage::Health::Normal || state.identityHealth != storage::Health::Normal ||
        state.rollbackConfig || state.migrationPending) return false;
    const auto revision = state.config.revision;
    std::unique_ptr<NetworkConfig> legacy(new (std::nothrow) NetworkConfig{});
    if (!legacy) return false;
    const bool ok = store_.readNetworkConfig(*legacy,revision) == Status::Ok &&
        (!legacy->nodeName[0] || adopt(active,legacy->nodeName));
    clear(legacy.get(),sizeof(*legacy));
    return ok;
}

Status SettingsOwner::read(PublicSettings& out) const {
    out = {};
    const auto snapshot = store_.load();
    if (snapshot.config.status != Status::Ok) return snapshot.config.status;
    if (!alphaSchema(snapshot.config.value.schema)) return Status::Unsupported;
    NetworkConfig config{};
    const Status read = store_.readNetworkConfig(config, snapshot.config.revision);
    if (read == Status::Ok) {
        out.revision = snapshot.config.revision;
        out.repeater = config.repeater;
        out.operation = config.operation;
        out.profiles = config.profiles;
        out.destinations = config.destinations;
        for (size_t i = 0; i < 2; ++i) memcpy(out.backupSsid[i], config.backupWifi[i].ssid, sizeof(out.backupSsid[i]));
        memcpy(out.ssid, config.ssid, sizeof(out.ssid));
        memcpy(out.brokerHost, config.brokerHost, sizeof(out.brokerHost));
        out.brokerPort = config.brokerPort;
        memcpy(out.region, config.region, sizeof(out.region));
        out.wifiSecretConfigured = config.wifiPassphrase[0] != '\0';
        out.brokerAuthConfigured = config.brokerUser[0] != '\0';
    }
    clear(&config, sizeof(config));
    return read;
}

static bool needsUtf8Ssid(const char (&ssid)[33]) {
    for (const char c : ssid) {
        if (!c) break;
        if (static_cast<unsigned char>(c) >= 128) return true;
    }
    return false;
}

// A kept secret follows its exact SSID across priority changes.
static bool keepPassphrase(char (&out)[64], const char* ssid, const NetworkConfig& previous) {
    if (!strncmp(ssid, previous.ssid, sizeof(previous.ssid))) {
        memcpy(out, previous.wifiPassphrase, sizeof(out));
        return true;
    }
    for (const auto& network : previous.backupWifi) {
        if (network.ssid[0] && !strncmp(ssid, network.ssid, sizeof(network.ssid))) {
            memcpy(out, network.passphrase, sizeof(out));
            return true;
        }
    }
    return false;
}

Status SettingsOwner::prepare(const SettingsDraft& draft, uint64_t expected, NetworkConfig& config, WifiChange* wifiChange) const {
    if (wifiChange) *wifiChange = WifiChange::None;
    const auto state = store_.load();
    if (state.config.status != Status::Empty && state.config.status != Status::Ok) {
        return state.config.status;
    }
    if (state.config.revision != expected) return Status::Stale;
    if (expected == UINT64_MAX) return Status::ReadOnly;
    if (state.config.status == Status::Ok
        && (!alphaSchema(state.config.value.schema)
            || state.configHealth != storage::Health::Normal)) {
        return Status::ReadOnly;
    }
    if (draft.config.common.schema != storage::kAlphaConfigSchema) return Status::Invalid;
    const bool keepWifi = draft.wifiSecretAction == SecretAction::Keep;
    const bool keepBroker = draft.brokerSecretAction == SecretAction::Keep;
    const bool noWifi = draft.hasOperation && draft.wifiSecretAction == SecretAction::Clear
        && !draft.config.ssid[0] && !draft.config.wifiPassphrase[0];
    if (!noWifi && (keepWifi ? draft.config.wifiPassphrase[0] != '\0'
                             : draft.wifiSecretAction != SecretAction::Replace)) return Status::Invalid;
    const bool hasUser = draft.config.brokerUser[0] != '\0';
    const bool hasPassword = draft.config.brokerPassword[0] != '\0';
    if (draft.brokerSecretAction == SecretAction::Replace ? !hasUser || !hasPassword
        : (draft.brokerSecretAction != SecretAction::Keep && draft.brokerSecretAction != SecretAction::Clear)
            || hasUser || hasPassword) return Status::Invalid;
    config = draft.config;
    // The v1 wire field is accepted for older clients. A stale network form
    // must never commit a name, even if the network revision still matches.
    memset(config.nodeName, 0, sizeof(config.nodeName));
    if (state.config.status == Status::Ok) config.common = state.config.value;
    if (draft.hasProfiles && !draft.hasOperation) return Status::Invalid;
    if (draft.hasDestinations && !draft.hasProfiles) return Status::Invalid;
    if (draft.hasServicePreferences && !draft.hasDestinations) return Status::Invalid;
    if ((draft.hasCustomLogin || draft.hasCustomName) && !draft.hasDestinations) return Status::Invalid;
    if (draft.hasCustomName && config.destinations.customName[0])
        config.common.schema = storage::kNamedReceiverSchema;
    else if (draft.hasCustomLogin && config.common.schema < storage::kCustomLoginSchema
             && (config.destinations.customJwt || config.destinations.customAudience[0]))
        config.common.schema = storage::kCustomLoginSchema;
    else if (draft.hasServicePreferences && config.common.schema < storage::kServicePreferencesSchema)
        config.common.schema = storage::kServicePreferencesSchema;
    else if (draft.hasDestinations && config.common.schema < storage::kDestinationConfigSchema)
        config.common.schema = storage::kDestinationConfigSchema;
    else if (draft.hasProfiles && config.common.schema < storage::kProfileConfigSchema) config.common.schema = storage::kProfileConfigSchema;
    else if (draft.hasOperation && config.common.schema < storage::kOperatingConfigSchema)
        config.common.schema = storage::kOperatingConfigSchema;
    if (!expected && draft.hasOperation && !draft.hasProfiles && needsUtf8Ssid(config.ssid)) {
        config.common.schema = storage::kProfileConfigSchema;
        config.profiles = storage::defaultProfiles();
    }
    if (!expected && draft.hasDestinations && !draft.hasServicePreferences
        && config.common.schema >= storage::kServicePreferencesSchema) {
        const auto defaults = storage::defaultDestinations();
        memcpy(config.destinations.preferences, defaults.preferences, sizeof(config.destinations.preferences));
        storage::rememberDestinationSlots(config.destinations, config.operation);
    }
    const bool preserveOperation = !draft.hasOperation && config.common.schema >= storage::kOperatingConfigSchema;
    const bool preserveProfiles = expected && !draft.hasProfiles && config.common.schema >= storage::kProfileConfigSchema;
    const bool preserveDestinations = expected && !draft.hasDestinations && config.common.schema >= storage::kDestinationConfigSchema;
    for (unsigned i = 0; draft.hasProfiles && i < 2; ++i) {
        const auto& network = config.backupWifi[i];
        const auto action = draft.backupAction[i];
        if (action == SecretAction::Clear ? (network.ssid[0] || network.passphrase[0])
            : !network.ssid[0] || (action == SecretAction::Keep ? network.passphrase[0] != 0
            : action != SecretAction::Replace || !network.passphrase[0])) return Status::Invalid;
    }
    const bool keepBackups = draft.hasProfiles && (draft.backupAction[0] == SecretAction::Keep || draft.backupAction[1] == SecretAction::Keep);
    if (keepWifi || keepBroker || keepBackups || preserveOperation || preserveProfiles || preserveDestinations || (expected && (wifiChange || draft.hasOperation))) {
        NetworkConfig previous{};
        const Status read = store_.readNetworkConfig(previous, expected);
        if (read != Status::Ok) {
            clear(&previous, sizeof(previous));
            return read == Status::Empty ? Status::Invalid : read;
        }
        if (draft.hasOperation && previous.operation.frontEnd != storage::RadioFrontEnd::Unselected
            && previous.operation.frontEnd != config.operation.frontEnd) {
            clear(&previous, sizeof(previous));
            return Status::Invalid;
        }
        if (preserveOperation) config.operation = previous.operation;
        if (preserveDestinations) config.destinations = previous.destinations;
        if (draft.hasDestinations && !draft.hasCustomName)
            memcpy(config.destinations.customName, previous.destinations.customName, sizeof(config.destinations.customName));
        if (draft.hasDestinations && !draft.hasCustomLogin) {
            config.destinations.customJwt = previous.destinations.customJwt;
            memcpy(config.destinations.customAudience, previous.destinations.customAudience, sizeof(config.destinations.customAudience));
        }
        if (draft.hasDestinations && !draft.hasServicePreferences && config.common.schema >= storage::kServicePreferencesSchema) {
            memcpy(config.destinations.preferences, previous.destinations.preferences, sizeof(config.destinations.preferences));
            config.destinations.canadaBackup = previous.destinations.canadaBackup;
            storage::rememberDestinationSlots(config.destinations, config.operation, &previous.destinations);
        }
        if (preserveProfiles) {
            config.profiles = previous.profiles;
            memcpy(config.backupWifi, previous.backupWifi, sizeof(config.backupWifi));
        }
        bool wifiMatches = !keepWifi || keepPassphrase(config.wifiPassphrase, config.ssid, previous);
        for (unsigned i = 0; draft.hasProfiles && wifiMatches && i < 2; ++i) {
            auto& target = config.backupWifi[i];
            if (draft.backupAction[i] == SecretAction::Keep)
                wifiMatches = keepPassphrase(target.passphrase, target.ssid, previous);
        }
        const bool sameBroker = config.brokerPort == previous.brokerPort
            && strncmp(config.brokerHost, previous.brokerHost, sizeof(config.brokerHost)) == 0
            && (!previous.brokerUser[0] || !draft.hasOperation || (config.operation.customTransport == previous.operation.customTransport
                && (config.operation.customTransport != storage::BrokerTransport::Wss || !draft.hasDestinations
                    || !strncmp(config.destinations.customPath, previous.destinations.customPath, sizeof(config.destinations.customPath)))));
        if (!wifiMatches || (keepBroker && !sameBroker)) {
            clear(&previous, sizeof(previous));
            return Status::Invalid;
        }
        if (wifiChange) {
            const bool primary = strncmp(config.ssid, previous.ssid, sizeof(config.ssid))
                || strncmp(config.wifiPassphrase, previous.wifiPassphrase, sizeof(config.wifiPassphrase));
            if (primary) *wifiChange = WifiChange::Primary;
            for (size_t i = 0; !primary && i < 2; ++i) {
                const auto& a = config.backupWifi[i];
                const auto& b = previous.backupWifi[i];
                if (strncmp(a.ssid, b.ssid, sizeof(a.ssid)) || strncmp(a.passphrase, b.passphrase, sizeof(a.passphrase))) {
                    *wifiChange = WifiChange::Backup;
                    break;
                }
            }
        }
        if (keepBroker) {
            memcpy(config.brokerUser, previous.brokerUser, sizeof(config.brokerUser));
            memcpy(config.brokerPassword, previous.brokerPassword, sizeof(config.brokerPassword));
        }
        clear(&previous, sizeof(previous));
    }
    if (!storage::validNetworkConfig(config)) return Status::Invalid;
    // Old configurations remain readable. The public service has its own RX-only preset.
    if (config.common.schema >= storage::kOperatingConfigSchema && config.common.schema < storage::kDestinationConfigSchema
        && config.operation.customEnabled
        && !strcasecmp(config.brokerHost, "mqtt.meshcoretel.ru")) return Status::Invalid;
    return Status::Ok;
}

Status SettingsOwner::validate(const SettingsDraft& draft, uint64_t expected) const {
    NetworkConfig config{};
    const Status checked = prepare(draft, expected, config);
    clear(&config, sizeof(config));
    return checked;
}

Status SettingsOwner::apply(const SettingsDraft& draft, uint64_t expected) {
    NetworkConfig config{};
    Status result = prepare(draft, expected, config);
    if (result == Status::Ok) result = store_.applyNetworkConfig(config, expected);
    clear(&config, sizeof(config));
    return result;
}

// Serialize the same field as the owner's checkbox. No network draft or
// cached WebUI value may replace newer credentials, name, TX or destinations.
Status SettingsOwner::setRepeat(uint64_t expected, bool requested, bool& changed) {
    changed = false;
    if (!expected || expected == UINT64_MAX) return Status::Stale;
    NetworkConfig config{};
    Status status = store_.readNetworkConfig(config, expected);
    if (status == Status::Ok && !alphaSchema(config.common.schema)) status = Status::ReadOnly;
    if (status == Status::Ok && config.repeater != requested) {
        config.repeater = requested;
        status = store_.applyNetworkConfig(config, expected);
        if (status == Status::Ok) {
            changed = true;
            clear(&config, sizeof(config));
            if (store_.readNetworkConfig(config, expected + 1) != Status::Ok ||
                config.repeater != requested) status = Status::IoError;
        }
    }
    clear(&config, sizeof(config));
    return status;
}

Status SettingsOwner::recoverWifi(const WifiRecoveryDraft& draft, uint64_t expected) {
    if (expected == 0) return Status::Invalid;
    if (expected == UINT64_MAX) return Status::ReadOnly;
    NetworkConfig config{};
    Status result = store_.readNetworkConfig(config, expected);
    if (result == Status::Ok) {
        if (!alphaSchema(config.common.schema)) result = Status::ReadOnly;
        else {
            // Recovery may promote an already saved backup. Compact the remaining
            // list so a USB recovery can never create a duplicate SSID.
            for (unsigned i = 0; i < 2; ++i) if (!strncmp(config.backupWifi[i].ssid, draft.ssid, sizeof(draft.ssid))) {
                if (i == 0) config.backupWifi[0] = config.backupWifi[1];
                clear(&config.backupWifi[1], sizeof(config.backupWifi[1]));
                break;
            }
            if (needsUtf8Ssid(draft.ssid) && config.common.schema < storage::kProfileConfigSchema) config.common.schema = storage::kProfileConfigSchema;
            memcpy(config.ssid, draft.ssid, sizeof(config.ssid));
            memcpy(config.wifiPassphrase, draft.wifiPassphrase, sizeof(config.wifiPassphrase));
            memset(config.nodeName, 0, sizeof(config.nodeName));
        result = store_.applyNetworkConfig(config, expected);
        }
    }
    clear(&config, sizeof(config));
    return result;
}

EditGate::~EditGate() { lock(); }

bool EditGate::unlock(const char* tokenHex, size_t length, uint64_t nowMs) {
    uint8_t token[32]{};
    const bool valid = decodeToken(tokenHex, length, token);
    if (valid) {
        memcpy(token_, token, sizeof(token_));
        openedAt_ = nowMs;
        enabled_ = true;
    }
    clear(token, sizeof(token));
    return valid;
}

void EditGate::lock() {
    enabled_ = false;
    clear(token_, sizeof(token_));
}

bool EditGate::authorizes(const char* authorization, size_t length, uint64_t nowMs) const {
    constexpr size_t prefix = sizeof(kBearer) - 1;
    if (!enabled_ || nowMs < openedAt_ || nowMs - openedAt_ >= kEditWindowMs
        || !authorization || length != prefix + kHexLength
        || memcmp(authorization, kBearer, prefix) != 0) {
        return false;
    }
    uint8_t supplied[32]{};
    const bool valid = decodeToken(authorization + prefix, kHexLength, supplied);
    uint8_t difference = 0;
    for (size_t i = 0; i < sizeof(token_); ++i) {
        difference |= supplied[i] ^ token_[i];
    }
    clear(supplied, sizeof(supplied));
    return valid && difference == 0;
}

} // namespace alpha
} // namespace nodus
