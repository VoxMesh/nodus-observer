#pragma once

#include "../storage/storage.h"

class NodePrefs;

namespace nodus {
namespace alpha {

struct PublicSettings {
    uint64_t revision;
    char nodeName[32];
    bool repeater;
    char ssid[33];
    char brokerHost[128];
    uint16_t brokerPort;
    char region[4];
    bool wifiSecretConfigured;
    bool brokerAuthConfigured;
    storage::OperatingConfig operation;
    storage::ProfileSettings profiles;
    storage::DestinationSettings destinations;
    char backupSsid[2][33];
};

enum class SecretAction : uint8_t { Keep, Replace, Clear };

struct SettingsDraft {
    storage::NetworkConfig config;
    SecretAction wifiSecretAction;
    SecretAction brokerSecretAction;
    bool hasOperation;
    bool hasProfiles;
    bool hasDestinations;
    bool hasServicePreferences;
    bool hasCustomLogin;
    bool hasCustomName;
    SecretAction backupAction[2];
    char writeId[33];
};

struct WifiRecoveryDraft {
    char expectedBootId[17];
    char writeId[33];
    char ssid[33];
    char wifiPassphrase[64];
};

enum class WifiChange { None, Primary, Backup };

// Access all settings through the storage owner. The wire-facing view omits
// passwords and the broker username even for an authenticated reader.
class SettingsOwner {
public:
    explicit SettingsOwner(storage::Storage& store) : store_(store) {}
    storage::Status read(PublicSettings& out) const;
    bool migrateName(NodePrefs& active, bool (*adopt)(NodePrefs&,const char*)) const;
    storage::Status validate(const SettingsDraft& draft, uint64_t expected) const;
    storage::Status apply(const SettingsDraft& draft, uint64_t expected);
    storage::Status setRepeat(uint64_t expected, bool requested, bool& changed);
    storage::Status recoverWifi(const WifiRecoveryDraft& draft, uint64_t expected);

    storage::Status prepare(const SettingsDraft& draft, uint64_t expected,
                            storage::NetworkConfig& config, WifiChange* wifiChange = nullptr) const;

private:
    storage::Storage& store_;
};

// A 256-bit token is installed explicitly over the physical USB console.
// An HTTPS handler also checks the request Host and Origin before using this gate.
class EditGate {
public:
    ~EditGate();
    bool unlock(const char* tokenHex, size_t length, uint64_t nowMs);
    void lock();
    bool authorizes(const char* authorization, size_t length, uint64_t nowMs) const;

    EditGate() = default;
    EditGate(const EditGate&) = delete;
    EditGate& operator=(const EditGate&) = delete;

private:
    uint8_t token_[32]{};
    uint64_t openedAt_ = 0;
    bool enabled_ = false;
};

} // namespace alpha
} // namespace nodus
