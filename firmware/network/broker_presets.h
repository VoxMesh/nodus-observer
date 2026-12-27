#pragma once

#include "../storage/storage.h"

namespace mesh { class LocalIdentity; }

namespace nodus {
namespace network {

struct MqttIdentityLogin;
enum class BrokerRoot : uint8_t { None, Gts, Isrg };
struct BrokerPreset {
    const char* host;
    const char* path;
    BrokerRoot root;
    uint32_t tokenLifetime;
    bool retainStatus;
    uint8_t events;
};

// Fixed receiver contracts. Custom endpoints use the owner-selected authentication mode.
inline const BrokerPreset* preset(storage::BrokerService service) {
    static constexpr BrokerPreset presets[] = {
        {"mqtt.meshcoretel.ru", nullptr, BrokerRoot::None, 0, true, 3},
        {nullptr, nullptr, BrokerRoot::None, 0, false, 7},
        {"mqtt-eu-v1.letsmesh.net", "/mqtt", BrokerRoot::Gts, 0, true, 7},
        {"mqtt-us-v1.letsmesh.net", "/mqtt", BrokerRoot::Gts, 0, true, 7},
        {"mqtt.meshcore-analyzer.eu", "/", BrokerRoot::Gts, 0, true, 7},
        {"mqtt1.meshcore.ca", "/mqtt", BrokerRoot::Isrg, 0, true, 3},
        {"mqtt2.meshcore.ca", "/mqtt", BrokerRoot::Isrg, 0, true, 3},
        {"mqtt.meshmapper.net", "/mqtt", BrokerRoot::Isrg, 0, true, 1},
        {"mqtt.waev.app", "/mqtt", BrokerRoot::Gts, 3300, false, 1},
    };
    static_assert(sizeof(presets) / sizeof(*presets) == static_cast<size_t>(storage::BrokerService::Waev) + 1, "Preset index");
    const auto i = static_cast<size_t>(service);
    return i < sizeof(presets) / sizeof(*presets) && presets[i].host ? &presets[i] : nullptr;
}
// Config 9 also used Analyzer implicitly for JWT, even if its legacy flag was clear.
inline bool analyzerFormat(storage::BrokerService service, const storage::OperatingConfig& op,
                           const storage::DestinationSettings& destinations) {
    return service != storage::BrokerService::Custom || op.customMeshFormat || destinations.customJwt;
}

inline uint8_t deliveryMask(size_t slot, const storage::NetworkConfig& config) {
    const auto& destinations = config.destinations;
    const auto service = destinations.service[slot];
    // Before schema 5 the sole TLS output had mandatory paired RAW/PACKET delivery, no format selector.
    if (config.common.schema < storage::kOperatingConfigSchema) return destinations.events[slot];
    const auto* fixed = preset(service);
    // Custom Analyzer sends the frame inside /packets. Never widen a RAW-only preference to RX.
    const uint8_t allowed = fixed ? fixed->events : analyzerFormat(service, config.operation, destinations) ? 3 : 7;
    return destinations.events[slot] & allowed;
}
const char* presetCa(BrokerRoot root);
bool issueIdentityLogin(const char* audience, uint32_t lifetime, const mesh::LocalIdentity& identity,
                        uint32_t utcSeconds, MqttIdentityLogin& login);
bool issuePresetLogin(storage::BrokerService service, const mesh::LocalIdentity& identity,
                      uint32_t utcSeconds, MqttIdentityLogin& login);

} // namespace network
} // namespace nodus
