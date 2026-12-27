#pragma once

#include "oled_navigation.h"

class DisplayDriver;

namespace nodus {
namespace alpha {

enum class OledSendState : uint8_t { Unknown, Idle, Pending, InFlight };
enum class OledStorageState : uint8_t { Unknown, Ready, Unconfigured, Recovery, Unavailable };

struct OledSnapshot {
    bool radioKnown{}, radioActive{}, repeater{}, txArmed{}, profileKnown{};
    bool wifiKnown{}, mqttKnown{}, rxErrorsKnown{};
    bool rssiKnown{}, snrKnown{}, queuesKnown{}, webReady{};
    uint64_t rx{}, tx{}, uptimeMs{};
    uint32_t rxErrors{}, ipv4{};
    uint32_t queuedRaw{}, queuedPackets{};
    float bandwidthKhz{}, frequencyMhz{};
    float rssiDbm{}, snrDb{};
    uint8_t sf{}, cr{};
    uint8_t pathHashBytes{};  // Own advert path hash width in bytes, 0 if unknown.
    char name[32]{};
    const char* version{};
    const char* resetLabel{};
    const char* wifi{};
    const char* mqtt{};
    bool brokerConnected{};
    char clockTime[6]{}, clockDate[11]{};
    OledSendState sendState{};
    OledStorageState storage{};
};

enum class OledSleepDisplay { None, Stopping, Blocked };

void renderOled(DisplayDriver& display, const OledNavigation& navigation,
                const OledSnapshot& snapshot, uint32_t now, OledSleepDisplay sleep);

} // namespace alpha
} // namespace nodus
