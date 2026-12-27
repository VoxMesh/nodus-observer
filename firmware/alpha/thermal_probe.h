#pragma once

#include <atomic>
#include <stdint.h>

namespace nodus {
namespace alpha {

enum class WifiPowerMode : uint8_t { Current, None, Min, Max };

struct WifiPowerDriver {
    int (*get)(WifiPowerMode&);
    int (*set)(WifiPowerMode);
};

struct WifiPowerObservation {
    bool known;
    bool applied;
    WifiPowerMode mode;
    int error;
};

class WifiPowerSave {
public:
    WifiPowerSave();
    explicit WifiPowerSave(WifiPowerDriver driver) : driver_(driver) {}

    // Both calls belong to the network task. freshIp indicates the current
    // association has obtained IPv4. Pass the station's connection counter.
    // Current observes the actual mode without writing it.
    void update(bool freshIp, uint32_t association, WifiPowerMode desired, uint64_t nowMs);
    WifiPowerObservation snapshot() const { return observation_; }

private:
    WifiPowerDriver driver_;
    bool associated_{};
    uint32_t association_{};
    uint64_t lastReadMs_{};
    WifiPowerMode desired_{};
    WifiPowerObservation observation_{};
};

using McuTemperatureDriver = int (*)(float&);

struct McuTemperatureObservation {
    bool known;
    int celsius;
    uint64_t sampledAtMs;
};

class McuTemperatureProbe {
public:
    McuTemperatureProbe();
    explicit McuTemperatureProbe(McuTemperatureDriver driver) : driver_(driver) {}

    // The network task samples. HTTPS reads a complete observation or an empty result.
    void sample(uint64_t nowMs);
    McuTemperatureObservation snapshot(uint64_t nowMs) const;

    static constexpr uint32_t intervalMs = 10000;

private:
    McuTemperatureDriver driver_;
    std::atomic<uint32_t> sequence_{0};
    std::atomic<uint32_t> recordedAtLow_{0};
    std::atomic<uint32_t> recordedAtHigh_{0};
    std::atomic<int32_t> celsius_{INT32_MIN};
};

} // namespace alpha
} // namespace nodus
