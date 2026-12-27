#pragma once

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "mesh_settings.h"

class Stream;
class NodePrefs;
namespace mesh { class LocalIdentity; }

namespace nodus {
namespace mqtt { struct RadioTelemetry; }
namespace alpha {

// One complete owner command including its terminator, and one status reply.
constexpr size_t kUsbCommandBufferBytes = 2048 + 32;
constexpr size_t kUsbStatusBufferBytes = 512;

// Setup loads the already-provisioned identity. A failed load keeps the
// mesh loop and transmit paths disabled, with the owner console available.
bool start(Stream& console, mesh::LocalIdentity& identity, bool fsMounted);
enum class TxRequest { None, Arm, Lock };
using TxGate = bool (*)(TxRequest request);
using DiscardQueuedForwards = void (*)();
struct RadioHardware {
    uint8_t frontEnd; // RadioFrontEnd value reported by the board driver.
    bool (*prepareTx)();
    void (*advertise)(bool flood);
    int noiseDbm;
    void (*readTelemetry)(mqtt::RadioTelemetry&);
    void (*notifyOta)();
};
using MeshAccess = storage::Status (*)(const MeshRequest&, MeshView&);
void pollRadio(NodePrefs& prefs, bool radioRunning, TxGate txGate, DiscardQueuedForwards discardForwards,
               const RadioHardware& hardware = {}, MeshAccess meshAccess = nullptr);

// Current USB-authorized UTC, advanced by monotonic uptime.
bool verifiedUtcNow(time_t& out);
float cachedMcuTemperature();
const char* firmwareVersion();

#if NODUS_ALPHA_OLED
struct OledSnapshot;
enum class OledSleepState { Idle, Requested, Ready, Blocked };
void readOledSnapshot(OledSnapshot& out);
uint32_t oledPreferences();
void recordOledProbe(uint8_t i2cResult);
void recordOledPower(bool on);
void recordFirstOledFrame();
bool hasOledFrame();
void storeOledContrast(uint8_t previous, uint8_t step);
void requestOledSleep();
void expireOledSleep();
OledSleepState oledSleepState();
#endif

} // namespace alpha
} // namespace nodus
