#pragma once

#include "../storage/storage.h"
#include <string.h>
#include "ota_cli.h"

namespace fs { class FS; }

namespace nodus {
namespace alpha {

enum class MeshAction : uint8_t {
    Regions, Add, Flood, Home, Default, Remove, Location, SetLocation, HideLocation,
    Terminal, RunCommand, Radio, SetRadio, ScheduleRestart, PerformRestart, UsbName
};

struct MeshRadio {
    uint32_t frequencyHz, bandwidthHz;
    uint16_t advertMinutes, floodHours;
    uint8_t sf, cr, pathBytes;
    int8_t powerDbm;
};

struct MeshRequest {
    MeshAction action;
    uint64_t expectedRevision;
    char expectedBootId[17];
    char requestId[17];
    union {
        char name[31];
        char command[160];
        MeshRadio radio;
    };
    uint16_t id, parent;
    bool flood;
    int32_t latitudeE6, longitudeE6;
};

inline bool nameWrite(const char* line) {
    return strncmp(line, "set name ", 9) == 0;
}

inline bool meshPublicRead(MeshAction action) {
    return action == MeshAction::Regions || action == MeshAction::Radio || action == MeshAction::Terminal;
}

inline bool terminalRead(const char* line) {
    char trimmed[160];
    line = ota::commandText(line, trimmed);
    static const char* const commands[] = {"ver", "board", "clock", "get name", "get radio", "get tx",
        "get radio.rxgain", "get repeat", "get advert.interval", "get flood.advert.interval", "get path.hash.mode", "gps diag",
        "update status", "update list", "get ota.state", "get update.channel", "get update.policy", "get update.interval"};
    for (const char* command : commands) if (!strcmp(line, command)) return true;
    return false;
}

inline bool meshPublicRead(const MeshRequest& request) {
    return meshPublicRead(request.action) ||
        (request.action == MeshAction::RunCommand && terminalRead(request.command));
}

inline bool locationAction(MeshAction action) {
    return action == MeshAction::Location || action == MeshAction::SetLocation || action == MeshAction::HideLocation;
}

struct MeshRegion {
    uint16_t id, parent;
    bool flood;
    char name[31];
};

struct MeshView {
    // Includes the native wildcard at index zero.
    char bootId[17];
    union {
        MeshRegion regions[33];
        char reply[384]; // Also fits the native exported advert as a hex URI.
        MeshRadio radio;
    };
    uint8_t count, locationPolicy;
    uint16_t home, defaultRegion;
    int32_t latitudeE6, longitudeE6;
    uint64_t revision;
};

bool recoverMeshFiles(fs::FS& fs);

} // namespace alpha
} // namespace nodus
