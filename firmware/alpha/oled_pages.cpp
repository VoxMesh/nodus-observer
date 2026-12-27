#include "oled_pages.h"
#include "oled_splash.h"

#include <helpers/ui/DisplayDriver.h>

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace nodus {
namespace alpha {
namespace {

constexpr int kColumns = 21;
constexpr int kLeft = 1;
constexpr int kRowY[] = {2, 15, 27, 39, 51};
constexpr char kUnavailable[] = "-";
static_assert(kLeft + 6 * kColumns <= display_assets::kObserverSplashWidth,
              "OLED text fits the 6-pixel character advance");
static_assert(kRowY[4] + 8 <= display_assets::kObserverSplashHeight,
              "OLED text fits the 8-pixel character height");

template <size_t N>
void printable(char (&out)[N], const char* text, size_t available) {
    size_t used = 0;
    size_t read = 0;
    while (text && read < available && text[read] && used < N - 1) {
        const auto byte = static_cast<uint8_t>(text[read++]);
        out[used++] = byte >= ' ' && byte <= '~' ? static_cast<char>(byte) : '?';
        if (byte >= 0xc0) {
            while (read < available && (static_cast<uint8_t>(text[read]) & 0xc0) == 0x80) ++read;
        }
    }
    if (used == N - 1 && read < available && text[read]) out[used - 1] = '~';
    out[used] = '\0';
}

const char* knownText(const char* text) {
    return text[0] ? text : kUnavailable;
}

void line(DisplayDriver& display, int row, const char* format, ...)
    __attribute__((format(printf, 3, 4)));

void line(DisplayDriver& display, int row, const char* format, ...) {
    char text[kColumns + 1]{};
    va_list args;
    va_start(args, format);
    const int length = vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    if (length < 0) return;
    display.setCursor(kLeft, kRowY[row]);
    display.print(text);
}

void title(DisplayDriver& display, const char* label) {
    line(display, 0, "%s", label);
    display.fillRect(kLeft, 12, 6 * kColumns, 1);
}

void networkState(DisplayDriver& display, int row, const char* network, bool known,
                  const char* state) {
    char text[16];
    printable(text, known ? state : nullptr, sizeof(text));
    line(display, row, "%s %s", network, knownText(text));
}

void counterText(char (&out)[7], uint64_t count, bool known) {
    if (!known) {
        snprintf(out, sizeof(out), "%s", kUnavailable);
    } else if (count < 1000000) {
        snprintf(out, sizeof(out), "%" PRIu64, count);
    } else {
        constexpr char suffix[] = " kMGTPE";
        size_t scale = 0;
        unsigned digit = 0;
        while (count >= 1000) {
            digit = static_cast<unsigned>(count % 1000 / 100);
            count /= 1000;
            ++scale;
        }
        snprintf(out, sizeof(out), "%u.%u%c", static_cast<unsigned>(count), digit, suffix[scale]);
    }
}

const char* onOff(bool known, bool on) {
    return known ? (on ? "ON" : "OFF") : kUnavailable;
}

void packetCounters(DisplayDriver& display, int row, const OledSnapshot& snapshot) {
    char rx[7], tx[7];
    counterText(rx, snapshot.rx, snapshot.radioKnown);
    counterText(tx, snapshot.tx, snapshot.radioKnown);
    line(display, row, "RX %s  TX %s", rx, tx);
}

void uptime(DisplayDriver& display, int row, uint64_t uptimeMs) {
    const uint64_t totalMinutes = uptimeMs / 60000;
    const uint64_t days = totalMinutes / 1440;
    const auto hours = static_cast<unsigned>(totalMinutes / 60 % 24);
    if (days) {
        line(display, row, "Up %" PRIu64 "d %02uh", days, hours);
    } else {
        line(display, row, "Up %02uh %02um", hours, static_cast<unsigned>(totalMinutes % 60));
    }
}

void overview(DisplayDriver& display, const OledSnapshot& snapshot) {
    title(display, "NODUS OBSERVER");
    char name[17];
    printable(name, snapshot.name, sizeof(snapshot.name));
    line(display, 1, "Node %s", knownText(name));
    line(display, 2, "Repeater %s", onOff(snapshot.radioKnown, snapshot.repeater));
    packetCounters(display, 3, snapshot);
    uptime(display, 4, snapshot.uptimeMs);
}

void radio(DisplayDriver& display, const OledSnapshot& snapshot) {
    const char* state = "RADIO -";
    if (snapshot.radioKnown && !snapshot.radioActive) state = "RADIO OFF";
    if (snapshot.radioKnown && snapshot.radioActive) state = snapshot.profileKnown ? "RADIO ON" : "RADIO CHECK";
    constexpr const char* hashModes[] = {"-", "1B", "2B", "3B"};
    const char* hash = snapshot.pathHashBytes <= 3 ? hashModes[snapshot.pathHashBytes] : kUnavailable;
    char heading[kColumns + 1];
    snprintf(heading, sizeof(heading), "%s HASH: %s", state, hash);
    title(display, heading);
    if (snapshot.profileKnown && snapshot.frequencyMhz > 0 && snapshot.frequencyMhz < 10000) {
        line(display, 1, "Freq %.3f MHz", static_cast<double>(snapshot.frequencyMhz));
    } else {
        line(display, 1, "Freq -");
    }
    if (snapshot.profileKnown && snapshot.bandwidthKhz > 0 && snapshot.bandwidthKhz < 10000) {
        line(display, 2, "BW%.1fk SF%u CR4/%u", static_cast<double>(snapshot.bandwidthKhz),
             static_cast<unsigned>(snapshot.sf), static_cast<unsigned>(snapshot.cr));
    } else {
        line(display, 2, "BW - SF - CR -");
    }
    char rssi[6] = "-", snr[7] = "-";
    if (snapshot.rssiKnown && snapshot.rssiDbm > -999 && snapshot.rssiDbm < 999) {
        snprintf(rssi, sizeof(rssi), "%.0f", static_cast<double>(snapshot.rssiDbm));
    }
    if (snapshot.snrKnown && snapshot.snrDb > -99.9f && snapshot.snrDb < 99.9f) {
        snprintf(snr, sizeof(snr), "%+.1f", static_cast<double>(snapshot.snrDb));
    }
    line(display, 3, "RSSI %s SNR %s", rssi, snr);
    char errors[7];
    counterText(errors, snapshot.rxErrors, snapshot.rxErrorsKnown);
    line(display, 4, "RX errors %s", errors);
}

const char* sendLabel(OledSendState state) {
    switch (state) {
        case OledSendState::Idle: return "idle";
        case OledSendState::Pending: return "queue";
        case OledSendState::InFlight: return "send";
        default: return kUnavailable;
    }
}

void network(DisplayDriver& display, const OledSnapshot& snapshot) {
    title(display, "NETWORK");
    networkState(display, 1, "WiFi", snapshot.wifiKnown, snapshot.wifi);
    const uint32_t ip = snapshot.ipv4;
    if (snapshot.wifiKnown && snapshot.webReady && ip) {
        line(display, 2, "Web %u.%u.%u.%u", static_cast<unsigned>(ip & 0xff),
             static_cast<unsigned>((ip >> 8) & 0xff), static_cast<unsigned>((ip >> 16) & 0xff),
             static_cast<unsigned>(ip >> 24));
    } else {
        line(display, 2, "Web -");
    }
    networkState(display, 3, "MQTT", snapshot.mqttKnown, snapshot.mqtt);
    char raw[7], packets[7];
    counterText(raw, snapshot.queuedRaw, snapshot.queuesKnown);
    counterText(packets, snapshot.queuedPackets, snapshot.queuesKnown);
    line(display, 4, "Q %s/%s %s", raw, packets, sendLabel(snapshot.sendState));
}

const char* storageLabel(OledStorageState state) {
    switch (state) {
        case OledStorageState::Ready: return "ready";
        case OledStorageState::Unconfigured: return "unconfigured";
        case OledStorageState::Recovery: return "recovery";
        case OledStorageState::Unavailable: return "unavailable";
        default: return kUnavailable;
    }
}

void device(DisplayDriver& display, const OledSnapshot& snapshot) {
    title(display, "DEVICE");
    constexpr char meshMetadata[] = "+mc.";
    const char* version = snapshot.version ? snapshot.version : "";
    const char* metadata = strchr(version, '+');
    const char* meshVersion = metadata && strncmp(metadata, meshMetadata, sizeof(meshMetadata) - 1) == 0
        ? metadata + sizeof(meshMetadata) - 1 : "";
    char nodus[kColumns - sizeof("Nodus ") + 2], mesh[kColumns - sizeof("MeshCore ") + 2];
    printable(nodus, version, metadata ? static_cast<size_t>(metadata - version) : strlen(version));
    printable(mesh, meshVersion, strlen(meshVersion));
    line(display, 1, "Nodus %s", knownText(nodus));
    line(display, 2, "MeshCore %s", knownText(mesh));
    line(display, 3, "Storage %s", storageLabel(snapshot.storage));
    line(display, 4, "Reset: %s", snapshot.resetLabel ? snapshot.resetLabel : "Unknown");
}

// MSB-first 12 × 12 glyphs for the native monochrome framebuffer.
constexpr uint8_t kClockPin[] = {
    0x1f, 0x80, 0x3f, 0xc0, 0x30, 0xc0, 0x30, 0xc0,
    0x30, 0xc0, 0x7f, 0xe0, 0x7f, 0xe0, 0x79, 0xe0,
    0x79, 0xe0, 0x7f, 0xe0, 0x7f, 0xe0, 0x00, 0x00
};
constexpr uint8_t kCheck[] = {
    0x00, 0x00, 0x00, 0x30, 0x00, 0x70, 0x00, 0xe0,
    0x01, 0xc0, 0x63, 0x80, 0xf7, 0x00, 0x7e, 0x00,
    0x3c, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00
};
constexpr uint8_t kDisabled[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x7f, 0xe0, 0x7f, 0xe0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
constexpr uint8_t kUnknown[] = {
    0x1f, 0x80, 0x3f, 0xc0, 0x70, 0xe0, 0x00, 0xe0,
    0x01, 0xc0, 0x07, 0x80, 0x0e, 0x00, 0x0c, 0x00,
    0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00, 0x00, 0x00
};

const uint8_t* statusMark(bool known, bool enabled) {
    if (!known) return kUnknown;
    return enabled ? kCheck : kDisabled;
}

void clockPage(DisplayDriver& display, const OledNavigation& navigation, const OledSnapshot& snapshot, uint32_t now) {
    if (navigation.clockPinVisible(now)) display.drawXbm(1, 1, kClockPin, 12, 12);
    const char* date = snapshot.clockDate[0] ? snapshot.clockDate : "WAIT TIME";
    display.setCursor(34, 1);
    if (navigation.showingContrast(now)) {
        char top[16];
        snprintf(top, sizeof(top), "%-10.10s  %u/4", date, unsigned(navigation.contrast()) + 1);
        display.print(top);
    } else display.print(date);
    display.setTextSize(3);
    display.setCursor(19, 17);
    display.print(snapshot.clockTime[0] ? snapshot.clockTime : "--:--");
    display.setTextSize(1);
    display.setCursor(0, 51);
    display.print("WiFi  MQTT  RX   TX");
    display.drawXbm(24, 49, statusMark(snapshot.wifiKnown, snapshot.ipv4 != 0), 12, 12);
    display.drawXbm(60, 49, statusMark(snapshot.mqttKnown, snapshot.brokerConnected), 12, 12);
    display.drawXbm(86, 49, statusMark(snapshot.radioKnown, snapshot.radioActive), 12, 12);
    display.drawXbm(116, 49, statusMark(snapshot.radioKnown, snapshot.radioActive && snapshot.txArmed), 12, 12);
}

void power(DisplayDriver& display, const OledNavigation& navigation, uint32_t now, OledSleepDisplay sleep) {
    static constexpr uint8_t powerSymbol[] = {0x10, 0x10, 0x54, 0x92, 0x82, 0x82, 0x44, 0x38};
    title(display, "SHUTDOWN");
    display.drawXbm(118, kRowY[0], powerSymbol, 8, 8);
    if (sleep == OledSleepDisplay::Stopping) {
        line(display, 1, "Shutting down");
    } else if (sleep == OledSleepDisplay::Blocked) {
        line(display, 1, "Shutdown blocked");
    } else if (navigation.sleepConfirmed()) {
        line(display, 1, "Release to shut down");
        line(display, 2, "Radio and Wi-Fi stop");
    } else if (navigation.showingPowerCountdown()) {
        const uint32_t tenths = (navigation.holdRemainingMs(now) + 99) / 100;
        line(display, 1, "Hold USER %" PRIu32 ".%" PRIu32 "s", tenths / 10, tenths % 10);
        line(display, 2, "Radio and Wi-Fi stop");
    } else {
        line(display, 1, "Radio and Wi-Fi stop");
        line(display, 2, "Hold USER %" PRIu32 " sec", OledNavigation::kPowerHoldMs / 1000);
        line(display, 3, "Release to confirm");
    }
    line(display, 4, "Restart: press RST");
}

} // namespace

void renderOled(DisplayDriver& display, const OledNavigation& navigation,
                const OledSnapshot& snapshot, uint32_t now, OledSleepDisplay sleep) {
    using namespace display_assets;
    if (!navigation.isOn() || display.width() != kObserverSplashWidth || display.height() != kObserverSplashHeight) {
        return;
    }

    display.startFrame(0);
    display.setColor(1);
    display.setTextSize(1);
    if (sleep != OledSleepDisplay::None) {
        power(display, navigation, now, sleep);
    } else {
        switch (navigation.page()) {
            case OledPage::Classic:
                display.drawXbm(0, 0, kObserverSplash, kObserverSplashWidth, kObserverSplashHeight);
                break;
            case OledPage::Overview: overview(display, snapshot); break;
            case OledPage::Radio: radio(display, snapshot); break;
            case OledPage::Network: network(display, snapshot); break;
            case OledPage::Device: device(display, snapshot); break;
            case OledPage::Power: power(display, navigation, now, sleep); break;
            case OledPage::Clock: clockPage(display, navigation, snapshot, now); break;
        }
    }
    display.endFrame();
}

} // namespace alpha
} // namespace nodus
