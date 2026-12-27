#pragma once

#include <stdint.h>

namespace nodus {
namespace alpha {

enum class OledPage : uint8_t { Classic, Clock, Overview, Radio, Network, Device, Power };

struct OledActions {
    bool wake;
    bool blank;
    bool redraw;
    bool requestSleep;
    bool contrastChanged;
    bool saveContrast;
};

class OledNavigation {
public:
    static constexpr uint32_t kPowerHoldMs = 5000;

    void begin(uint32_t now, bool enabled, bool pressed, bool alwaysOn = false);
    OledActions update(uint32_t now, bool pressed);
    void configure(bool homeClock, bool alwaysOn, uint8_t contrast, uint16_t idleSeconds = 20);
    bool pinned() const { return pinned_; }
    bool clockPinVisible(uint32_t now) const;
    uint8_t contrast() const { return contrast_; }
    bool showingContrast(uint32_t now) const { return pinned_ && contrastTouched_ && now - contrastAt_ < 1800; }
    OledPage page() const { return page_; }
    bool isOn() const { return on_; }
    bool holdingPower() const;
    bool showingPowerCountdown() const { return powerPromptVisible_ && !powerArmed_; }
    uint32_t holdRemainingMs(uint32_t now) const;
    bool sleepConfirmed() const { return powerArmed_; }

private:
    OledPage page_ = OledPage::Classic;
    uint32_t activityAt_ = 0;
    uint32_t idleMs_ = 20000;
    uint32_t inputChangedAt_ = 0;
    uint32_t pressedAt_ = 0;
    uint32_t redrawnAt_ = 0;
    bool enabled_ = false;
    bool on_ = false;
    bool alwaysOn_ = false;
    bool redrawn_ = false;
    bool rawPressed_ = false;
    bool stablePressed_ = false;
    bool ignoreBootHold_ = false;
    bool pressedWhileOn_ = false;
    bool powerPromptVisible_ = false;
    bool powerArmed_ = false;
    bool pinned_ = false, contrastTouched_ = false, homeClock_ = false;
    bool powerPressEligible_ = false;
    bool lastPinVisible_ = false;
    uint8_t contrast_ = 1;
    uint32_t pageAt_ = 0, contrastAt_ = 0;
};

} // namespace alpha
} // namespace nodus
