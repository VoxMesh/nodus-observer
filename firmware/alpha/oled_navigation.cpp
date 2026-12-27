#include "oled_navigation.h"

namespace nodus {
namespace alpha {
namespace {

constexpr uint32_t kDebounceMs = 30;
constexpr uint32_t kShortPressMs = 700;
constexpr uint32_t kClockHoldMs = 2000;
constexpr uint32_t kPinBlinkMs = 250;
constexpr uint32_t kPowerPromptMs = 1000;
constexpr uint32_t kRefreshMs = 1000;
constexpr uint32_t kPowerRefreshMs = 250;

} // namespace

void OledNavigation::begin(uint32_t now, bool enabled, bool pressed, bool alwaysOn) {
    page_ = OledPage::Classic;
    pageAt_ = now;
    lastPinVisible_ = false;
    pinned_ = contrastTouched_ = homeClock_ = powerPressEligible_ = false;
    contrast_ = 1;
    activityAt_ = inputChangedAt_ = pressedAt_ = redrawnAt_ = now;
    enabled_ = on_ = enabled;
    alwaysOn_ = alwaysOn;
    rawPressed_ = stablePressed_ = ignoreBootHold_ = pressed;
    redrawn_ = pressedWhileOn_ = powerPromptVisible_ = powerArmed_ = false;
}

void OledNavigation::configure(bool homeClock, bool alwaysOn, uint8_t contrast, uint16_t idleSeconds) {
    idleMs_ = uint32_t(idleSeconds ? idleSeconds : 20) * 1000;
    if (homeClock && !homeClock_ && page_ == OledPage::Classic) page_ = OledPage::Clock;
    homeClock_ = homeClock;
    alwaysOn_ = alwaysOn;
    if (!pinned_) contrast_ = contrast & 3;
    redrawn_ = false;
}

bool OledNavigation::clockPinVisible(uint32_t now) const {
    if (!on_ || page_ != OledPage::Clock) return false;
    if (!stablePressed_ || !pressedWhileOn_ || ignoreBootHold_) return pinned_;
    const uint32_t held = (rawPressed_ ? now : inputChangedAt_) - pressedAt_;
    if (held <= kShortPressMs) return pinned_;
    if (held >= kClockHoldMs) return !pinned_;  // Preview the state committed on release.
    const bool alternate = ((held - kShortPressMs - 1) / kPinBlinkMs) % 2 == 0;
    return alternate ? !pinned_ : pinned_;
}

bool OledNavigation::holdingPower() const {
    return on_ && stablePressed_ && pressedWhileOn_ && page_ == OledPage::Power && powerPressEligible_;
}

uint32_t OledNavigation::holdRemainingMs(uint32_t now) const {
    if (!holdingPower()) return 0;
    const uint32_t held = (rawPressed_ ? now : inputChangedAt_) - pressedAt_;
    return held < kPowerHoldMs ? kPowerHoldMs - held : 0;
}

OledActions OledNavigation::update(uint32_t now, bool pressed) {
    OledActions actions{};
    if (!enabled_) return actions;

    if (pressed != rawPressed_) {
        rawPressed_ = pressed;
        inputChangedAt_ = now;
    }
    if (rawPressed_ != stablePressed_ && now - inputChangedAt_ >= kDebounceMs) {
        stablePressed_ = rawPressed_;
        if (stablePressed_) {
            pressedWhileOn_ = on_;
            powerPressEligible_ = inputChangedAt_ - pageAt_ >= 1000;
            pressedAt_ = activityAt_ = now;
        } else if (ignoreBootHold_) {
            ignoreBootHold_ = false;
        } else {
            // Use the start of the stable release. Its debounce delay cannot authorize sleep.
            const uint32_t held = inputChangedAt_ - pressedAt_;
            const bool fromPower = pressedWhileOn_ && page_ == OledPage::Power;
            if (pressedWhileOn_ && page_ == OledPage::Clock && held >= kClockHoldMs) {
                pinned_ = !pinned_;
                actions.saveContrast = !pinned_ && contrastTouched_;
                contrastTouched_ = false;
                actions.redraw = true;
            } else if (fromPower && powerPressEligible_ && held >= kPowerHoldMs) {
                actions.requestSleep = true;
            } else if (held <= kShortPressMs) {
                if (pressedWhileOn_ && pinned_) {
                    contrast_ = (contrast_ + 1) % 4;
                    contrastAt_ = now;
                    contrastTouched_ = actions.contrastChanged = true;
                } else if (pressedWhileOn_) {
                    pageAt_ = now;
                    page_ = page_ == OledPage::Power ? OledPage::Classic
                        : static_cast<OledPage>(static_cast<uint8_t>(page_) + 1);
                } else {
                    on_ = true;
                    actions.wake = true;
                }
                actions.redraw = true;
            }
            actions.redraw = actions.redraw || actions.requestSleep || powerPromptVisible_ || powerArmed_;
            powerPromptVisible_ = powerArmed_ = false;
            activityAt_ = now;
        }
    }

    if (!on_) return actions;
    if (!alwaysOn_ && !pinned_ && (!stablePressed_ || ignoreBootHold_) && now - activityAt_ >= idleMs_) {
        on_ = false;
        actions.blank = true;
        return actions;
    }
    if (holdingPower() && rawPressed_ && !powerArmed_) {
        const uint32_t held = now - pressedAt_;
        if (held >= kPowerHoldMs) {
            powerArmed_ = true;
            actions.redraw = true;
        } else if (!powerPromptVisible_ && held >= kPowerPromptMs) {
            powerPromptVisible_ = true;
            actions.redraw = true;
        }
    }
    const bool pinVisible = clockPinVisible(now);
    if (pinVisible != lastPinVisible_) {
        lastPinVisible_ = pinVisible;
        actions.redraw = true;
    }
    const uint32_t refresh = showingPowerCountdown() ? kPowerRefreshMs : kRefreshMs;
    if (!redrawn_ || (page_ != OledPage::Classic && now - redrawnAt_ >= refresh)) actions.redraw = true;
    if (actions.redraw) {
        redrawnAt_ = now;
        redrawn_ = true;
    }
    return actions;
}

} // namespace alpha
} // namespace nodus
