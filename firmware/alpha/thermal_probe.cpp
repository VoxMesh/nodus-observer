#include "thermal_probe.h"

#include <cmath>

#ifdef ESP_PLATFORM
#include <esp_wifi.h>
#include <driver/temp_sensor.h>
#include <esp_efuse_rtc_calib.h>
#include <esp_private/sar_periph_ctrl.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <soc/sens_struct.h>

extern "C" portMUX_TYPE rtc_spinlock;
#endif

namespace nodus {
namespace alpha {
namespace {

#ifdef ESP_PLATFORM
int getWifiPowerMode(WifiPowerMode& mode) {
    wifi_ps_type_t actual;
    const esp_err_t error = esp_wifi_get_ps(&actual);
    if (error != ESP_OK) return error;
    switch (actual) {
    case WIFI_PS_NONE: mode = WifiPowerMode::None; return ESP_OK;
    case WIFI_PS_MIN_MODEM: mode = WifiPowerMode::Min; return ESP_OK;
    case WIFI_PS_MAX_MODEM: mode = WifiPowerMode::Max; return ESP_OK;
    }
    return ESP_ERR_INVALID_STATE;
}

int setWifiPowerMode(WifiPowerMode mode) {
    switch (mode) {
    case WifiPowerMode::Current: return ESP_ERR_INVALID_ARG;
    case WifiPowerMode::None: return esp_wifi_set_ps(WIFI_PS_NONE);
    case WifiPowerMode::Min: return esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    case WifiPowerMode::Max: return esp_wifi_set_ps(WIFI_PS_MAX_MODEM);
    }
    return ESP_ERR_INVALID_ARG;
}

// Nodus adapts ESP32-S3 TSENS conversion and factory trim from ESP-IDF 4.4.7,
// components/driver/esp32s3/rtc_tempsensor.c and esp_hw_support/port/esp32s3/sar_periph_ctrl.c.
// Copyright 2016–2023 Espressif Systems (Shanghai) CO LTD, Apache-2.0.
int readChipTemperature(float& celsius) {
    static const float trim = esp_efuse_rtc_calib_get_ver() == 1
        ? esp_efuse_rtc_calib_get_cal_temp(1) / 10.0f : 0.0f;
    if (!portTRY_ENTER_CRITICAL(&rtc_spinlock, 0)) return ESP_ERR_TIMEOUT;

    // The PHY also owns this converter. Keep its range and divider. Its power reference
    // counter uses the same recursive RTC spinlock. Drop the entire sample on contention.
    temp_sensor_config_t config{};
    const auto result = temp_sensor_get_config(&config);
    if (result != ESP_OK || config.dac_offset >= TSENS_DAC_MAX || SENS.sar_tctrl.tsens_dump_out) {
        portEXIT_CRITICAL(&rtc_spinlock);
        return ESP_ERR_INVALID_STATE;
    }
    const unsigned clockEnabled = SENS.sar_peri_clk_gate_conf.tsens_clk_en;
    temperature_sensor_power_acquire();
    SENS.sar_peri_clk_gate_conf.tsens_clk_en = 1;
    SENS.sar_tctrl.tsens_dump_out = 1;
    const int64_t deadline = esp_timer_get_time() + 500;
    while (!SENS.sar_tctrl.tsens_ready && esp_timer_get_time() < deadline) {}
    const bool ready = SENS.sar_tctrl.tsens_ready;
    const unsigned raw = SENS.sar_tctrl.tsens_out;
    SENS.sar_tctrl.tsens_dump_out = 0;
    SENS.sar_peri_clk_gate_conf.tsens_clk_en = clockEnabled;
    temperature_sensor_power_release();
    portEXIT_CRITICAL(&rtc_spinlock);

    if (!ready) return ESP_ERR_TIMEOUT;
    const auto& range = dac_offset[config.dac_offset];
    celsius = float(raw * TSENS_ADC_FACTOR - range.offset * TSENS_DAC_FACTOR - TSENS_SYS_OFFSET) - trim;
    return celsius >= range.range_min && celsius <= range.range_max ? ESP_OK : ESP_ERR_INVALID_STATE;
}

constexpr McuTemperatureDriver temperatureDriver = readChipTemperature;
constexpr WifiPowerDriver wifiDriver{getWifiPowerMode, setWifiPowerMode};
#else
constexpr WifiPowerDriver wifiDriver{};
constexpr McuTemperatureDriver temperatureDriver = nullptr;
#endif

constexpr uint32_t kTemperatureStaleMs = 2 * McuTemperatureProbe::intervalMs;
constexpr uint32_t kPowerReadIntervalMs = 1000;

} // namespace

WifiPowerSave::WifiPowerSave() : WifiPowerSave(wifiDriver) {}

void WifiPowerSave::update(bool freshIp, uint32_t association, WifiPowerMode desired, uint64_t nowMs) {
    if (!freshIp) {
        associated_ = false;
        observation_ = {};
        return;
    }
    const bool refresh = desired == WifiPowerMode::Current
        && (nowMs < lastReadMs_ || nowMs - lastReadMs_ >= kPowerReadIntervalMs);
    if (associated_ && association_ == association && desired_ == desired && !refresh) return;
    associated_ = true;
    association_ = association;
    desired_ = desired;
    lastReadMs_ = nowMs;
    observation_ = {};
    if (!driver_.get) return;

    WifiPowerMode actual{};
    const int readError = driver_.get(actual);
    if (readError != 0 || desired == WifiPowerMode::Current || actual == desired) {
        observation_ = {readError == 0, readError == 0, actual, readError};
        return;
    }
    if (!driver_.set) {
        observation_ = {true, false, actual, 0};
        return;
    }

    const int setError = driver_.set(desired);
    const int readbackError = driver_.get(actual);
    const bool known = readbackError == 0;
    observation_ = {known, known && setError == 0 && actual == desired, actual,
                    setError != 0 ? setError : readbackError};
}

McuTemperatureProbe::McuTemperatureProbe() : McuTemperatureProbe(temperatureDriver) {}

void McuTemperatureProbe::sample(uint64_t nowMs) {
    float measured = NAN;
    const int32_t celsius = driver_ && driver_(measured) == 0 && measured >= -40.0f && measured <= 125.0f
        ? static_cast<int32_t>(std::lround(measured)) : INT32_MIN;

    // The reader sees one complete publication or returns unknown without
    // waiting. Individual 32-bit atomics avoid a 64-bit target runtime lock.
    const uint32_t sequence = sequence_.load();
    sequence_.store(sequence + 1);
    recordedAtLow_.store(static_cast<uint32_t>(nowMs));
    recordedAtHigh_.store(static_cast<uint32_t>(nowMs >> 32));
    celsius_.store(celsius);
    sequence_.store(sequence + 2);
}

McuTemperatureObservation McuTemperatureProbe::snapshot(uint64_t nowMs) const {
    const uint32_t sequence = sequence_.load();
    if (sequence & 1) return {};
    const uint32_t low = recordedAtLow_.load();
    const uint32_t high = recordedAtHigh_.load();
    const int32_t celsius = celsius_.load();
    if (sequence_.load() != sequence || celsius == INT32_MIN) return {};
    const uint64_t recordedAt = (static_cast<uint64_t>(high) << 32) | low;
    if (nowMs < recordedAt || nowMs - recordedAt >= kTemperatureStaleMs) return {};
    return {true, celsius, recordedAt};
}

} // namespace alpha
} // namespace nodus
