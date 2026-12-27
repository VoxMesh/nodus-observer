#pragma once
#include <atomic>
#include <mqtt_client.h>

#if defined(ESP_PLATFORM) || defined(NODUS_CLOSE_MODEL)
#ifdef ESP_PLATFORM
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <esp_attr.h>
#else
#include "close_model.h"
#endif

namespace nodus {
namespace network {

// One owner, one SDK client, at most one stop operation. Never free on timeout.
// The two instances in Runtime have static storage duration.
struct MqttClose {
    enum class Phase : unsigned { Ready, Running, Retry, Joined };
    std::atomic<Phase> phase{Phase::Ready};
    std::atomic<bool> departed{false};
    uint64_t after = 0;
    esp_mqtt_client_handle_t client = nullptr;
    void (*entry)(void*) = nullptr;
    esp_err_t start(esp_mqtt_client_handle_t handle);
    static void worker(void* raw) {
        auto& self = *static_cast<MqttClose*>(raw);
        const auto result = esp_mqtt_client_stop(self.client);
        // IDF 4.4 can return early on a failed DISCONNECT. Request a transition
        // on the owning SDK task before the next, rate-limited stop.
        if (result != ESP_OK && !self.departed.load()) esp_mqtt_client_disconnect(self.client);
        self.phase.store(result == ESP_OK ? Phase::Joined : Phase::Retry);
        vTaskDelete(nullptr);
    }
    bool poll(uint64_t now) {
        const auto state = phase.load();
        if (state == Phase::Running) return false;
        // STOPPED_BIT precedes the final state store in the pinned mqtt_task.
        if (departed.load()) return true;
        if (state == Phase::Joined) return false;
        if (state == Phase::Retry) {
            after = now + 1000;
            phase.store(Phase::Ready);
        }
        if (now < after) return false;
        phase.store(Phase::Running);
        if (xTaskCreatePinnedToCore(worker, "nodus_close", 6144, this, 1, nullptr, 0) != pdPASS)
            phase.store(Phase::Retry);
        return false;
    }
};
}  // namespace network
}  // namespace nodus
#endif
