// Included only in mqtt_uplink.cpp. Never infer task exit from elapsed time.
#if defined(ESP_PLATFORM) || defined(NODUS_CLOSE_MODEL)
namespace {
thread_local MqttClose* launching = nullptr;
thread_local MqttClose* terminating = nullptr;

void sdkTask(void* raw) {
    auto* close = static_cast<MqttClose*>(raw);
    terminating = close;
    close->entry(close->client);
    // The pinned task calls vTaskDelete(NULL) itself.
    vTaskDelete(nullptr);
}
}
extern "C" {
#ifdef ESP_PLATFORM
#define __real_xTaskCreatePinnedToCore xTaskCreatePinnedToCore
#define __real_vTaskDelete vTaskDelete
#else
decltype(xTaskCreatePinnedToCore) __real_xTaskCreatePinnedToCore;
decltype(vTaskDelete) __real_vTaskDelete;
#endif

BaseType_t IRAM_ATTR __wrap_xTaskCreatePinnedToCore(
        TaskFunction_t entry, const char* name, uint32_t stack, void* context,
        UBaseType_t priority, TaskHandle_t* handle, BaseType_t core) {
    auto* guard = launching;
    if (guard && context == guard->client) {
        guard->entry = entry;
        entry = sdkTask;
        context = guard;
        launching = nullptr;
    }
    return __real_xTaskCreatePinnedToCore(entry, name, stack, context, priority, handle, core);
}

void IRAM_ATTR __wrap_vTaskDelete(TaskHandle_t task) {
    if (!task && terminating) {
        auto* guard = terminating;
        terminating = nullptr;
        guard->departed.store(true);
    }
    __real_vTaskDelete(task);
}
}
esp_err_t MqttClose::start(esp_mqtt_client_handle_t handle) {
    phase.store(Phase::Ready);
    departed.store(false);
    after = 0;
    client = handle;
    launching = this;
    const auto result = esp_mqtt_client_start(handle);
    launching = nullptr;
    return result;
}
#endif
