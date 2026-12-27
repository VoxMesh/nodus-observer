#include "https_settings.h"
#include "tls_server_deadline.h"
#include "../network/broker_presets.h"
#include <algorithm>
#include <iterator>
#include <stdlib.h>

#include "web_assets.h"

#include <cJSON.h>
#include <esp_https_server.h>
#include <esp_tls.h>
#include <esp_timer.h>
#ifdef ESP_PLATFORM
#include <esp_heap_caps.h>
#include <mdns.h>
#endif
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/asn1.h>
#include <mbedtls/x509_crt.h>

#include <stdio.h>
#include <string.h>

namespace nodus {
namespace alpha {
namespace {

using storage::Status;

#if defined(ESP_PLATFORM)
static_assert(configUSE_PREEMPTION == 1 && configUSE_TIME_SLICING == 1,
              "HTTPS requires FreeRTOS time slicing with the idle task");
#endif

constexpr size_t kRequestLimit = 3072;
constexpr int64_t kBodyDeadlineUs = 2500000;
// One synchronous response shares five seconds across its headers and body.
// The one-second socket timeout below still applies outside this nonblocking write.
constexpr int64_t kReplyBudgetUs = 5000000;
// The pinned lwIP send buffer holds 5760 bytes. A 4 KiB TLS record plus
// framing can fit even when the browser negotiated the full 16 KiB record.
constexpr size_t kReplyRecordBytes = 4096;

void wipe(void* memory, size_t length) {
    auto* data = static_cast<volatile uint8_t*>(memory);
    for (size_t i = 0; i < length; ++i) data[i] = 0;
}

struct RequestBody {
    char* text = nullptr;
    size_t bytes = 0;
    ~RequestBody() { if (text) { wipe(text, bytes); free(text); } }
};

esp_err_t send(httpd_req_t* request, const char* status, const char* type,
               const char* body, ssize_t length = HTTPD_RESP_USE_STRLEN) {
    httpd_resp_set_status(request, status);
    httpd_resp_set_type(request, type);
    httpd_resp_set_hdr(request, "Cache-Control", "no-store");
    httpd_resp_set_hdr(request, "X-Content-Type-Options", "nosniff");
    auto* server = static_cast<HttpsSettings*>(request->user_ctx);
    const size_t bytes = length == HTTPD_RESP_USE_STRLEN ? strlen(body) : static_cast<size_t>(length);
    return server->sendResponse(request, body, bytes);
}

esp_err_t error(httpd_req_t* request, const char* status, const char* code) {
    char json[48];
    snprintf(json, sizeof(json), "{\"error\":\"%s\"}", code);
    return send(request, status, "application/json", json);
}

esp_err_t storageResult(httpd_req_t* request, Status status) {
    switch (status) {
        case Status::Stale: return error(request, "409 Conflict", "stale");
        case Status::Invalid: return error(request, "422 Unprocessable Content", "invalid");
        case Status::IoError: return error(request, "503 Service Unavailable", "io");
        default: return error(request, "503 Service Unavailable", "unavailable");
    }
}

esp_err_t jsonResponse(httpd_req_t* request, cJSON* json, const char* status = "200 OK") {
    // The event ring bounds this response. Allocate the serialized bytes on the heap,
    // leaving the HTTP task stack available for TLS writes.
    char* body = json ? cJSON_PrintUnformatted(json) : nullptr;
    cJSON_Delete(json);
    if (!body) return error(request, "503 Service Unavailable", "busy");
    const auto result = send(request, status, "application/json", body);
    cJSON_free(body);
    return result;
}

bool numberString(cJSON* json, const char* key, uint64_t number) {
    char digits[21];
    snprintf(digits, sizeof(digits), "%llu", static_cast<unsigned long long>(number));
    return cJSON_AddStringToObject(json, key, digits) != nullptr;
}

bool addIpv4(cJSON* json, const char* key, uint32_t ip) {
    if (!ip) return true;
    char address[16];
    snprintf(address, sizeof(address), "%u.%u.%u.%u", unsigned(ip & 255), unsigned((ip >> 8) & 255),
             unsigned((ip >> 16) & 255), unsigned(ip >> 24));
    return cJSON_AddStringToObject(json, key, address) != nullptr;
}

void hexBytes(const uint8_t* src, size_t count, char* out) {
    constexpr char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < count; ++i) {
        *out++ = digits[src[i] >> 4];
        *out++ = digits[src[i] & 15];
    }
    *out = 0;
}

bool addHistory(cJSON* json, const PulseHistory& history) {
    auto* events = cJSON_AddArrayToObject(json, "events");
    if (!events) return false;
    const auto first = history.count > PulseHistory::capacity ? history.count - PulseHistory::capacity : 0;
    for (auto i = first; i < history.count; ++i) {
        const auto& mark = history.marks[i % PulseHistory::capacity];
        auto* row = cJSON_CreateObject();
        if (!row) return false;
        cJSON_AddItemToArray(events, row);
        char hash[17]{}, hop[7]{};
        if (mark.decoded) hexBytes(mark.hash, sizeof(mark.hash), hash);
        hexBytes(mark.lastHop, mark.hopBytes, hop);
        if (!numberString(row, "seq", mark.sequence) || !numberString(row, "ms", mark.atMs)
            || !cJSON_AddStringToObject(row, "dir", mark.tx ? "tx" : "rx")
            || !cJSON_AddStringToObject(row, "hash", hash)
            || (mark.utcSeconds && !numberString(row, "utcSeconds", mark.utcSeconds))
            || (mark.decoded && !cJSON_AddNumberToObject(row, "type", mark.type))
            || (mark.hasRssi && !cJSON_AddNumberToObject(row, "rssi", mark.rssi))
            || (mark.hasSnr && !cJSON_AddNumberToObject(row, "snr", mark.snr))
            || !cJSON_AddStringToObject(row, "hop", hop)
            || !cJSON_AddNumberToObject(row, "path", mark.pathCount)
            || !cJSON_AddBoolToObject(row, "forwarded", mark.forwarded)) return false;
    }
    return numberString(json, "historyEvicted", first)
        && numberString(json, "lastRxMs", history.lastRxMs) && numberString(json, "lastTxMs", history.lastTxMs);
}

bool addBroker(cJSON* json, const char* key, const WebBrokerStatus& status) {
    if (!status.transport) return true;
    auto* object = cJSON_AddObjectToObject(json, key);
    return object && cJSON_AddStringToObject(object, "transport", status.transport)
        && cJSON_AddNumberToObject(object, "service", status.service)
        && cJSON_AddNumberToObject(object, "directions", status.directions)
        && cJSON_AddNumberToObject(object, "stage", status.stage)
        && cJSON_AddNumberToObject(object, "lastFailureStage", status.lastFailureStage)
        && cJSON_AddStringToObject(object, "error", status.error)
        && cJSON_AddNumberToObject(object, "code", status.code)
        && numberString(object, "retryAtMs", status.retryAtMs)
        && numberString(object, "lastAckMs", status.lastAckMs)
        && numberString(object, "lastPacketAckMs", status.lastPacketAckMs)
        && numberString(object, "lastStatusAckMs", status.lastStatusAckMs)
        && cJSON_AddStringToObject(object, "region", status.region)
        && cJSON_AddBoolToObject(object, "analyzer", status.analyzer)
        && numberString(object, "lastFailureMs", status.lastFailureMs);
}

const char* accessLabel(AccessMode mode) {
    switch (mode) {
        case AccessMode::Setup: return "setup";
        case AccessMode::Password: return "password";
        case AccessMode::Open: return "open";
        default: return "unavailable";
    }
}

bool addWriteEvent(cJSON* json, const HttpsWriteEvent& event) {
    if (!event.sequence) return true;
    auto* result = cJSON_AddObjectToObject(json, "lastHttpsWrite");
    return result && numberString(result, "startedMs", event.startedMs)
        && cJSON_AddNumberToObject(result, "sequence", event.sequence)
        && cJSON_AddNumberToObject(result, "bodyBytes", event.bodyBytes)
        && cJSON_AddNumberToObject(result, "acceptedBytes", event.acceptedBytes)
        && cJSON_AddNumberToObject(result, "bodyAcceptedBytes", event.bodyAcceptedBytes)
        && cJSON_AddNumberToObject(result, "lastBodyProgressMs", event.lastBodyProgressMs)
        && cJSON_AddBoolToObject(result, "bodyStarted", event.bodyStarted)
        && cJSON_AddNumberToObject(result, "readWaits", event.readWaits)
        && cJSON_AddNumberToObject(result, "writeWaits", event.writeWaits)
        && cJSON_AddNumberToObject(result, "elapsedMs", event.durationMs)
        && cJSON_AddNumberToObject(result, "tlsResult", event.tlsResult)
        && cJSON_AddNumberToObject(result, "waitResult", event.waitResult)
        && cJSON_AddNumberToObject(result, "httpResult", event.httpResult);
}

esp_err_t webStatus(httpd_req_t* request, WebOwner& owner, const char* auth) {
    WebStatus status{};
    if (!owner.status(status, auth, strlen(auth))) return error(request, "503 Service Unavailable", "busy");
    cJSON* json = cJSON_CreateObject();
    if (json && status.lastCrash.task[0]) {
        auto* crash = cJSON_AddObjectToObject(json, "lastCrash");
        if (!crash || !cJSON_AddStringToObject(crash, "task", status.lastCrash.task)
            || !cJSON_AddStringToObject(crash, "elf", status.lastCrash.elf)
            || !cJSON_AddNumberToObject(crash, "pc", status.lastCrash.pc)
            || !cJSON_AddNumberToObject(crash, "cause", status.lastCrash.cause)) {
            cJSON_Delete(json);
            return error(request, "503 Service Unavailable", "busy");
        }
    }
    const bool complete = json && cJSON_AddNumberToObject(json, "apiVersion", 1)
        && (status.accessMode == AccessMode::Unavailable || cJSON_AddBoolToObject(json, "ownerSession", status.ownerSession))
        && cJSON_AddBoolToObject(json, "webUi", webAssetCount != 0)
        && cJSON_AddStringToObject(json, "version", status.version)
        && cJSON_AddStringToObject(json, "accessMode", accessLabel(status.accessMode))
        && cJSON_AddStringToObject(json, "nodeLanguage", status.nodeLanguage)
        && cJSON_AddStringToObject(json, "sha", status.sha)
        && cJSON_AddStringToObject(json, "bootId", status.bootId)
        && cJSON_AddStringToObject(json, "wifi", status.wifi)
        && addIpv4(json, "wifiIp", status.wifiIp)
        && cJSON_AddNumberToObject(json, "wifiProfile", status.wifiProfile)
        && cJSON_AddNumberToObject(json, "temperatureWarn", status.temperatureWarn)
        && cJSON_AddNumberToObject(json, "temperatureHot", status.temperatureHot)
        && (!status.noiseThresholds || (cJSON_AddNumberToObject(json, "noiseWarn", status.noiseWarn)
            && cJSON_AddNumberToObject(json, "noiseHot", status.noiseHot)))
        && cJSON_AddStringToObject(json, "mqtt", status.mqtt)
        && cJSON_AddBoolToObject(json, "radio", status.radio)
        && cJSON_AddBoolToObject(json, "txArmed", status.txArmed)
        && cJSON_AddBoolToObject(json, "repeater", status.repeater)
        && cJSON_AddNumberToObject(json, "resetReason", status.resetReason)
        && cJSON_AddStringToObject(json, "nodeName", status.nodeName)
        && cJSON_AddStringToObject(json, "customName", status.customName)
        && (!status.publicKey[0] || cJSON_AddStringToObject(json, "publicKey", status.publicKey))
        && (!status.model || cJSON_AddStringToObject(json, "model", status.model))
        && (!status.configKnown || numberString(json, "savedRevision", status.savedRevision))
        && (!status.appliedRevision || numberString(json, "appliedRevision", status.appliedRevision))
        && cJSON_AddNumberToObject(json, "frontEnd", status.frontEnd)
        && (!status.powerKnown || cJSON_AddNumberToObject(json, "powerDbm", status.powerDbm))
        && (!status.profileKnown || (cJSON_AddNumberToObject(json, "frequencyMhz", status.frequencyMhz)
            && cJSON_AddNumberToObject(json, "bandwidthKhz", status.bandwidthKhz)
            && cJSON_AddNumberToObject(json, "sf", status.sf) && cJSON_AddNumberToObject(json, "cr", status.cr)
            && cJSON_AddBoolToObject(json, "boostedGain", status.boostedGain)))
        && (!status.lastRxErrorMs || (cJSON_AddNumberToObject(json, "lastRxDriverCode", status.lastRxDriverCode)
            && numberString(json, "lastRxErrorMs", status.lastRxErrorMs)))
        && numberString(json, "uptimeMs", status.uptimeMs)
        && numberString(json, "radioSampleMs", status.radioSampleMs)
        && (status.otaMinimumRam == UINT32_MAX || numberString(json, "otaMinimumInternalRamBytes", status.otaMinimumRam))
        && (!status.otaTotal || (numberString(json, "otaWritten", status.otaWritten) && numberString(json, "otaTotal", status.otaTotal)))
        && (!status.airKnown || (numberString(json, "txAirMs", status.txAirMs)
            && numberString(json, "rxAirMs", status.rxAirMs) && numberString(json, "txBudgetMs", status.txBudgetMs)
            && numberString(json, "txWindowMs", status.txWindowMs)))
        && numberString(json, "rx", status.rx) && numberString(json, "tx", status.tx)
        && numberString(json, "queueDrops", status.queueDrops)
        && numberString(json, "heapFreeBytes", status.heapFreeBytes)
        && numberString(json, "heapMinFreeBytes", status.heapMinFreeBytes)
        && numberString(json, "heapLargestBlock", status.heapLargestBlock)
        && numberString(json, "radioQueueDepth", status.radioQueueDepth)
        && cJSON_AddStringToObject(json, "oledState", status.oledState ? status.oledState : "unknown")
        && (!status.firstOledFrameMs || numberString(json, "firstOledFrameMs", status.firstOledFrameMs))
        && numberString(json, "rxErrors", status.rxErrors) && numberString(json, "txErrors", status.txErrors)
        && numberString(json, "rxCrcErrors", status.rxCrcErrors) && numberString(json, "rxRejected", status.rxRejected)
        && (status.romResetReason < 0 || cJSON_AddNumberToObject(json, "romResetReason", status.romResetReason))
        && numberString(json, "observerDrops", status.observerDrops) && numberString(json, "handoffDrops", status.handoffDrops)
        && numberString(json, "customDiscarded", status.customDiscarded) && numberString(json, "publicDiscarded", status.publicDiscarded)
        && numberString(json, "customUnknown", status.customUnknown) && numberString(json, "publicUnknown", status.publicUnknown)
        && numberString(json, "publicAcks", status.publicAcks) && numberString(json, "ntpSyncMs", status.ntpSyncMs)
        && addIpv4(json, "ntpPeer", status.ntpPeer)
        && (!status.utcValid || numberString(json, "utcSeconds", status.utcSeconds))
        && cJSON_AddStringToObject(json, "calendarSource", status.utcValid && status.calendarSource
                                  ? status.calendarSource : "unknown")
        && cJSON_AddNumberToObject(json, "utcOffsetMinutes", status.utcOffsetMinutes)
        && (!status.wifiRssi || cJSON_AddNumberToObject(json, "wifiRssi", status.wifiRssi))
        && (!status.noiseKnown || cJSON_AddNumberToObject(json, "noiseDbm", status.noiseDbm))
        && (!status.chipTempSampleMs || (cJSON_AddNumberToObject(json, "chipTempC", status.chipTempC)
            && numberString(json, "chipTempSampleMs", status.chipTempSampleMs)))
        && numberString(json, "psramTotalBytes", status.psramTotalBytes) && numberString(json, "psramFreeBytes", status.psramFreeBytes)
        && cJSON_AddStringToObject(json, "meshcoretel", status.meshcoretel ? status.meshcoretel : "disabled")
        && addWriteEvent(json, static_cast<HttpsSettings*>(request->user_ctx)->lastWriteEvent())
        && addBroker(json, "publicBroker", status.publicBroker) && addBroker(json, "customBroker", status.customBroker)
        && cJSON_AddStringToObject(json, "custom", status.custom ? status.custom : "disabled") && addHistory(json, status.history);
    if (complete) return jsonResponse(request, json);
    cJSON_Delete(json);
    return error(request, "503 Service Unavailable", "busy");
}

bool addOperation(cJSON* json, const storage::OperatingConfig& op) {
    cJSON* object = cJSON_AddObjectToObject(json, "operation");
    return object && cJSON_AddStringToObject(object, "ntpServer", op.ntpServer)
        && cJSON_AddNumberToObject(object, "utcOffsetMinutes", op.utcOffsetMinutes)
        && cJSON_AddNumberToObject(object, "frontEnd", static_cast<unsigned>(op.frontEnd))
        && cJSON_AddBoolToObject(object, "txAllowed", op.txAllowed)
        && cJSON_AddBoolToObject(object, "meshcoretelEnabled", op.meshcoretelEnabled)
        && cJSON_AddBoolToObject(object, "customEnabled", op.customEnabled)
        && cJSON_AddBoolToObject(object, "customMeshFormat", op.customMeshFormat)
        && cJSON_AddNumberToObject(object, "customTransport", static_cast<unsigned>(op.customTransport))
        && cJSON_AddNumberToObject(object, "customEvents", op.customEvents)
        && cJSON_AddBoolToObject(object, "clockHome", op.clockHome)
        && cJSON_AddBoolToObject(object, "displayAlwaysOn", op.displayAlwaysOn)
        && cJSON_AddNumberToObject(object, "contrastStep", op.contrastStep);
}

constexpr const char* kReceiverKeys[] = {"meshcoretel", "custom", "letsMeshEu", "letsMeshUs",
    "analyzerEu", "canada", "meshMapper", "waev"};
static_assert(sizeof(kReceiverKeys) / sizeof(*kReceiverKeys) == storage::kReceiverCount, "Receiver key count");

bool addDestinations(cJSON* json, const PublicSettings& view) {
    auto* list = cJSON_AddArrayToObject(json, "brokerPresets");
    if (!list) return false;
    for (unsigned id = 0; id <= static_cast<unsigned>(storage::BrokerService::Waev); ++id) {
        const auto* def = network::preset(static_cast<storage::BrokerService>(id));
        if (!def) continue;
        auto* entry = cJSON_CreateObject();
        if (!entry || !cJSON_AddItemToArray(list, entry)) { cJSON_Delete(entry); return false; }
        if (!cJSON_AddNumberToObject(entry, "id", id) || !cJSON_AddStringToObject(entry, "host", def->host)
            || !cJSON_AddStringToObject(entry, "path", def->path ? def->path : "")
            || !cJSON_AddNumberToObject(entry, "events", def->events)) return false;
    }
    auto* out = cJSON_AddObjectToObject(json, "destinations");
    const auto d = view.revision ? view.destinations : storage::defaultDestinations();
    auto* preferences = out ? cJSON_AddObjectToObject(out, "preferences") : nullptr;
    if (!preferences || !cJSON_AddBoolToObject(preferences, "canadaBackup", d.canadaBackup)) return false;
    for (size_t i = 0; i < storage::kReceiverCount; ++i) {
        auto* entry = cJSON_AddObjectToObject(preferences, kReceiverKeys[i]);
        if (!entry || !cJSON_AddStringToObject(entry, "region", d.preferences[i].region)
            || !cJSON_AddNumberToObject(entry, "events", d.preferences[i].events)) return false;
    }
    return cJSON_AddNumberToObject(out, "primaryService", static_cast<unsigned>(d.service[0]))
        && cJSON_AddNumberToObject(out, "secondaryService", static_cast<unsigned>(d.service[1]))
        && cJSON_AddStringToObject(out, "primaryRegion", d.region[0]) && cJSON_AddStringToObject(out, "secondaryRegion", d.region[1])
        && cJSON_AddNumberToObject(out, "primaryEvents", d.events[0]) && cJSON_AddNumberToObject(out, "secondaryEvents", d.events[1])
        && cJSON_AddStringToObject(out, "customName", d.customName)
        && cJSON_AddBoolToObject(out, "customJwt", d.customJwt) && cJSON_AddStringToObject(out, "customAudience", d.customAudience)
        && cJSON_AddStringToObject(out, "customPath", d.customPath) && cJSON_AddNumberToObject(out, "webIdleMinutes", d.webIdleMinutes);
}

bool addProfileSettings(cJSON* json, const PublicSettings& view) {
    auto* out = cJSON_AddObjectToObject(json, "profiles");
    const auto& p = view.revision ? view.profiles : storage::defaultProfiles();
    return out && cJSON_AddStringToObject(out, "ssid2", view.backupSsid[0]) && cJSON_AddStringToObject(out, "ssid3", view.backupSsid[1])
        && cJSON_AddStringToObject(out, "ntpFallback", p.ntpFallback)
        && cJSON_AddNumberToObject(out, "temperatureWarn", p.temperatureWarn) && cJSON_AddNumberToObject(out, "temperatureHot", p.temperatureHot)
        && cJSON_AddNumberToObject(out, "kctNoiseWarn", p.kctNoiseWarn) && cJSON_AddNumberToObject(out, "kctNoiseHot", p.kctNoiseHot)
        && cJSON_AddNumberToObject(out, "gcNoiseWarn", p.gcNoiseWarn) && cJSON_AddNumberToObject(out, "gcNoiseHot", p.gcNoiseHot)
        && cJSON_AddBoolToObject(out, "gcNoiseEnabled", p.gcNoiseEnabled)
        && cJSON_AddNumberToObject(out, "oledTimeoutSeconds", p.oledTimeoutSeconds);
}

bool addThresholdDefaults(cJSON* json) {
    const auto p = storage::defaultProfiles();
    auto* out = cJSON_AddObjectToObject(json, "thresholdDefaults");
    return out && cJSON_AddNumberToObject(out, "temperatureWarn", p.temperatureWarn)
        && cJSON_AddNumberToObject(out, "temperatureHot", p.temperatureHot)
        && cJSON_AddNumberToObject(out, "kctNoiseWarn", p.kctNoiseWarn) && cJSON_AddNumberToObject(out, "kctNoiseHot", p.kctNoiseHot)
        && cJSON_AddNumberToObject(out, "gcNoiseWarn", p.gcNoiseWarn) && cJSON_AddNumberToObject(out, "gcNoiseHot", p.gcNoiseHot)
        && cJSON_AddBoolToObject(out, "gcNoiseEnabled", p.gcNoiseEnabled);
}

esp_err_t publicSettings(httpd_req_t* request, const SettingsView& view, const char* status = "200 OK") {
    const auto& settings = view.values;
    auto operation = settings.revision ? settings.operation : storage::defaultOperation();
    if (!settings.revision) {
        operation.customEnabled = false;
        operation.customMeshFormat = true;
    }
    cJSON* json = cJSON_CreateObject();
    const bool complete = json && cJSON_AddNumberToObject(json, "apiVersion", 1)
        && cJSON_AddStringToObject(json, "bootId", view.bootId)
        && cJSON_AddStringToObject(json, "mqttCaFingerprint", view.mqttCaFingerprint)
        && numberString(json, "revision", settings.revision)
        && cJSON_AddStringToObject(json, "nodeName", settings.nodeName)
        && cJSON_AddBoolToObject(json, "repeater", settings.repeater)
        && addOperation(json, operation)
        && addProfileSettings(json, settings) && addThresholdDefaults(json) && addDestinations(json, settings)
        && cJSON_AddStringToObject(json, "ssid", settings.ssid)
        && cJSON_AddStringToObject(json, "brokerHost", settings.brokerHost)
        && cJSON_AddNumberToObject(json, "brokerPort", settings.brokerPort)
        && cJSON_AddStringToObject(json, "region", settings.region)
        && cJSON_AddBoolToObject(json, "wifiSecretConfigured", settings.wifiSecretConfigured)
        && cJSON_AddBoolToObject(json, "brokerAuthConfigured", settings.brokerAuthConfigured)
        && (!view.wifiChangeId[0] || (cJSON_AddStringToObject(json, "wifiChangeId", view.wifiChangeId)
            && cJSON_AddStringToObject(json, "wifiChangeState", view.wifiChangeState)))
        && cJSON_AddStringToObject(json, "applyState", view.applyState)
        && (view.lastWriteId[0] ? cJSON_AddStringToObject(json, "lastWriteId", view.lastWriteId)
                               : cJSON_AddNullToObject(json, "lastWriteId"));
    if (complete) return jsonResponse(request, json, status);
    cJSON_Delete(json);
    return error(request, "503 Service Unavailable", "busy");
}

bool readBody(httpd_req_t* request, RequestBody& body, size_t limit = kRequestLimit) {
    if (request->content_len == 0 || request->content_len > limit) return false;
    body.bytes = request->content_len + 1;
    body.text = static_cast<char*>(calloc(body.bytes, 1));
    if (!body.text) return false;
    const int64_t start = esp_timer_get_time();
    for (size_t used = 0; used < request->content_len;) {
        if (esp_timer_get_time() - start >= kBodyDeadlineUs) return false;
        const int read = httpd_req_recv(request, body.text + used, request->content_len - used);
        if (read <= 0) return false;
        used += static_cast<size_t>(read);
    }
    return esp_timer_get_time() - start < kBodyDeadlineUs;
}

template <size_t N>
bool readHeader(httpd_req_t* request, const char* name, char (&value)[N]) {
    const size_t bytes = httpd_req_get_hdr_value_len(request, name);
    return bytes && bytes < N && httpd_req_get_hdr_value_str(request, name, value, N) == ESP_OK
        && strlen(value) == bytes;
}

bool boundedJson(const char* text, size_t length, size_t maxObjects);

esp_err_t webAccess(httpd_req_t* request, WebOwner& owner, const char* auth, size_t authLength) {
    AccessAction action = AccessAction::Read;
    RequestBody body;
    cJSON* json = nullptr;
    const cJSON* pass = nullptr;
    if (request->method == HTTP_POST) {
        char contentType[32]{};
        if (!readHeader(request, "Content-Type", contentType) || strcmp(contentType, "application/json"))
            return error(request, "415 Unsupported Media Type", "invalid");
        if (request->content_len > 1024 || !readBody(request, body) || memchr(body.text, 0, request->content_len)
            || !boundedJson(body.text, request->content_len, 1)) return error(request, "400 Bad Request", "invalid");
        json = cJSON_ParseWithLengthOpts(body.text, body.bytes, nullptr, true);
        const auto* op = cJSON_GetObjectItemCaseSensitive(json, "action");
        pass = cJSON_GetObjectItemCaseSensitive(json, "password");
        const auto* confirm = cJSON_GetObjectItemCaseSensitive(json, "confirm");
        const int fields = cJSON_GetArraySize(json);
        const char* name = cJSON_IsString(op) ? op->valuestring : "";
        if (cJSON_IsObject(json) && fields == 2 && cJSON_IsString(pass) && strlen(pass->valuestring) <= 128
            && (!strcmp(name, "login") || !strcmp(name, "set"))) {
            action = !strcmp(name, "login") ? AccessAction::Login : AccessAction::SetPassword;
        } else if (cJSON_IsObject(json) && fields == 2 && !strcmp(name, "disable") && cJSON_IsTrue(confirm)) {
            action = AccessAction::Disable;
        } else if (cJSON_IsObject(json) && fields == 1 && !strcmp(name, "logout")) {
            action = AccessAction::Logout;
        } else if (cJSON_IsObject(json) && fields == 2 && !strcmp(name, "language") &&
                   cJSON_IsString(cJSON_GetObjectItemCaseSensitive(json, "language"))) {
            action = AccessAction::SetLanguage;
            pass = cJSON_GetObjectItemCaseSensitive(json, "language");
        } else {
            if (cJSON_IsString(pass)) wipe(pass->valuestring, strlen(pass->valuestring));
            cJSON_Delete(json);
            return error(request, "400 Bad Request", "invalid");
        }
    }

    AccessReply reply;
    const auto result = owner.access(action, cJSON_IsString(pass) ? pass->valuestring : "", auth, authLength, reply);
    if (cJSON_IsString(pass)) wipe(pass->valuestring, strlen(pass->valuestring));
    cJSON_Delete(json);
    if (result == AccessResult::Denied) return error(request, "401 Unauthorized", "unauthorized");
    if (result == AccessResult::Limited) return error(request, "429 Too Many Requests", "rate_limited");
    if (result == AccessResult::Invalid) return error(request, "422 Unprocessable Content", "invalid");
    if (result != AccessResult::Ok) return error(request, "503 Service Unavailable", "unavailable");
    const char* mode = accessLabel(reply.mode);
    char response[144];
    snprintf(response, sizeof(response), "{\"mode\":\"%s\",\"token\":\"%s\",\"credentialMs\":%lu}",
             mode, reply.token, static_cast<unsigned long>(reply.credentialMs));
    wipe(reply.token, sizeof(reply.token));
    const auto sent = send(request, "200 OK", "application/json", response);
    wipe(response, sizeof(response));
    return sent;
}

bool parseRevision(const cJSON* field, uint64_t& result) {
    if (!cJSON_IsString(field) || !field->valuestring[0]
        || (field->valuestring[0] == '0' && field->valuestring[1])) return false;
    uint64_t parsed = 0;
    for (const char* digit = field->valuestring; *digit; ++digit) {
        if (*digit < '0' || *digit > '9') return false;
        const uint64_t value = *digit - '0';
        if (parsed > (UINT64_MAX - value) / 10) return false;
        parsed = parsed * 10 + value;
    }
    result = parsed;
    return true;
}

template <size_t Size>
bool jsonString(const cJSON* json, const char* key, char (&out)[Size]) {
    const cJSON* field = cJSON_GetObjectItemCaseSensitive(json, key);
    if (!cJSON_IsString(field)) return false;
    const size_t length = strlen(field->valuestring);
    if (length >= Size) return false;
    memcpy(out, field->valuestring, length + 1);
    return true;
}

bool jsonBool(const cJSON* json, const char* key, bool& out) {
    const cJSON* field = cJSON_GetObjectItemCaseSensitive(json, key);
    if (!cJSON_IsBool(field)) return false;
    out = cJSON_IsTrue(field);
    return true;
}

bool jsonAction(const cJSON* json, const char* key, SecretAction& out) {
    char value[8];
    if (!jsonString(json, key, value)) return false;
    if (strcmp(value, "keep") == 0) out = SecretAction::Keep;
    else if (strcmp(value, "replace") == 0) out = SecretAction::Replace;
    else if (strcmp(value, "clear") == 0) out = SecretAction::Clear;
    else return false;
    return true;
}

template <size_t Size>
bool jsonHex(const cJSON* json, const char* key, char (&out)[Size]) {
    return jsonString(json, key, out) && strspn(out, "0123456789abcdef") == Size - 1;
}

esp_err_t updateTime(httpd_req_t* request, WebOwner& owner, const char* auth, size_t length) {
    char contentType[32]{};
    if (!readHeader(request, "Content-Type", contentType) || strcmp(contentType, "application/json"))
        return error(request, "415 Unsupported Media Type", "invalid");
    RequestBody body;
    if (request->content_len > 160 || !readBody(request, body) || memchr(body.text, 0, request->content_len)
        || !boundedJson(body.text, request->content_len, 1)) return error(request, "400 Bad Request", "invalid");
    cJSON* json = cJSON_ParseWithLengthOpts(body.text, body.bytes, nullptr, true);
    char action[12]{}, challenge[33]{}, issued[33]{};
    uint64_t utc = 0;
    const bool named = cJSON_IsObject(json) && jsonString(json, "action", action);
    const int fields = cJSON_GetArraySize(json);
    const bool begin = named && fields == 1 && !strcmp(action, "challenge");
    const bool confirm = named && fields == 3 && !strcmp(action, "confirm") && jsonHex(json, "challenge", challenge)
        && parseRevision(cJSON_GetObjectItemCaseSensitive(json, "utc"), utc);
    cJSON_Delete(json);
    if (!begin && !confirm) return error(request, "400 Bad Request", "invalid");
    const auto result = owner.updateTime(auth, length, begin ? nullptr : challenge, utc, issued);
    if (result == AccessResult::Denied) return error(request, "401 Unauthorized", "unauthorized");
    if (result == AccessResult::Invalid) return error(request, "409 Conflict", "stale");
    if (result != AccessResult::Ok) return error(request, "503 Service Unavailable", "unavailable");
    if (confirm) return send(request, "200 OK", "application/json", "{\"confirmed\":true}");
    char response[56];
    snprintf(response, sizeof(response), "{\"challenge\":\"%s\"}", issued);
    return send(request, "200 OK", "application/json", response);
}

bool digit(char byte) { return byte >= '0' && byte <= '9'; }

bool jsonSpace(char byte) { return byte == ' ' || byte == '\t' || byte == '\r' || byte == '\n'; }

bool takeDigits(const char* text, size_t length, size_t& at) {
    const size_t start = at;
    while (at < length && digit(text[at])) ++at;
    return at != start;
}

bool takeJsonNumber(const char* text, size_t length, size_t& at) {
    if (text[at] == '-') ++at;
    if (at == length) return false;
    if (text[at] == '0') ++at;
    else if (!takeDigits(text, length, at)) return false;
    if (at < length && text[at] == '.') {
        ++at;
        if (!takeDigits(text, length, at)) return false;
    }
    if (at < length && (text[at] == 'e' || text[at] == 'E')) {
        ++at;
        if (at < length && (text[at] == '+' || text[at] == '-')) ++at;
        if (!takeDigits(text, length, at)) return false;
    }
    return at < length && (text[at] == ',' || text[at] == '}' || jsonSpace(text[at]));
}

bool boundedJson(const char* text, size_t length, size_t maxObjects) {
    bool quoted = false;
    size_t objects = 0;
    for (size_t at = 0; at < length; ++at) {
        const char byte = text[at];
        if (quoted && byte == '\\') {
            if (++at == length || (length - at >= 5 && memcmp(text + at, "u0000", 5) == 0)) return false;
        } else if (byte == '"') {
            quoted = !quoted;
        } else if (!quoted) {
            if ((byte == '{' && ++objects > maxObjects) || byte == '[') return false;
            if (digit(byte) || byte == '-') {
                if (!takeJsonNumber(text, length, at)) return false;
                --at;
            }
            if (static_cast<unsigned char>(byte) < ' ' && !jsonSpace(byte)) return false;
        } else if (static_cast<unsigned char>(byte) < ' ') {
            return false;
        }
    }
    return objects != 0;
}

bool jsonInt(const cJSON* obj, const char* key, int low, int high, int& out) {
    const auto* field = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsNumber(field) || field->valuedouble < low || field->valuedouble > high
        || field->valuedouble != field->valueint) return false;
    out = field->valueint;
    return true;
}

bool decodeOperation(const cJSON* obj, storage::OperatingConfig& op) {
    int zone, fem, transport, events, contrast;
    if (!cJSON_IsObject(obj) || cJSON_GetArraySize(obj) != 12
        || !jsonBool(obj, "customMeshFormat", op.customMeshFormat)
        || !jsonString(obj, "ntpServer", op.ntpServer) || !jsonInt(obj, "utcOffsetMinutes", -720, 840, zone)
        || !jsonInt(obj, "frontEnd", 0, 2, fem) || !jsonBool(obj, "txAllowed", op.txAllowed)
        || !jsonBool(obj, "meshcoretelEnabled", op.meshcoretelEnabled)
        || !jsonBool(obj, "customEnabled", op.customEnabled) || !jsonInt(obj, "customTransport", 0, 2, transport)
        || !jsonInt(obj, "customEvents", 0, 7, events) || !jsonBool(obj, "clockHome", op.clockHome)
        || !jsonBool(obj, "displayAlwaysOn", op.displayAlwaysOn) || !jsonInt(obj, "contrastStep", 0, 3, contrast))
        return false;
    op.utcOffsetMinutes = zone;
    op.frontEnd = static_cast<storage::RadioFrontEnd>(fem);
    op.customTransport = static_cast<storage::BrokerTransport>(transport);
    op.customEvents = events;
    op.contrastStep = contrast;
    return true;
}

bool decodeProfiles(const cJSON* object, SettingsDraft& draft) {
    auto& p = draft.config.profiles;
    auto& wifi = draft.config.backupWifi;
    int warn, hot, kctWarn, kctHot, gcWarn, gcHot, timeout;
    if (!cJSON_IsObject(object) || cJSON_GetArraySize(object) != 15
        || !jsonString(object, "ssid2", wifi[0].ssid) || !jsonString(object, "pass2", wifi[0].passphrase)
        || !jsonAction(object, "wifi2Action", draft.backupAction[0])
        || !jsonString(object, "ssid3", wifi[1].ssid) || !jsonString(object, "pass3", wifi[1].passphrase)
        || !jsonAction(object, "wifi3Action", draft.backupAction[1])
        || !jsonString(object, "ntpFallback", p.ntpFallback)
        || !jsonInt(object, "temperatureWarn", -40, 125, warn) || !jsonInt(object, "temperatureHot", -40, 125, hot)
        || !jsonInt(object, "kctNoiseWarn", -160, 0, kctWarn) || !jsonInt(object, "kctNoiseHot", -160, 0, kctHot)
        || !jsonInt(object, "gcNoiseWarn", -160, 0, gcWarn) || !jsonInt(object, "gcNoiseHot", -160, 0, gcHot)
        || !jsonBool(object, "gcNoiseEnabled", p.gcNoiseEnabled) || !jsonInt(object, "oledTimeoutSeconds", 5, 3600, timeout))
        return false;
    p.temperatureWarn = warn; p.temperatureHot = hot;
    p.kctNoiseWarn = kctWarn; p.kctNoiseHot = kctHot;
    p.gcNoiseWarn = gcWarn; p.gcNoiseHot = gcHot; p.oledTimeoutSeconds = timeout;
    return true;
}

bool decodeDestinations(const cJSON* object, SettingsDraft& draft) {
    auto& d = draft.config.destinations;
    const auto* prefs = cJSON_GetObjectItemCaseSensitive(object, "preferences");
    draft.hasServicePreferences = prefs != nullptr;
    draft.hasCustomName = cJSON_GetObjectItemCaseSensitive(object, "customName") != nullptr;
    if (draft.hasCustomName && !jsonString(object, "customName", d.customName)) return false;
    draft.hasCustomLogin = cJSON_GetObjectItemCaseSensitive(object, "customJwt") != nullptr;
    if (draft.hasCustomLogin && (!jsonBool(object, "customJwt", d.customJwt)
        || !jsonString(object, "customAudience", d.customAudience))) return false;
    int first, second, events1, events2, minutes;
    constexpr int last = static_cast<int>(storage::BrokerService::Waev);
    if (!cJSON_IsObject(object) || cJSON_GetArraySize(object) != 8 + int(draft.hasServicePreferences)
        + 2 * int(draft.hasCustomLogin) + int(draft.hasCustomName)
        || !jsonInt(object, "primaryService", 0, last, first) || !jsonInt(object, "secondaryService", 0, last, second)
        || !jsonInt(object, "primaryEvents", 1, 7, events1) || !jsonInt(object, "secondaryEvents", 1, 7, events2)
        || !jsonString(object, "primaryRegion", d.region[0]) || !jsonString(object, "secondaryRegion", d.region[1])
        || !jsonString(object, "customPath", d.customPath) || !jsonInt(object, "webIdleMinutes", 0, 60, minutes)) return false;
    d.service[0] = static_cast<storage::BrokerService>(first);
    d.service[1] = static_cast<storage::BrokerService>(second);
    d.events[0] = events1;
    d.events[1] = events2;
    d.webIdleMinutes = minutes;
    if (prefs) {
        if (!cJSON_IsObject(prefs) || cJSON_GetArraySize(prefs) != int(storage::kReceiverCount) + 1
            || !jsonBool(prefs, "canadaBackup", d.canadaBackup)) return false;
        for (size_t i = 0; i < storage::kReceiverCount; ++i) {
            const auto* entry = cJSON_GetObjectItemCaseSensitive(prefs, kReceiverKeys[i]);
            int events;
            if (!cJSON_IsObject(entry) || cJSON_GetArraySize(entry) != 2 || !jsonInt(entry, "events", 1, 7, events)
                || !jsonString(entry, "region", d.preferences[i].region)) return false;
            d.preferences[i].events = static_cast<uint8_t>(events);
        }
    }
    return true;
}

bool decodeDraft(cJSON* json, SettingsDraft& draft, uint64_t& revision) {
    const auto* op = cJSON_GetObjectItemCaseSensitive(json, "operation");
    draft.hasOperation = op != nullptr;
    const auto* profiles = cJSON_GetObjectItemCaseSensitive(json, "profiles");
    draft.hasProfiles = profiles != nullptr;
    const auto* destinations = cJSON_GetObjectItemCaseSensitive(json, "destinations");
    draft.hasDestinations = destinations != nullptr;
    if (!cJSON_IsObject(json) || cJSON_GetArraySize(json) != 13 + int(draft.hasOperation) + int(draft.hasProfiles) + int(draft.hasDestinations)
        || (op && !decodeOperation(op, draft.config.operation))
        || (profiles && (!op || !decodeProfiles(profiles, draft)))
        || (destinations && (!profiles || !decodeDestinations(destinations, draft)))) return false;
    auto& config = draft.config;
    config.common = {storage::kAlphaConfigSchema, 30, false};
    const auto* port = cJSON_GetObjectItemCaseSensitive(json, "brokerPort");
    if (!cJSON_IsNumber(port) || port->valueint < (destinations || (op && !config.operation.customEnabled) ? 0 : 1) || port->valueint > 65535
        || port->valuedouble != port->valueint) {
        return false;
    }
    config.brokerPort = static_cast<uint16_t>(port->valueint);
    return parseRevision(cJSON_GetObjectItemCaseSensitive(json, "expectedRevision"), revision)
        && jsonHex(json, "writeId", draft.writeId)
        && jsonString(json, "nodeName", config.nodeName) && jsonBool(json, "repeater", config.repeater)
        && jsonString(json, "ssid", config.ssid) && jsonString(json, "wifiPassphrase", config.wifiPassphrase)
        && jsonAction(json, "wifiSecretAction", draft.wifiSecretAction)
        && jsonString(json, "brokerHost", config.brokerHost)
        && jsonString(json, "brokerUser", config.brokerUser)
        && jsonString(json, "brokerPassword", config.brokerPassword)
        && jsonAction(json, "brokerSecretAction", draft.brokerSecretAction)
        && jsonString(json, "region", config.region);
}

bool decodeDraft(cJSON* json, WifiRecoveryDraft& draft, uint64_t& revision) {
    return cJSON_IsObject(json) && cJSON_GetArraySize(json) == 5
        && parseRevision(cJSON_GetObjectItemCaseSensitive(json, "expectedRevision"), revision) && revision != 0
        && jsonHex(json, "expectedBootId", draft.expectedBootId) && jsonHex(json, "writeId", draft.writeId)
        && jsonString(json, "ssid", draft.ssid) && jsonString(json, "wifiPassphrase", draft.wifiPassphrase);
}

bool decodeMesh(const cJSON* object, MeshAction endpoint, MeshRequest& request) {
    char action[9];
    if (!cJSON_IsObject(object) || !jsonString(object, "action", action)
        || !jsonHex(object, "expectedBootId", request.expectedBootId)
        || !parseRevision(cJSON_GetObjectItemCaseSensitive(object, "expectedRevision"), request.expectedRevision)) return false;
    const int fields = cJSON_GetArraySize(object);
    if (endpoint == MeshAction::Terminal) {
        if (fields == 3 && !strcmp(action, "restart")) {
            request.action = MeshAction::ScheduleRestart;
            return true;
        }
        request.action = MeshAction::RunCommand;
        if (!(fields == 4 || (fields == 5 && jsonHex(object, "requestId", request.requestId)))
            || strcmp(action, "run") || !jsonString(object, "command", request.command)
            || !request.command[0] || strpbrk(request.command, "\r\n")) return false;
        if (!strcmp(request.command, "reboot")) request.action = MeshAction::ScheduleRestart;
        return true;
    }
    if (endpoint == MeshAction::Radio) {
        int frequency, bandwidth, power, sf, cr, minutes, hours, path;
        if (fields != 11 || strcmp(action, "set") || !jsonInt(object, "frequencyHz", 863000000, 928000000, frequency)
            || !jsonInt(object, "bandwidthHz", 7800, 500000, bandwidth) || !jsonInt(object, "sf", 5, 12, sf)
            || !jsonInt(object, "cr", 5, 8, cr) || !jsonInt(object, "powerDbm", -9, 22, power)
            || !jsonInt(object, "advertMinutes", 0, 240, minutes) || !jsonInt(object, "floodHours", 0, 168, hours)
            || !jsonInt(object, "pathBytes", 1, 3, path)) return false;
        request.action = MeshAction::SetRadio;
        request.radio = {uint32_t(frequency), uint32_t(bandwidth), uint16_t(minutes), uint16_t(hours),
                         uint8_t(sf), uint8_t(cr), uint8_t(path), int8_t(power)};
        return true;
    }
    if (endpoint == MeshAction::Location) {
        if (!strcmp(action, "hide")) { request.action = MeshAction::HideLocation; return fields == 3; }
        int latitude, longitude;
        if (strcmp(action, "set") || fields != 5 || !jsonInt(object, "latitudeE6", -90000000, 90000000, latitude)
            || !jsonInt(object, "longitudeE6", -180000000, 180000000, longitude)) return false;
        request.action = MeshAction::SetLocation;
        request.latitudeE6 = latitude;
        request.longitudeE6 = longitude;
        return true;
    }
    if (!strcmp(action, "add")) {
        int parent;
        if (fields != 6 || !jsonInt(object, "parent", 0, UINT16_MAX, parent) || !jsonBool(object, "flood", request.flood)
            || !jsonString(object, "name", request.name) || !request.name[0]) return false;
        request.action = MeshAction::Add;
        request.parent = parent;
        return true;
    }
    int id;
    if (!jsonInt(object, "id", 0, UINT16_MAX, id)) return false;
    request.id = id;
    if (!strcmp(action, "flood")) {
        request.action = MeshAction::Flood;
        return fields == 5 && jsonBool(object, "flood", request.flood);
    }
    if (!strcmp(action, "home")) request.action = MeshAction::Home;
    else if (!strcmp(action, "default")) request.action = MeshAction::Default;
    else if (!strcmp(action, "remove")) request.action = MeshAction::Remove;
    else return false;
    return fields == 4;
}

bool addMeshView(cJSON* json, const MeshView& view, MeshAction endpoint) {
    if (!json || !cJSON_AddStringToObject(json, "bootId", view.bootId) || !numberString(json, "revision", view.revision))
        return false;
    if (endpoint == MeshAction::Terminal) return cJSON_AddStringToObject(json, "reply", view.reply);
    if (endpoint == MeshAction::Radio) {
        const auto& r = view.radio;
        return cJSON_AddNumberToObject(json, "frequencyHz", r.frequencyHz) && cJSON_AddNumberToObject(json, "bandwidthHz", r.bandwidthHz)
            && cJSON_AddNumberToObject(json, "sf", r.sf) && cJSON_AddNumberToObject(json, "cr", r.cr)
            && cJSON_AddNumberToObject(json, "powerDbm", r.powerDbm) && cJSON_AddNumberToObject(json, "pathBytes", r.pathBytes)
            && cJSON_AddNumberToObject(json, "advertMinutes", r.advertMinutes) && cJSON_AddNumberToObject(json, "floodHours", r.floodHours);
    }
    if (endpoint == MeshAction::Location) return cJSON_AddNumberToObject(json, "policy", view.locationPolicy)
        && cJSON_AddNumberToObject(json, "latitudeE6", view.latitudeE6)
        && cJSON_AddNumberToObject(json, "longitudeE6", view.longitudeE6);
    auto* list = cJSON_AddArrayToObject(json, "regions");
    if (!list || !cJSON_AddNumberToObject(json, "home", view.home) ||
        !cJSON_AddNumberToObject(json, "default", view.defaultRegion)) return false;
    for (unsigned i = 0; i < view.count; ++i) {
        const auto& region = view.regions[i];
        auto* row = cJSON_CreateObject();
        if (!row) return false;
        cJSON_AddItemToArray(list, row);
        if (!cJSON_AddNumberToObject(row, "id", region.id) || !cJSON_AddNumberToObject(row, "parent", region.parent)
            || !cJSON_AddStringToObject(row, "name", region.name) || !cJSON_AddBoolToObject(row, "flood", region.flood)) return false;
    }
    return true;
}

esp_err_t meshSettings(httpd_req_t* request, WebOwner& owner, MeshAction endpoint, const char* auth, size_t length) {
    MeshRequest draft{};
    draft.action = endpoint;
    if (request->method == HTTP_POST) {
        char contentType[32]{};
        if (httpd_req_get_hdr_value_str(request, "Content-Type", contentType, sizeof(contentType)) != ESP_OK
            || strcmp(contentType, "application/json")) return error(request, "415 Unsupported Media Type", "invalid");
        RequestBody body;
        if (!readBody(request, body) || memchr(body.text, 0, request->content_len)
            || !boundedJson(body.text, request->content_len, 3)) return error(request, "400 Bad Request", "invalid");
        auto* json = cJSON_ParseWithLengthOpts(body.text, request->content_len + 1, nullptr, true);
        const bool valid = decodeMesh(json, endpoint, draft);
        cJSON_Delete(json);
        if (!valid) return error(request, "422 Unprocessable Content", "invalid");
    }
    if (!meshPublicRead(draft) && !owner.accepts(auth, length))
        return error(request, "401 Unauthorized", "unauthorized");
    MeshView view{};
    const auto result = owner.mesh(draft, view, auth, length);
    if (result.unauthorized) return error(request, "401 Unauthorized", "unauthorized");
    if (result.status != Status::Ok) return storageResult(request, result.status);
    auto* json = cJSON_CreateObject();
    if (addMeshView(json, view, endpoint)) return jsonResponse(request, json);
    cJSON_Delete(json);
    return error(request, "503 Service Unavailable", "busy");
}

esp_err_t customCa(httpd_req_t* request, WebOwner& owner, const char* auth, size_t length) {
    char type[32]{};
    if (!readHeader(request, "Content-Type", type) || strcmp(type, "application/json"))
        return error(request, "415 Unsupported Media Type", "invalid");
    RequestBody body;
    if (!readBody(request, body, 4800) || memchr(body.text, 0, request->content_len)
        || !boundedJson(body.text, request->content_len, 1)) return error(request, "400 Bad Request", "invalid");
    cJSON* json = cJSON_ParseWithLengthOpts(body.text, body.bytes, nullptr, true);
    char boot[17]{}, expected[65]{}, digest[65]{};
    const auto* pem = cJSON_GetObjectItemCaseSensitive(json, "pem");
    WebChangeResult result{Status::Invalid, false};
    if (cJSON_GetArraySize(json) == 3 && cJSON_IsString(pem) && jsonString(json, "bootId", boot)
        && jsonString(json, "expected", expected))
        result = owner.saveCustomCa(pem->valuestring, boot, expected, auth, length, digest);
    cJSON_Delete(json);
    if (result.unauthorized) return error(request, "401 Unauthorized", "unauthorized");
    if (result.status != Status::Ok) return storageResult(request, result.status);
    char reply[90];
    snprintf(reply, sizeof(reply), "{\"sha256\":\"%s\"}", digest);
    return send(request, "200 OK", "application/json", reply);
}

esp_err_t change(httpd_req_t* request, WebOwner& owner, bool save, const char* authorization, size_t length) {
    char contentType[32];
    if (httpd_req_get_hdr_value_str(request, "Content-Type", contentType, sizeof(contentType)) != ESP_OK
        || strcmp(contentType, "application/json") != 0) {
        return error(request, "415 Unsupported Media Type", "invalid");
    }
    RequestBody body;
    if (!readBody(request, body)) return error(request, "400 Bad Request", "invalid");
    SettingsDraft draft{};
    uint64_t revision = 0;
    if (!parseSettingsDraft(body.text, request->content_len, draft, revision)) {
        wipe(&draft, sizeof(draft));
        return error(request, "400 Bad Request", "invalid");
    }
    SettingsView out{};
    const auto outcome = owner.change(draft, revision, save, out, authorization, length);
    wipe(&draft, sizeof(draft));
    if (outcome.unauthorized) return error(request, "401 Unauthorized", "unauthorized");
    if (outcome.status != Status::Ok) return storageResult(request, outcome.status);
    return save ? publicSettings(request, out, out.wifiChangeState && !strcmp(out.wifiChangeState, "testing") ? "202 Accepted" : "200 OK")
                : send(request, "200 OK", "application/json", "{\"valid\":true}");
}

char asciiLower(char value) {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

bool asciiLetter(char lower) {
    return lower >= 'a' && lower <= 'z';
}

bool copyDnsAuthority(const mbedtls_x509_buf& san, char* authority, size_t capacity) {
    constexpr int dnsTag = MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_DNS_NAME;
    if (san.tag != dnsTag || !san.p || !san.len || san.len >= capacity) return false;

    size_t labelStart = 0;
    for (size_t i = 0; i < san.len; ++i) {
        const char value = asciiLower(static_cast<char>(san.p[i]));
        if (value == '.') {
            if (i == labelStart || authority[i - 1] == '-') return false;
            labelStart = i + 1;
        } else if (i - labelStart == 63 || (i == labelStart && value == '-')
                   || !(asciiLetter(value) || (value >= '0' && value <= '9') || value == '-')) {
            return false;
        }
        authority[i] = value;
    }
    // Browser IP spellings must use the current IPv4 authority, even if a
    // certificate encodes one as a dNSName instead of an iPAddress SAN.
    if (labelStart == san.len || !asciiLetter(authority[labelStart]) || authority[san.len - 1] == '-') return false;
    authority[san.len] = '\0';
    return true;
}

bool dnsAuthorityMatches(const char* host, const char* authority) {
    while (*authority && asciiLower(*host) == *authority) {
        ++host;
        ++authority;
    }
    return !*host && !*authority;
}

size_t mdnsLabelLength(const char* name) {
    const char* dot = strchr(name, '.');
    return dot && dot != name && dot - name <= 63 && !strcmp(dot, ".local")
        ? static_cast<size_t>(dot - name) : 0;
}

template <typename Draft>
bool parseDraft(const char* text, size_t length, Draft& draft, uint64_t& revision, size_t maxObjects) {
    draft = {};
    revision = 0;
    if (!text || length == 0 || length > kRequestLimit || text[length] != '\0'
        || memchr(text, '\0', length) || !boundedJson(text, length, maxObjects)) return false;
    cJSON* json = cJSON_ParseWithLengthOpts(text, length + 1, nullptr, true);
    const bool decoded = decodeDraft(json, draft, revision);
    if (cJSON_IsObject(json)) {
        for (auto* item = json->child; item; item = item->next) {
            if (cJSON_IsString(item)) wipe(item->valuestring, strlen(item->valuestring));
            if (cJSON_IsObject(item)) for (auto* field = item->child; field; field = field->next)
                if (cJSON_IsString(field)) wipe(field->valuestring, strlen(field->valuestring));
        }
    }
    cJSON_Delete(json);
    if (!decoded) {
        wipe(&draft, sizeof(draft));
        revision = 0;
    }
    return decoded;
}

} // namespace

int HttpsSettings::sendTls(httpd_handle_t server, int socket, const char* data, size_t length, int) {
    auto* tls = static_cast<esp_tls_t*>(httpd_sess_get_transport_ctx(server, socket));
    if (!tls || !tls->write) return HTTPD_SOCK_ERR_FAIL;
    auto* settings = static_cast<HttpsSettings*>(httpd_get_global_user_ctx(server));
    if (!settings || settings->responseSocket_ != socket) {
        const auto sent = esp_tls_conn_write(tls, data, length);
        return length && sent == 0 ? HTTPD_SOCK_ERR_TIMEOUT : static_cast<int>(sent);
    }

    auto& event = settings->write_;
    const int64_t started = settings->responseStartedUs_;
    if (length && data == settings->responseBody_) event.bodyStarted = true;
    const int maximum = mbedtls_ssl_get_max_out_record_payload(&tls->ssl);
    if (maximum <= 0) {
        event.tlsResult = maximum;
        return HTTPD_SOCK_ERR_FAIL;
    }
    const size_t fragment = std::min({length, static_cast<size_t>(maximum), kReplyRecordBytes});
    for (;;) {
        const int64_t now = esp_timer_get_time();
        if (now < started || now - started >= kReplyBudgetUs) {
            event.waitResult = HTTPD_SOCK_ERR_TIMEOUT;
            return HTTPD_SOCK_ERR_TIMEOUT;
        }
        const auto sent = esp_tls_conn_write(tls, data, fragment);
        event.tlsResult = static_cast<int>(sent);
        if (sent != ESP_TLS_ERR_SSL_WANT_WRITE && sent != ESP_TLS_ERR_SSL_WANT_READ) {
            if (sent > 0) {
                event.acceptedBytes += static_cast<uint32_t>(sent);
                if (event.bodyStarted) {
                    event.bodyAcceptedBytes += static_cast<uint32_t>(sent);
                    event.lastBodyProgressMs = static_cast<uint32_t>((esp_timer_get_time() - started) / 1000);
                }
            }
            return length && sent == 0 ? HTTPD_SOCK_ERR_TIMEOUT : static_cast<int>(sent);
        }

        const bool write = sent == ESP_TLS_ERR_SSL_WANT_WRITE;
        if (write) ++event.writeWaits;
        else ++event.readWaits;
        event.waitResult = waitForHttpsSocket(socket, started, kReplyBudgetUs, write);
        if (event.waitResult != 0) return event.waitResult;
    }
}

esp_err_t HttpsSettings::sendResponse(httpd_req_t* request, const char* body, size_t length) {
    const int socket = httpd_req_to_sockfd(request);
    const uint32_t sequence = write_.sequence + 1;
    write_ = {};
    write_.sequence = sequence ? sequence : 1;
    write_.bodyBytes = static_cast<uint32_t>(length);
    responseStartedUs_ = esp_timer_get_time();
    write_.startedMs = static_cast<uint64_t>(responseStartedUs_) / 1000;
    const int flags = makeHttpsSocketNonblocking(socket);
    esp_err_t result = ESP_FAIL;
    if (flags >= 0) {
        responseSocket_ = socket;
        responseBody_ = body;
        result = httpd_resp_send(request, body, static_cast<ssize_t>(length));
        responseBody_ = nullptr;
        responseSocket_ = -1;
        if (!restoreHttpsSocketFlags(socket, flags)) result = ESP_FAIL;
    }
    write_.durationMs = static_cast<uint32_t>((esp_timer_get_time() - responseStartedUs_) / 1000);
    write_.httpResult = result;
    if (write_.readWaits || write_.writeWaits || result != ESP_OK) lastWrite_ = write_;
    return result;
}

bool parseSettingsDraft(const char* text, size_t length, SettingsDraft& draft, uint64_t& revision) {
    // Four original groups, the receiver preferences object and one object per receiver.
    return parseDraft(text, length, draft, revision, 5 + storage::kReceiverCount);
}

bool parseWifiRecoveryDraft(const char* text, size_t length, WifiRecoveryDraft& draft, uint64_t& revision) {
    return parseDraft(text, length, draft, revision, 3);
}

bool HttpsSettings::setIdentity(const ServerIdentity& identity) {
    if (server_ || !identity.certificate || !identity.certificateBytes || !identity.privateKey || !identity.privateKeyBytes)
        return false;
    identity_ = identity;
    loadDnsAuthorities(identity);
    return true;
}

const char* HttpsSettings::localName() const {
    for (const auto& name : dnsAuthorities_) if (mdnsLabelLength(name)) return name;
    return "";
}

bool HttpsSettings::start(const char* authority) {
    if (unsafeStartFailed_ || server_ || !identity_.certificate || !authority || !*authority || strlen(authority) >= sizeof(authority_))
        return false;
    for (const char* byte = authority; *byte; ++byte) {
        if (!((*byte >= '0' && *byte <= '9') || (*byte >= 'a' && *byte <= 'z')
            || (*byte >= 'A' && *byte <= 'Z') || *byte == '.' || *byte == '-')) return false;
    }
    strcpy(authority_, authority);
    httpd_ssl_config_t configuration = HTTPD_SSL_CONFIG_DEFAULT();
    configuration.httpd.core_id = 0;
    configuration.httpd.global_user_ctx = this;
    configuration.httpd.global_user_ctx_free_fn = [](void*) {}; // Lifetime is owned by the runtime.
    // Let IDLE0 service the task watchdog during synchronous TLS crypto.
    configuration.httpd.task_priority = tskIDLE_PRIORITY;
    // Keep an active browser session while a second client opens a page.
    configuration.httpd.max_open_sockets = 1;
#ifdef ESP_PLATFORM
    if (heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)) configuration.httpd.max_open_sockets = 2;
#endif
    configuration.httpd.max_uri_handlers = 12;
    configuration.httpd.backlog_conn = 2;
    configuration.httpd.recv_wait_timeout = 1;
    configuration.httpd.send_wait_timeout = 1;
    configuration.httpd.uri_match_fn = httpd_uri_match_wildcard;
    configuration.cacert_pem = identity_.certificate;
    configuration.cacert_len = identity_.certificateBytes;
    configuration.prvtkey_pem = identity_.privateKey;
    configuration.prvtkey_len = identity_.privateKeyBytes;
    const auto started = httpd_ssl_start(&server_, &configuration);
    if (started != ESP_OK) {
        // The pinned SDK does not take ownership of this context on failure.
        if (configuration.httpd.global_transport_ctx && configuration.httpd.global_transport_ctx_free_fn) {
            configuration.httpd.global_transport_ctx_free_fn(configuration.httpd.global_transport_ctx);
        }
        // Task creation fails after sockets opened. No live server can close them.
        unsafeStartFailed_ = started == ESP_ERR_HTTPD_TASK;
        server_ = nullptr;
        return false;
    }
    const httpd_uri_t routes[] = {
        {"/api/v1/status", HTTP_GET, dispatch, this},
        {"/api/v1/access", HTTP_POST, dispatch, this},
        {"/api/v1/settings", HTTP_GET, dispatch, this},
        {"/api/v1/settings", HTTP_POST, dispatch, this},
        {"/api/v1/settings/validate", HTTP_POST, dispatch, this},
        {"/api/v1/regions", HTTP_POST, dispatch, this},
        {"/api/v1/location", HTTP_POST, dispatch, this},
        {"/api/v1/radio", HTTP_POST, dispatch, this},
        {"/api/v1/terminal", HTTP_POST, dispatch, this},
        {"/api/v1/mqtt-ca", HTTP_POST, dispatch, this},
        {"/api/v1/ota-time", HTTP_POST, dispatch, this},
        {"/*", HTTP_GET, dispatch, this},
    };
    for (const auto& route : routes) {
        if (httpd_register_uri_handler(server_, &route) != ESP_OK) {
            stop();
            return false;
        }
    }
#ifdef ESP_PLATFORM
    // Advertise the board's own certified .local name when DHCP changes its IPv4.
    const char* name = localName();
    if (*name) {
        const auto labelBytes = mdnsLabelLength(name);
        char hostname[64]{};
        memcpy(hostname, name, labelBytes);
        if (mdns_init() == ESP_OK) {
            mdnsStarted_ = mdns_hostname_set(hostname) == ESP_OK;
            if (mdnsStarted_) mdns_service_add(nullptr, "_https", "_tcp", 443, nullptr, 0);
            else mdns_free();
        }
    }
#endif
    return true;
}

#ifdef ESP_PLATFORM
extern "C" int nodus_httpd_finished(void*, int*);
#endif
bool HttpsSettings::stop() {
#ifdef ESP_PLATFORM
    if (mdnsStarted_) {
        mdns_free();
        mdnsStarted_ = false;
    }
#endif
    if (server_) {
#ifdef ESP_PLATFORM
        if (!nodus_httpd_finished(server_, &stopQueued_)) return false;
#endif
        httpd_ssl_stop(server_);
        stopQueued_ = 0;
        server_ = nullptr;
    }
    return true;
}

void HttpsSettings::loadDnsAuthorities(const ServerIdentity& identity) {
    memset(dnsAuthorities_, 0, sizeof(dnsAuthorities_));
    mbedtls_x509_crt certificate;
    mbedtls_x509_crt_init(&certificate);
    if (mbedtls_x509_crt_parse(&certificate, identity.certificate, identity.certificateBytes) == 0) {
        // Read the leaf only. Issuer SANs and the subject Common Name are not
        // HTTP authorities for this server.
        size_t count = 0;
        for (const auto* san = &certificate.subject_alt_names; san; san = san->next) {
            char name[kDnsAuthorityBytes];
            if (!copyDnsAuthority(san->buf, name, sizeof(name)) || acceptsAuthority(name)) continue;
            if (count == kDnsAuthorityCount) {
                memset(dnsAuthorities_, 0, sizeof(dnsAuthorities_));
                break;
            }
            strcpy(dnsAuthorities_[count++], name);
        }
    }
    mbedtls_x509_crt_free(&certificate);
}

bool HttpsSettings::acceptsAuthority(const char* host) const {
    if (strcmp(host, authority_) == 0) return true;
    for (const auto& name : dnsAuthorities_) {
        if (*name && dnsAuthorityMatches(host, name)) return true;
    }
    return false;
}

esp_err_t HttpsSettings::dispatch(httpd_req_t* request) {
    return static_cast<HttpsSettings*>(request->user_ctx)->handle(request);
}

esp_err_t HttpsSettings::handle(httpd_req_t* request) {
    if (!request->handle) return ESP_FAIL;
    const int fd = httpd_req_to_sockfd(request);
    if (fd < 0) return ESP_FAIL;
    const auto* tls = static_cast<const esp_tls_t*>(httpd_sess_get_transport_ctx(request->handle, fd));
    if (!tls || !tls->write || httpd_get_global_user_ctx(request->handle) != this
        || httpd_sess_set_send_override(request->handle, fd, sendTls) != ESP_OK) {
        return ESP_FAIL;
    }

    if (!owner_.httpsReady()) return error(request, "503 Service Unavailable", "unavailable");
    char host[kDnsAuthorityBytes];
    if (!readHeader(request, "Host", host) || !acceptsAuthority(host)) {
        return error(request, "421 Misdirected Request", "invalid");
    }
    const bool accessRoute = !strcmp(request->uri, "/api/v1/access");
    if (request->method == HTTP_GET && accessRoute) return webAccess(request, owner_, "", 0);
    if (request->method == HTTP_GET && strcmp(request->uri, "/api/v1/status") == 0) {
        owner_.webActivity();
        char bearer[72]{};
        if (!readHeader(request, "Authorization", bearer)) bearer[0] = 0;
        const auto result = webStatus(request, owner_, bearer);
        wipe(bearer, sizeof(bearer));
        // Read the current HTTP task's mark without retaining a task handle across restarts.
        const auto sample = static_cast<uint32_t>(uxTaskGetStackHighWaterMark(nullptr));
        const auto minimum = httpdStackLowWaterBytes();
        if (sample < minimum) httpdStackLowWaterBytes_.store(sample, std::memory_order_relaxed);
        return result;
    }
    struct MeshRoute { const char* path; MeshAction read; };
    static constexpr MeshRoute meshRoutes[] = {
        {"/api/v1/regions", MeshAction::Regions}, {"/api/v1/location", MeshAction::Location},
        {"/api/v1/radio", MeshAction::Radio}, {"/api/v1/terminal", MeshAction::Terminal}
    };
    const auto* mesh = std::find_if(std::begin(meshRoutes), std::end(meshRoutes),
        [&](const MeshRoute& route) { return !strcmp(request->uri, route.path); });
    const bool meshEndpoint = mesh != std::end(meshRoutes);
    if (request->method == HTTP_GET && meshEndpoint && meshPublicRead(mesh->read)) {
        owner_.webActivity();
        return meshSettings(request, owner_, mesh->read, "", 0);
    }
    if (request->method == HTTP_GET && !meshEndpoint && strcmp(request->uri, "/api/v1/settings") != 0) {
        for (size_t i = 0; i < webAssetCount; ++i) {
            const auto& asset = webAssets[i];
            if (strcmp(request->uri, asset.path) != 0) continue;
            owner_.webActivity();
            httpd_resp_set_hdr(request, "Content-Encoding", "gzip");
            httpd_resp_set_hdr(request, "Content-Security-Policy",
                "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                "connect-src 'self' https://raw.githubusercontent.com/VoxMesh/meshcore-local-networks/main/catalog.json https://api.meshcore.nz/api/v1/config; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            return send(request, "200 OK", asset.mime, reinterpret_cast<const char*>(asset.data), asset.size);
        }
        return error(request, "404 Not Found", "not_found");
    }
    if (request->method == HTTP_POST) {
        constexpr char scheme[] = "https://";
        constexpr size_t schemeBytes = sizeof(scheme) - 1;
        char origin[schemeBytes + kDnsAuthorityBytes];
        if (!readHeader(request, "Origin", origin) || strncmp(origin, scheme, schemeBytes) != 0
            || strcmp(origin + schemeBytes, host) != 0) return error(request, "403 Forbidden", "unauthorized");
    }
    char authorization[72]{};
    const bool hasAuthorization = httpd_req_get_hdr_value_str(request, "Authorization", authorization, sizeof(authorization)) == ESP_OK;
    if (accessRoute && request->method == HTTP_POST) {
        const auto result = webAccess(request, owner_, hasAuthorization ? authorization : "", hasAuthorization ? strlen(authorization) : 0);
        wipe(authorization, sizeof(authorization));
        return result;
    }
    if (meshEndpoint && mesh->read == MeshAction::Terminal && request->method == HTTP_POST) {
        const auto result = meshSettings(request, owner_, mesh->read, authorization, strlen(authorization));
        wipe(authorization, sizeof(authorization));
        return result;
    }
    if (!hasAuthorization) {
        wipe(authorization, sizeof(authorization));
        return error(request, "401 Unauthorized", "unauthorized");
    }
    const size_t length = strlen(authorization);
    const bool allowed = owner_.accepts(authorization, length);
    if (allowed) owner_.webActivity();
    if (allowed && request->method == HTTP_POST && !strcmp(request->uri, "/api/v1/ota-time")) {
        const auto result = updateTime(request, owner_, authorization, length);
        wipe(authorization, sizeof(authorization));
        return result;
    }
    if (allowed && request->method == HTTP_POST && !strcmp(request->uri, "/api/v1/mqtt-ca")) {
        const auto result = customCa(request, owner_, authorization, length);
        wipe(authorization, sizeof(authorization));
        return result;
    }
    if (allowed && meshEndpoint) {
        const auto result = meshSettings(request, owner_, mesh->read, authorization, length);
        wipe(authorization, sizeof(authorization));
        return result;
    }
    if (allowed && request->method == HTTP_POST) {
        const auto result = change(request, owner_, strcmp(request->uri, "/api/v1/settings") == 0,
                                   authorization, length);
        wipe(authorization, sizeof(authorization));
        return result;
    }
    wipe(authorization, sizeof(authorization));
    if (!allowed) return error(request, "401 Unauthorized", "unauthorized");

    SettingsView settings{};
    const Status read = owner_.settings(settings);
    return read == Status::Ok || read == Status::Empty ? publicSettings(request, settings)
                                                       : storageResult(request, read);
}

} // namespace alpha
} // namespace nodus
