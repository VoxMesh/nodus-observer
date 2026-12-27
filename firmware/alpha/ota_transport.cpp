#include "ota_transport.h"
#include "manual_ota.h"
#include <esp_http_client.h>
#include "sdk_crt_bundle.h"
#if __has_include("ota_lab_ca.h")
#include "ota_lab_ca.h"
#endif
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <memory>

namespace nodus {
namespace ota {
namespace {

constexpr size_t kUrlBytes = 2304; // GitHub release assets use temporary signed query strings.
bool authority(const char* url, char (&out)[128]) {
    if (strncmp(url,"https://",8)) return false;
    const char* start = url + 8;
    const size_t n = strcspn(start,"/?#");
    if (!n || n >= sizeof(out)) return false;
    for (size_t i=0; i<n; ++i) {
        const auto c = static_cast<unsigned char>(start[i]);
        if (!(isalnum(c) || c == '.' || c == '-' || c == ':')) return false;
        out[i] = tolower(c);
    }
    out[n] = 0;
    const char* colon = strchr(out,':');
    const size_t nameBytes = colon ? static_cast<size_t>(colon-out) : n;
    if (!nameBytes || out[0] == '.' || out[nameBytes-1] == '.' || strstr(out,"..")) return false;
    if (colon) {
        unsigned port = 0;
        if (!colon[1] || strlen(colon+1) > 5) return false;
        for (auto p = colon+1; *p; ++p) {
            if (*p < '0' || *p > '9') return false;
            port = 10*port + (*p-'0');
        }
        if (!port || port > 65535) return false;
    }
    for (const char* p = start+n; *p; ++p) if (static_cast<unsigned char>(*p) <= 32 || *p == '\\' || *p == '#') return false;
    return !strstr(url,"/../") && !strstr(url,"/./");
}

struct Location {
    char value[kUrlBytes];
    bool invalid;
};
esp_err_t header(esp_http_client_event_t* e) {
    if (e->event_id != HTTP_EVENT_ON_HEADER || !e->header_key || strcasecmp(e->header_key,"location")) return ESP_OK;
    auto& location = *static_cast<Location*>(e->user_data);
    if (!e->header_value || location.value[0] || strlen(e->header_value) >= sizeof(location.value)) location.invalid = true;
    else strcpy(location.value,e->header_value);
    return ESP_OK;
}

bool githubRedirect(const char* host) {
    return !strcmp(host,"github.com") || !strcmp(host,"raw.githubusercontent.com") ||
           !strcmp(host,"objects.githubusercontent.com") || !strcmp(host,"release-assets.githubusercontent.com");
}
struct Client {
    esp_http_client_handle_t handle;
    ~Client() { if (handle) esp_http_client_cleanup(handle); }
};
} // namespace

bool validSource(const char* url) {
    char host[128];
    const size_t len = strlen(url);
    return len > 8 && len < kSourceBytes && url[len-1] != '/' && authority(url,host) &&
        !strchr(url,'?') && !strchr(url,'%') && !strstr(url,"..");
}

void TransferTrace::sample(bool force) {
    const auto now = esp_timer_get_time();
    if (!force && now < nextSampleUs) return;
    nextSampleUs = now + 250000;
    const auto available = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (available < minimumRam) minimumRam = available;
}
bool TransferTrace::fail(const char* at, int status) {
    sample(true);
    stage = at;
    code = status;
    return false;
}

bool download(const char* base, const char* relative, size_t maxBytes, size_t expected,
              Sink sink, void* context, Cancelled cancelled, size_t& received, TransferTrace& trace) {
    received = 0;
    trace.sample(true);
    char origin[128], host[128];
    if (!validSource(base) || !authority(base,origin) || !relative[0] || relative[0] == '/' ||
        strstr(relative,"..") || strpbrk(relative,"?#%:\\")) return trace.fail("url");
    // Keep redirect and transfer buffers off the worker's internal task stack.
    struct Buffers { char url[kUrlBytes]; Location location; uint8_t chunk[3072]; };
    std::unique_ptr<Buffers,decltype(&heap_caps_free)> buf(static_cast<Buffers*>(
        heap_caps_malloc(sizeof(Buffers),MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)),heap_caps_free);
    if (!buf) return trace.fail("buffer", ESP_ERR_NO_MEM);
    if (snprintf(buf->url,sizeof(buf->url),"%s/%s",base,relative) >= int(sizeof(buf->url))) return trace.fail("url");
    const int64_t deadline = esp_timer_get_time() + (expected ? 300LL : 45LL)*1000000;
    for (unsigned hop=0; hop<=4 && !cancelled() && esp_timer_get_time() < deadline; ++hop) {
        if (!authority(buf->url,host) || (strcmp(origin,host) && !(githubRedirect(origin) && githubRedirect(host)))) return trace.fail("redirect");
        buf->location = {};
        esp_http_client_config_t config{};
        config.url = buf->url;
        config.crt_bundle_attach = esp_crt_bundle_attach;
#if __has_include("ota_lab_ca.h")
        if (!strcmp(host,labHost)) {
            config.crt_bundle_attach = nullptr;
            config.cert_pem = labCa;
        }
#endif
        config.disable_auto_redirect = true;
        config.timeout_ms = 7000;
        config.buffer_size = 3072;
        // GET has no body. Leave room for the request line and headers even
        // after a redirect to a long, signed release URL.
        config.buffer_size_tx = strlen(buf->url) <= 512 ? 1024 : 3072;
        config.event_handler = header;
        config.user_data = &buf->location;
        Client client{esp_http_client_init(&config)};
        if (!client.handle) return trace.fail("http-init", ESP_ERR_NO_MEM);
        if (!beginTlsHandshake(config.timeout_ms)) return trace.fail("tls-time");
        const auto opened = esp_http_client_open(client.handle,0);
        const bool timeValid = endTlsHandshake();
        if (opened != ESP_OK) return trace.fail("https-open", opened);
        if (!timeValid) return trace.fail("tls-time");
        const auto length = esp_http_client_fetch_headers(client.handle);
        const int status = esp_http_client_get_status_code(client.handle);
        trace.sample(true);
        if (length < 0) return trace.fail("headers", length);
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            if (buf->location.invalid || !buf->location.value[0]) return trace.fail("redirect");
            if (buf->location.value[0] == '/' && buf->location.value[1] != '/') {
                if (snprintf(buf->url,sizeof(buf->url),"https://%s%s",host,buf->location.value) >= int(sizeof(buf->url))) return trace.fail("url");
            } else strcpy(buf->url,buf->location.value);
            continue;
        }
        if (status != 200) return trace.fail("http-status", status);
        if (uint64_t(length) > maxBytes || (length && expected && size_t(length) != expected)) return trace.fail("content-length", length);
        while (!cancelled() && esp_timer_get_time() < deadline) {
            const int n = esp_http_client_read(client.handle,reinterpret_cast<char*>(buf->chunk),sizeof(buf->chunk));
            trace.sample();
            if (n < 0) return trace.fail("body-read", n);
            if (size_t(n) > maxBytes - received) return trace.fail("body-limit", n);
            if (!n) {
                if (!received || (expected && expected != received) || !esp_http_client_is_complete_data_received(client.handle))
                    return trace.fail("short-body", esp_http_client_get_errno(client.handle));
                return true;
            }
            if (!sink(context,buf->chunk,n)) return false;  // The writer records its own stage and SDK code.
            received += n;
        }
        return trace.fail(cancelled() ? "cancelled" : "body-timeout");
    }
    return trace.fail(cancelled() ? "cancelled" : esp_timer_get_time() >= deadline ? "http-timeout" : "redirect-limit");
}

} // namespace ota
} // namespace nodus
