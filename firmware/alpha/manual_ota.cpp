#include "manual_ota.h"
#include "first_access.h"
#include "alpha.h"
#include "ota_root.h"
#include "ota_transport.h"
#include "ota_journal.h"
#include "ota_cli.h"
#include "roughtime.h"

#include <Arduino.h>
#include <WiFi.h>
#include <esp_flash.h>
#include <esp_attr.h>
#include <esp_system.h>
#include <esp_image_format.h>
#include <esp_ota_ops.h>
#include <esp_timer.h>
#include <mbedtls/sha256.h>
#include <esp_rom_crc.h>
#include <hal/wdt_hal.h>
#include <soc/rtc.h>
#include <atomic>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace nodus {
namespace ota {
namespace {

enum class Action : uint8_t { Check, Install, Rollback, Source, Channel };
enum class Phase : uint8_t { None, Resolving, Downloading, BootSelected, Healthy, Installed, Returned, Failed, Cancelled };
enum class Gate : uint8_t { Idle, Open, Cancel, Sealed };
enum class Notice : uint8_t { None, Pending, Attempting, Queued, Unavailable };
struct Caller { uint8_t key[32]; uint64_t request; bool radio; };
struct Work { Action action; Caller caller; char arg[kSourceBytes]; };
struct App { Target target; uint32_t offset; };
struct Journal {
    uint32_t schema;
    Phase phase;
    Action action;
    Notice notice;
    Caller caller;
    char requested[32], reason[68];
    uint8_t identity[32];
    uint8_t rootPin[32];
    uint16_t configSchema;
    App previous, selected;
};
struct Options { uint32_t schema; bool preview; char source[kSourceBytes]; };
struct TrustRecord {
    uint32_t schema;
    storage::Trust floors;
    uint8_t roleHashes[4][32], revoked[16][32];
    uint32_t revokedCount;
};
struct View {
    Journal op;
    Options settings;
    char list[kMaxTargets * 33], check[96];
    bool ready;
    bool lastWasCheck, noticeArmed;
    Notice noticeOutcome;
    Caller activeCaller;
    Action activeAction;
    char activeArg[kSourceBytes];
    uint32_t running, boot, psramBytes;
    uint16_t configSchema;
};

portMUX_TYPE viewLock = portMUX_INITIALIZER_UNLOCKED;
View view{};
Journal op{}; // Single writer: OTA worker.
Options settings{};
QueueHandle_t queue = nullptr;
TaskHandle_t workerTask = nullptr;
std::atomic<Gate> gate{Gate::Idle};
std::atomic<uint32_t> heartbeat{0};
std::atomic<uint32_t> imageWritten{0}, imageTotal{0}, imageMinimumRam{UINT32_MAX};
std::atomic<bool> pendingBoot{false};
wdt_hal_context_t bootGuard{};
bool storageReady = false;
bool filesMounted = false;
Journal lastInstalled{};
TrustRecord trustRecord{};
constexpr uint32_t kApp0 = 0x10000, kSlot = 0x640000;
constexpr size_t kBlock = 2048;
roughtime::Interval clockUtc{};
uint64_t clockMono = 0;
// Only the OTA worker owns scheduling. No proof is carried across a reboot.
uint64_t nextClockTryMs = 0;
uint32_t clockBackoffMs = 30000;
bool automaticProofObtained = false;
roughtime::Interval handshakeUtc{}; // Accessible only on the OTA worker.
uint64_t handshakeDeadline = 0;
bool cancelled();

bool recoverClock() {
    int64_t latest;
    if (latestTime(latest)) return true;
    const uint64_t now = esp_timer_get_time() / 1000;
    if (now < nextClockTryMs || WiFi.status() != WL_CONNECTED) return false;
    roughtime::Interval acquired{};
    uint64_t measuredAt = 0;
    if (!roughtime::measure(acquired, measuredAt, cancelled) || acquired.lo < 1767225600) {
        nextClockTryMs = esp_timer_get_time() / 1000 + clockBackoffMs;
        clockBackoffMs = std::min<uint32_t>(clockBackoffMs * 2, 86400000);
        return latestTime(latest); // An authenticated owner may have provided time meanwhile.
    }
    portENTER_CRITICAL(&viewLock);
    if (clockMono <= measuredAt) { clockUtc = acquired; clockMono = measuredAt; }
    portEXIT_CRITICAL(&viewLock);
    automaticProofObtained = true;
    clockBackoffMs = 30000;
    nextClockTryMs = 0;
    return latestTime(latest);
}

const char* phaseName(Phase p) {
    switch (p) {
        case Phase::None: return "idle";
        case Phase::Resolving: return "checking";
        case Phase::Downloading: return "downloading";
        case Phase::BootSelected: return "awaiting first boot";
        case Phase::Healthy: return "local health verified";
        case Phase::Installed: return "installed";
        case Phase::Returned: return "previous application restored";
        case Phase::Cancelled: return "cancelled";
        default: return "failed";
    }
}
const char* noticeName(Notice value) {
    switch (value) {
        case Notice::Pending: return "; notification pending";
        case Notice::Attempting: return "; notification unconfirmed";
        case Notice::Queued: return "; notification queued, no ACK";
        case Notice::Unavailable: return "; notification unavailable";
        default: return "";
    }
}
void describe(const Journal& state, char* dest, size_t cap, bool shortNotice = false) {
    const char* notice = shortNotice ? "" : noticeName(state.notice);
    // On a rejected boot, selected still identifies the attempted image.
    if (state.phase == Phase::Returned && state.reason[0]) {
        snprintf(dest,cap,"restored %s (rejected %s)%s%s%s",state.previous.target.version,
                 state.selected.target.version,shortNotice ? "" : " ",shortNotice ? "" : state.reason,notice);
        return;
    }
    const char* reason = shortNotice || state.phase == Phase::BootSelected || state.phase == Phase::Healthy
        ? "" : state.reason;
    snprintf(dest,cap,"%s %s%s%s%s",phaseName(state.phase),state.selected.target.version,
             reason[0] ? ": " : "",reason,notice);
}
void checkStatus(const char* status) {
    portENTER_CRITICAL(&viewLock);
    view.lastWasCheck = true;
    strlcpy(view.check,status,sizeof(view.check));
    portEXIT_CRITICAL(&viewLock);
}
bool writeBlob(const char* key, const void* value, size_t bytes) {
    return storageReady && writeRecord(key,value,bytes);
}
template<class T> bool loadBlob(const char* key, T& value) {
    const auto state = readRecord(key,&value,sizeof(value));
    if (state == RecordRead::Empty) { value = {}; value.schema = 1; return true; }
    return state == RecordRead::Ok && value.schema == 1;
}
bool publish() {
    if (!writeBlob("operation",&op,sizeof(op))) {
        storageReady = false;
        portENTER_CRITICAL(&viewLock); view.ready = false; portEXIT_CRITICAL(&viewLock);
        checkStatus("could not save OTA state");
        return false;
    }
    portENTER_CRITICAL(&viewLock); view.op = op; portEXIT_CRITICAL(&viewLock);
    return true;
}
void finish(Phase phase, const char* reason) {
    op.phase = phase;
    strlcpy(op.reason,reason,sizeof(op.reason));
    op.notice = op.caller.radio ? Notice::Pending : Notice::None;
    publish();
}
uint32_t mono() { return static_cast<uint32_t>(esp_timer_get_time()/1000); }
bool cancelled() { return gate.load() == Gate::Cancel; }
bool seal() { Gate open = Gate::Open; return gate.compare_exchange_strong(open,Gate::Sealed); }

bool digestFlash(uint32_t offset, size_t bytes, uint8_t (&out)[32]) {
    uint8_t part[kBlock];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    bool ok = mbedtls_sha256_starts_ret(&sha,0) == 0;
    for (size_t pos=0; ok && pos<bytes;) {
        const size_t n = std::min(sizeof(part),bytes-pos);
        ok = esp_flash_read(esp_flash_default_chip,part,offset+pos,n) == ESP_OK &&
             mbedtls_sha256_update_ret(&sha,part,n) == 0;
        pos += n;
    }
    ok = ok && !mbedtls_sha256_finish_ret(&sha,out);
    mbedtls_sha256_free(&sha);
    return ok;
}
bool pinnedFlash(uint32_t offset, size_t bytes, const char* pin) {
    uint8_t actual[32], expected[32];
    return fromHex(pin,expected,32) && digestFlash(offset,bytes,actual) && !memcmp(actual,expected,32);
}
bool selectedRecord(uint32_t address, bool trial, bool* rejected) {
    uint32_t highest = 0, selected = 0, failed = 0;
    for (uint32_t off : {0xe000U,0xf000U}) {
        esp_ota_select_entry_t record{};
        if (esp_flash_read(esp_flash_default_chip,&record,off,sizeof(record)) != ESP_OK) return false;
        if (record.ota_seq == UINT32_MAX && record.crc == UINT32_MAX) continue; // erased sector
        if (!record.ota_seq || record.ota_seq == UINT32_MAX ||
            record.crc != esp_rom_crc32_le(UINT32_MAX,reinterpret_cast<const uint8_t*>(&record.ota_seq),4)) {
            if (rejected) return false; // no inference from a torn activation record
            continue;
        }
        if (record.ota_state == ESP_OTA_IMG_ABORTED || record.ota_state == ESP_OTA_IMG_INVALID) {
            if (kApp0+((record.ota_seq-1)%2)*kSlot != address) failed = record.ota_seq;
            continue;
        }
        if (record.ota_seq > highest) { highest = record.ota_seq; selected = record.ota_state; }
    }
    if (!highest || kApp0+((highest-1)%2)*kSlot != address) return false;
    if (rejected) *rejected = failed > highest;
    return trial ? selected == ESP_OTA_IMG_PENDING_VERIFY && esp_ota_check_rollback_is_possible() :
        selected == ESP_OTA_IMG_VALID || selected == ESP_OTA_IMG_UNDEFINED;
}
bool bootContract(bool trial=false, bool* rejected=nullptr) {
    const auto* running = esp_ota_get_running_partition();
    const auto* next = esp_ota_get_next_update_partition(nullptr);
    const auto* boot = esp_ota_get_boot_partition();
    return running && next && boot && running->address == boot->address && running->size == kSlot && next->size == kSlot &&
        ((running->address == kApp0 && next->address == kApp0+kSlot) || (next->address == kApp0 && running->address == kApp0+kSlot)) &&
        selectedRecord(running->address,trial,rejected) &&
        pinnedFlash(0,15104,"2a71d69b471e20c2bac7fb469f3c6a807b3ebee780e348e5889db0da849ca363") &&
        pinnedFlash(0x8000,3072,"d53a34170677cfed8ab278aea3c925fd7842ba6829428c1f6743df895a4bc475");
}
bool describeApp(const esp_partition_t* partition, App& app) {
    if (!partition || partition->size != kSlot) return false;
    esp_app_desc_t desc{};
    esp_image_metadata_t meta{};
    const esp_partition_pos_t position{partition->address,partition->size};
    if (esp_ota_get_partition_description(partition,&desc) != ESP_OK || desc.secure_version ||
        memcmp(desc.project_name,"Nodus",6) || !desc.version[0] || !memchr(desc.version,0,sizeof(desc.version)) ||
        esp_image_verify(ESP_IMAGE_VERIFY_SILENT,&position,&meta) != ESP_OK || !meta.image_len || meta.image_len > kMaxImage) return false;
    app = {};
    app.offset = partition->address;
    app.target.bytes = meta.image_len;
    strlcpy(app.target.version,desc.version,sizeof(app.target.version));
    return digestFlash(app.offset,app.target.bytes,app.target.hash);
}
bool same(const App& a, const App& b) {
    return a.offset == b.offset && a.target.bytes == b.target.bytes &&
        !strcmp(a.target.version,b.target.version) && !memcmp(a.target.hash,b.target.hash,32);
}
struct Memory { uint8_t* out; size_t written; };
bool collect(void* ctx, const uint8_t* bytes, size_t len) {
    auto& buffer = *static_cast<Memory*>(ctx);
    memcpy(buffer.out+buffer.written,bytes,len); buffer.written += len;
    return true;
}
bool metadata(void*, const char* path, uint8_t* out, size_t cap, size_t& n) {
    Memory buffer{out,0};
    TransferTrace trace;
    return download(settings.source,path,cap,0,collect,&buffer,cancelled,n,trace);
}
const char* catalog(Device& device, Catalog& catalog) {
    int64_t utc;
    if (!validSource(settings.source)) return "set an HTTPS release catalog first";
    if (!publisherRootBytes) return "publisher root unavailable";
    if (!recoverClock() || !latestTime(utc)) return "trusted time unavailable";
    if (!alpha::otaDevice(device) || !bootContract()) return "hardware, boot or configuration contract differs";
    portENTER_CRITICAL(&viewLock);
    view.psramBytes = device.board.psram;
    view.configSchema = device.board.schema;
    portEXIT_CRITICAL(&viewLock);
    const auto* err = readCatalog(publisherRoot,publisherRootBytes,metadata,nullptr,device.floors,utc,device.board,catalog);
    if (err) return err;
    if (!latestTime(utc) || utc >= catalog.expires) return "catalog expired during verification";
    TrustRecord next = trustRecord;
    const uint32_t previous[] = {next.floors.root,next.floors.timestamp,next.floors.snapshot,next.floors.targets};
    const uint32_t stored[] = {device.floors.root,device.floors.timestamp,device.floors.snapshot,device.floors.targets};
    const uint32_t incoming[] = {catalog.floors.root,catalog.floors.timestamp,catalog.floors.snapshot,catalog.floors.targets};
    for (size_t i=0; i<4; ++i) {
        if (stored[i] > previous[i] || incoming[i] < previous[i] ||
            (previous[i] == incoming[i] && memcmp(next.roleHashes[i],catalog.roleHashes[i],32)))
            return "trusted catalog history differs";
    }
    next.floors = catalog.floors;
    memcpy(next.roleHashes,catalog.roleHashes,sizeof(next.roleHashes));
    for (size_t i=0; i<catalog.count; ++i) {
        auto& t = catalog.targets[i];
        bool known = false;
        for (size_t j=0; j<next.revokedCount; ++j) known |= !memcmp(next.revoked[j],t.hash,32);
        if (t.revoked && !known) {
            if (next.revokedCount == 16) return "revocation history full";
            memcpy(next.revoked[next.revokedCount++],t.hash,32);
        }
        if (known || t.revoked) t.available = false;
        for (const Target* old : {&lastInstalled.selected.target,&op.selected.target})
            if (old->order && !memcmp(t.hash,old->hash,32) && memcmp(t.descriptor,old->descriptor,32))
                return "known release descriptor changed";
    }
    if (memcmp(&next,&trustRecord,sizeof(next))) {
        if (!writeBlob("catalog",&next,sizeof(next))) return "could not save catalog history";
        trustRecord = next;
    }
    if (!alpha::otaTrust(catalog.floors,device.trustRevision)) return "trust floors could not be saved";
    return nullptr;
}

const Target* select(const Catalog& c, const char* version) {
    const Target* best = nullptr;
    for (size_t i=0; i<c.count; ++i) {
        const auto& t = c.targets[i];
        if (!t.available || (t.preview && !settings.preview) || (*version && strcmp(t.version,version))) continue;
        if (!best || t.order > best->order) best = &t;
    }
    return best;
}
void showList(const Catalog& c) {
    char text[sizeof(view.list)]{};
    for (size_t i=0; i<c.count; ++i) {
        const auto& t = c.targets[i];
        if (!t.available || (t.preview && !settings.preview)) continue;
        if (strlen(text)+strlen(t.version)+3 >= sizeof(text)) { strlcat(text," ...",sizeof(text)); break; }
        if (*text) strlcat(text,", ",sizeof(text));
        strlcat(text,t.version,sizeof(text));
    }
    portENTER_CRITICAL(&viewLock);
    strlcpy(view.list,*text ? text : "no compatible releases",sizeof(view.list));
    portEXIT_CRITICAL(&viewLock);
}
struct StreamImage {
    esp_ota_handle_t handle;
    mbedtls_sha256_context digest;
    TransferTrace trace;
};
bool flash(void* ctx, const uint8_t* data, size_t n) {
    auto& image = *static_cast<StreamImage*>(ctx);
    const int hashed = mbedtls_sha256_update_ret(&image.digest,data,n);
    if (hashed) return image.trace.fail("hash-update", hashed);
    const auto wrote = esp_ota_write(image.handle,data,n);
    if (wrote != ESP_OK) return image.trace.fail("flash-write", wrote);
    imageMinimumRam.store(image.trace.minimumRam, std::memory_order_relaxed);
    imageWritten.fetch_add(n, std::memory_order_relaxed);
    return true;
}
bool fetchImage(const esp_partition_t* slot, const Target& t, char (&reason)[68]) {
    char hex[65], path[96];
    toHex(t.hash,32,hex);
    snprintf(path,sizeof(path),"blobs/sha256/%s/app.bin",hex);
    StreamImage image{};
    if (!t.bytes || t.bytes > slot->size) {
        strlcpy(reason,"image exceeds inactive slot",sizeof(reason));
        return false;
    }
    imageWritten.store(0);
    image.trace.sample(true);
    imageMinimumRam.store(image.trace.minimumRam);
    imageTotal.store(t.bytes);
    size_t received = 0;
    // The pinned IDF erases each sector as our ordered stream reaches it.
    auto error = esp_ota_begin(slot,OTA_WITH_SEQUENTIAL_WRITES,&image.handle);
    if (error != ESP_OK) {
        image.trace.fail("flash-begin", error);
    } else {
        mbedtls_sha256_init(&image.digest);
        const int start = mbedtls_sha256_starts_ret(&image.digest,0);
        bool ok = start == 0;
        if (!ok) image.trace.fail("hash-start", start);
        if (ok) ok = download(settings.source,path,t.bytes,t.bytes,flash,&image,cancelled,received,image.trace);
        if (ok) {
            uint8_t hash[32];
            const int finish = mbedtls_sha256_finish_ret(&image.digest,hash);
            if (finish || memcmp(hash,t.hash,32)) ok = image.trace.fail("image-sha256", finish);
        }
        mbedtls_sha256_free(&image.digest);
        if (ok) {
            error = esp_ota_end(image.handle);
            if (error != ESP_OK) ok = image.trace.fail("flash-end", error);
        } else esp_ota_abort(image.handle);
        if (ok) {
            image.trace.sample(true);
            imageMinimumRam.store(image.trace.minimumRam);
            imageTotal.store(0);
            return true;
        }
    }
    imageMinimumRam.store(image.trace.minimumRam);
    imageTotal.store(0);
    snprintf(reason,sizeof(reason),"%s err=%d bytes=%u ram=%u",image.trace.stage,image.trace.code,
             static_cast<unsigned>(received),static_cast<unsigned>(image.trace.minimumRam));
    return false;
}
bool allowedReturn(const Catalog& c, const App& current, const App& previous, int64_t utc) {
    for (size_t i=0; i<c.edgeCount; ++i) {
        const auto& e = c.edges[i];
        if (e.expires > utc && !memcmp(e.from,current.target.hash,32) && !memcmp(e.to,previous.target.hash,32)) {
            for (size_t j=0; j<c.count; ++j) if (c.targets[j].available && !memcmp(c.targets[j].hash,e.to,32)) return true;
        }
    }
    return false;
}

// The flash journal is the authority. RTC scratch only explains a rejected
// trial when the returning application understands the same layout.
enum class Step : uint32_t {
    Startup, Worker, Journal, Network, Device, Root, Contract, Schema, Identity, Image,
    Intent, Mark, ReadState, Valid, LastGood, Finish, Count
};
struct TrialTrace {
    uint32_t attempt;
    Step step;
    int32_t error;
    uint32_t checksum;
};
RTC_NOINIT_ATTR TrialTrace trace;
uint32_t attemptId() {
    uint32_t crc = esp_rom_crc32_le(UINT32_MAX,op.previous.target.hash,kDigest);
    crc = esp_rom_crc32_le(crc,op.selected.target.hash,kDigest);
    return esp_rom_crc32_le(crc,reinterpret_cast<const uint8_t*>(op.reason),strlen(op.reason));
}
uint32_t traceCrc(const TrialTrace& value) {
    return esp_rom_crc32_le(0x4e440801,reinterpret_cast<const uint8_t*>(&value),offsetof(TrialTrace,checksum));
}
void stage(Step step, int32_t error = ESP_OK) {
    trace.step = step;
    trace.error = error;
    trace.checksum = traceCrc(trace);
}
bool rejectedReason(char (&reason)[68]) {
    const char* const names[] = {"startup","worker","journal","network","device","root","contract",
        "schema","identity","image","intent","mark","read-state","valid","last-good","finish"};
    static_assert(sizeof(names)/sizeof(*names) == static_cast<size_t>(Step::Count),"missing OTA step");
    const auto reset = esp_reset_reason();
    const bool retained = reset != ESP_RST_POWERON && reset != ESP_RST_BROWNOUT &&
        !strncmp(op.reason,"trial-",6) && trace.attempt == attemptId() &&
        trace.step < Step::Count && trace.checksum == traceCrc(trace);
    char id[9];
    toHex(op.selected.target.hash,4,id);
    if (retained) {
        snprintf(reason,sizeof(reason),"%.8s %s err=%d reset=%d",id,names[static_cast<size_t>(trace.step)],
                 int(trace.error),int(reset));
    } else {
        snprintf(reason,sizeof(reason),"%.8s no trace reset=%d",id,int(reset));
    }
    // The same ABORTED sector can outlive an earlier attempt. Startup is
    // written by the installer, Worker or later by the trial application.
    return op.phase == Phase::Healthy || (retained && trace.step != Step::Startup) ||
        (!strncmp(op.reason,"trial-",6) && strlen(op.reason) == 14);
}

const char* install(const Work& work, Device& device, Catalog& c, char (&failure)[68]) {
    const auto* running = esp_ota_get_running_partition();
    const auto* slot = esp_ota_get_next_update_partition(nullptr);
    int64_t utc;
    if (!slot || !describeApp(running,op.previous) || !latestTime(utc)) return "running image unavailable";
    const bool returning = work.action == Action::Rollback;
    if (returning) {
        uint8_t root[32];
        if (mbedtls_sha256_ret(publisherRoot,publisherRootBytes,root,0) || memcmp(root,lastInstalled.rootPin,32))
            return "return publisher differs";
        if (lastInstalled.phase != Phase::Installed || !same(op.previous,lastInstalled.selected) || lastInstalled.configSchema != device.board.schema ||
            memcmp(lastInstalled.identity,device.identity,32) || !describeApp(slot,op.selected) || !same(lastInstalled.previous,op.selected) ||
            !allowedReturn(c,op.previous,op.selected,utc)) return "no verified compatible return";
    } else {
        const auto* selected = select(c,work.arg);
        if (!selected) return "no compatible release";
        if (!memcmp(selected->hash,op.previous.target.hash,32)) return "selected image already installed";
        // A catalog entry for the running binary supplies the signed ordering floor.
        uint32_t order = 0;
        for (size_t i=0; i<c.count; ++i)
            if (!memcmp(c.targets[i].hash,op.previous.target.hash,32) && !strcmp(op.previous.target.version,c.targets[i].version)) order = c.targets[i].order;
        if (!order || selected->order <= order || precedence(selected->version,op.previous.target.version) <= 0)
            return "upgrade order or installed release not verified";
        op.previous.target.order = order;
        op.selected.offset = slot->address;
        op.selected.target = *selected;
    }
    memcpy(op.identity,device.identity,32);
    if (mbedtls_sha256_ret(publisherRoot,publisherRootBytes,op.rootPin,0)) return "publisher root unavailable";
    op.configSchema = device.board.schema;
    op.phase = Phase::Downloading;
    if (!publish() || cancelled()) return "operation interrupted";
    if (!returning && !fetchImage(slot,op.selected.target,failure)) return failure;
    App written{};
    if (!describeApp(slot,written)) return "flash readback failed";
    if (!same(written,op.selected)) return "flash descriptor, length or SHA differs";
    // Re-fetch revocation/expiry after a potentially slow download. Keep the originally pinned target.
    Device fresh{};
    const auto* err = catalog(fresh,c);
    if (err || fresh.board.schema != op.configSchema || memcmp(fresh.identity,op.identity,32) || !latestTime(utc) ||
        utc >= c.expires || (returning && !allowedReturn(c,op.previous,op.selected,utc))) return err ? err : "selection expired";
    const auto* final = select(c,op.selected.target.version);
    if (!final || final->bytes != op.selected.target.bytes || memcmp(final->hash,op.selected.target.hash,32) ||
        (!returning && (final->order != op.selected.target.order ||
                        memcmp(final->descriptor,op.selected.target.descriptor,32)))) return "selected release changed";
    bool priorRejection = false;
    if (!selectedRecord(running->address,false,&priorRejection)) return "activation records unavailable";
    if (!seal()) return "cancelled";
    op.phase = Phase::BootSelected;
    snprintf(op.reason,sizeof(op.reason),"trial-%08lx%s",static_cast<unsigned long>(esp_random()),
             priorRejection ? "-prior" : "");
    trace.attempt = attemptId();
    stage(Step::Startup);
    if (!publish()) return "boot intent could not be saved";
    if (esp_ota_set_boot_partition(slot) != ESP_OK) return "boot selection failed";
    esp_restart();
    return "restart failed";
}

void runWork(const Work& work) {
    if (work.action == Action::Source || work.action == Action::Channel) {
        Options next = settings;
        if (work.action == Action::Source) strlcpy(next.source,work.arg,sizeof(next.source));
        else next.preview = !strcmp(work.arg,"preview");
        if (!writeBlob("options",&next,sizeof(next))) { checkStatus("settings write failed"); return; }
        settings = next;
        portENTER_CRITICAL(&viewLock); view.settings = settings; view.list[0] = 0; portEXIT_CRITICAL(&viewLock);
        checkStatus("settings saved");
        return;
    }
    if (work.action != Action::Check) {
        portENTER_CRITICAL(&viewLock);
        view.lastWasCheck = view.noticeArmed = false;
        view.noticeOutcome = Notice::None;
        portEXIT_CRITICAL(&viewLock);
        op = {}; op.schema = 1; op.action = work.action; op.caller = work.caller; op.phase = Phase::Resolving;
        strlcpy(op.requested,work.arg,sizeof(op.requested));
        if (!publish()) return;
    }
    Device device{};
    Catalog contents{};
    const char* err = catalog(device,contents);
    if (!err) showList(contents);
    char failure[sizeof(op.reason)]{};
    if (work.action != Action::Check && !err) err = install(work,device,contents,failure);
    if (work.action == Action::Check) {
        if (err || cancelled()) {
            portENTER_CRITICAL(&viewLock); view.list[0] = 0; portEXIT_CRITICAL(&viewLock);
        }
        checkStatus(cancelled() ? "catalog check cancelled" : err ? err : "catalog verified");
    }
    else finish(cancelled() ? Phase::Cancelled : Phase::Failed,cancelled() ? "" : err);
}

void stopGuard() {
    wdt_hal_write_protect_disable(&bootGuard);
    wdt_hal_disable(&bootGuard);
    wdt_hal_write_protect_enable(&bootGuard);
    pendingBoot.store(false);
}
// BootSelected and Healthy are durable intents. Only the bootloader's
// read-back of VALID permits committing the new last_good.
void completeValid() {
    const auto outcome = op.action == Action::Rollback ? Phase::Returned : Phase::Installed;
    if (lastInstalled.phase != outcome || !same(lastInstalled.selected,op.selected) ||
        !same(lastInstalled.previous,op.previous) || lastInstalled.caller.request != op.caller.request ||
        memcmp(lastInstalled.rootPin,op.rootPin,32) || memcmp(lastInstalled.identity,op.identity,32) ||
        lastInstalled.configSchema != op.configSchema) {
        Journal confirmed = op;
        confirmed.phase = outcome;
        confirmed.reason[0] = 0;
        stage(Step::LastGood);
        if (!writeBlob("last_good",&confirmed,sizeof(confirmed))) {
            stage(Step::LastGood,ESP_FAIL);
            storageReady = false;
            checkStatus("valid image; last_good write failed; restart to reconcile");
            return;
        }
        lastInstalled = confirmed;
    }
    stage(Step::Finish);
    finish(outcome,"");
    if (storageReady) trace = {};
    else checkStatus("valid image; final journal write failed; restart to reconcile");
}

Step trialCheck(const esp_partition_t* running, const Device& device) {
    uint8_t root[32];
    stage(Step::Root);
    if (!publisherRootBytes || mbedtls_sha256_ret(publisherRoot,publisherRootBytes,root,0) ||
        memcmp(root,op.rootPin,32)) return Step::Root;
    stage(Step::Contract);
    if (!bootContract(true)) return Step::Contract;
    if (device.board.schema != op.configSchema) return Step::Schema;
    if (memcmp(op.identity,device.identity,32)) return Step::Identity;
    stage(Step::Image);
    App current{};
    if (!describeApp(running,current) || !same(current,op.selected)) return Step::Image;
    return Step::Count;
}

uint8_t markAttempts = 0;
void bootResult() {
    const auto* running = esp_ota_get_running_partition();
    if (!storageReady) return;
    if (!running) {
        if (pendingBoot.load()) stage(Step::ReadState,ESP_ERR_INVALID_STATE);
        storageReady = false;
        checkStatus("running OTA slot unavailable");
        return;
    }
    if (pendingBoot.load()) {
        // Never feed or extend the 30 s hardware deadline. All transient
        // readiness failures below are retried by the worker, without writes.
        if ((op.phase != Phase::BootSelected && op.phase != Phase::Healthy) ||
            op.selected.offset != running->address) {
            stage(Step::Journal,ESP_ERR_INVALID_STATE);
            return;
        }
        esp_ota_img_states_t state;
        const auto read = esp_ota_get_state_partition(running,&state);
        if (read != ESP_OK) { stage(Step::ReadState,read); return; }
        if (state == ESP_OTA_IMG_VALID && op.phase == Phase::Healthy) {
            stopGuard();
            completeValid();
            return;
        }
        if (markAttempts >= 3) return;
        if (state != ESP_OTA_IMG_PENDING_VERIFY) { stage(Step::ReadState,ESP_ERR_INVALID_STATE); return; }
        stage(Step::Network);
        const uint32_t first = heartbeat.load();
        if (!first) return;
        vTaskDelay(pdMS_TO_TICKS(350));
        const uint32_t next = heartbeat.load();
        if (next == first || mono()-next > 2500) return;
        stage(Step::Device);
        Device device{};
        if (!alpha::otaDevice(device)) { stage(Step::Device,ESP_ERR_INVALID_STATE); return; }
        const auto invalid = trialCheck(running,device);
        if (invalid != Step::Count) {
            stage(invalid,ESP_ERR_INVALID_STATE);
            const auto failed = esp_ota_mark_app_invalid_rollback_and_reboot();
            stage(invalid,failed);
            storageReady = false;
            return;
        }
        if (op.phase == Phase::BootSelected) {
            stage(Step::Intent);
            op.phase = Phase::Healthy;
            if (!publish()) { stage(Step::Intent,ESP_FAIL); return; }
        }
        ++markAttempts;
        stage(Step::Mark);
        const auto result = esp_ota_mark_app_valid_cancel_rollback();
        const auto checked = esp_ota_get_state_partition(running,&state);
        if (checked != ESP_OK) { stage(Step::ReadState,checked); return; }
        if (state != ESP_OTA_IMG_VALID) {
            stage(Step::Mark,result != ESP_OK ? result : ESP_ERR_INVALID_STATE);
            return;
        }
        stage(Step::Valid);
        stopGuard();
        completeValid();
        return;
    }
    if (op.phase == Phase::BootSelected || op.phase == Phase::Healthy) {
        App current{};
        esp_ota_img_states_t state;
        const auto* other = esp_ota_get_next_update_partition(nullptr);
        bool rejected = false;
        const bool currentKnown = describeApp(running,current) && bootContract(false,&rejected);
        if (op.phase == Phase::Healthy && currentKnown && same(current,op.selected) &&
            esp_ota_get_state_partition(running,&state) == ESP_OK && state == ESP_OTA_IMG_VALID) {
            completeValid();
        } else if (currentKnown && same(current,op.previous) && other && other->address == op.selected.offset &&
                   (rejected || op.phase == Phase::BootSelected)) {
            if (rejected) {
                char reason[68];
                if (rejectedReason(reason)) finish(Phase::Returned,reason);
                else finish(Phase::Failed,"old rejection present; activation unconfirmed");
            } else {
                // Power was lost after persisting the intent, before changing otadata.
                finish(Phase::Failed,"interrupted before slot selection");
            }
            if (storageReady) trace = {};
        } else {
            // A read failure must not overwrite an intent that a reboot can resolve.
            storageReady = false;
            checkStatus("OTA boot state unresolved; inspect slots before retry");
        }
    } else if (op.phase == Phase::Resolving || op.phase == Phase::Downloading) {
        finish(Phase::Failed,"interrupted before activation");
    }
}
void advanceNotice() {
    if (op.notice == Notice::Pending) {
        // Consume this operation's one delivery attempt durably before radio can take it.
        op.notice = Notice::Attempting;
        if (publish()) {
            portENTER_CRITICAL(&viewLock); view.noticeArmed = true; portEXIT_CRITICAL(&viewLock);
        }
    } else if (op.notice == Notice::Attempting) {
        portENTER_CRITICAL(&viewLock);
        const auto outcome = view.noticeOutcome;
        view.noticeOutcome = Notice::None;
        portEXIT_CRITICAL(&viewLock);
        if (outcome != Notice::None) { op.notice = outcome; publish(); }
    }
}
void worker(void*) {
    const auto* running = esp_ota_get_running_partition();
    const auto* boot = esp_ota_get_boot_partition();
    if (pendingBoot.load()) stage(Step::Journal);
    portENTER_CRITICAL(&viewLock); view.running = running ? running->address : 0; view.boot = boot ? boot->address : 0; portEXIT_CRITICAL(&viewLock);
    storageReady = filesMounted && loadBlob("operation",op) &&
        loadBlob("options",settings) && loadBlob("last_good",lastInstalled) && loadBlob("catalog",trustRecord) &&
        trustRecord.revokedCount <= 16 && memchr(settings.source,0,sizeof(settings.source)) &&
        memchr(op.reason,0,sizeof(op.reason)) && memchr(op.requested,0,sizeof(op.requested)) &&
        memchr(op.selected.target.version,0,sizeof(op.selected.target.version)) &&
        memchr(op.previous.target.version,0,sizeof(op.previous.target.version)) &&
        memchr(lastInstalled.selected.target.version,0,sizeof(lastInstalled.selected.target.version)) &&
        memchr(lastInstalled.previous.target.version,0,sizeof(lastInstalled.previous.target.version));
    if (!storageReady && pendingBoot.load()) stage(Step::Journal,ESP_FAIL);
    if (storageReady) {
        static_assert(sizeof(publisherDefaultSource) <= sizeof(settings.source), "catalog base exceeds options storage");
        if (!settings.source[0]) strlcpy(settings.source, publisherDefaultSource, sizeof(settings.source));
        bootResult();
        while (pendingBoot.load()) { vTaskDelay(pdMS_TO_TICKS(250)); bootResult(); }
        portENTER_CRITICAL(&viewLock);
        view.op = op; view.settings = settings; view.ready = storageReady;
        portEXIT_CRITICAL(&viewLock);
    }
    for (;;) {
        if (storageReady) advanceNotice();
        Work work{};
        if (xQueueReceive(queue,&work,pdMS_TO_TICKS(250)) == pdTRUE) {
            if (storageReady) runWork(work);
            gate.store(Gate::Idle);
        } else if (storageReady && publisherRootBytes && validSource(settings.source)
                   && !automaticProofObtained && gate.load() == Gate::Idle) {
            recoverClock();
        }
    }
}

bool sameCaller(const Caller& a, const uint8_t* key, uint64_t request) {
    return a.request == request && a.radio == bool(key) && (!key || !memcmp(a.key,key,32));
}

} // namespace

bool operationActive() { return pendingBoot.load() || gate.load() != Gate::Idle; }

void start(bool fsMounted) {
    filesMounted = fsMounted;
    queue = xQueueCreate(1,sizeof(Work));
    // Share core 0 with the HTTPS server during signature checks and Flash I/O.
    if (queue && xTaskCreatePinnedToCore(worker,"nodus_ota",12288,nullptr,tskIDLE_PRIORITY,&workerTask,0) != pdPASS) workerTask = nullptr;
}
void networkHeartbeat() { heartbeat.store(mono()); }
bool onUpdateWorker() { return xTaskGetCurrentTaskHandle() == workerTask; }
void ownerTime(uint64_t utc, uint64_t ms) {
    if (utc < 1767225600 || utc > INT32_MAX - 5) return;
    const auto seconds = static_cast<int64_t>(utc);
    portENTER_CRITICAL(&viewLock);
    clockUtc = {seconds - 5, seconds + 5};
    clockMono = ms;
    portEXIT_CRITICAL(&viewLock);
}
static bool timeBounds(uint64_t now, uint32_t forwardMs, roughtime::Interval& bounds) {
    portENTER_CRITICAL(&viewLock);
    const auto origin = clockUtc;
    const auto at = clockMono;
    portEXIT_CRITICAL(&viewLock);
    roughtime::Interval start{}, end{};
    if (now < at || !roughtime::advance(origin, now - at, start)
        || !roughtime::advance(origin, now - at + forwardMs, end)) return false;
    bounds = {start.lo, end.hi};
    return true;
}
bool latestTime(int64_t& utc) {
    roughtime::Interval bounds{};
    if (!timeBounds(esp_timer_get_time()/1000, 0, bounds)) return false;
    utc = bounds.hi;
    return true;
}
bool beginTlsHandshake(uint32_t timeoutMs) {
    const uint64_t now = esp_timer_get_time()/1000;
    handshakeDeadline = 0;
    if (!timeBounds(now, timeoutMs, handshakeUtc)) return false;
    handshakeDeadline = now + timeoutMs;
    return true;
}
bool handshakeTime(bool upper, int64_t& utc) {
    if (!handshakeDeadline || static_cast<uint64_t>(esp_timer_get_time()/1000) > handshakeDeadline) return false;
    utc = upper ? handshakeUtc.hi : handshakeUtc.lo;
    return true;
}
bool endTlsHandshake() {
    int64_t latest;
    const bool valid = handshakeTime(true, latest);
    handshakeDeadline = 0;
    return valid;
}
bool previousResult(const char* line, const uint8_t* key, uint64_t request, char* reply, size_t cap) {
    if (!request) return false;
    char trimmed[160];
    line = commandText(line,trimmed);
    const bool rollback = !strcmp(line,"ota rollback");
    if (!rollback && strcmp(line,"update install") && strncmp(line,"update install ",15)) return false;
    const Action action = rollback ? Action::Rollback : Action::Install;
    const char* arg = rollback || !line[14] ? "" : line+15;
    portENTER_CRITICAL(&viewLock);
    const bool saved = view.op.phase != Phase::None && view.op.action == action &&
        sameCaller(view.op.caller,key,request) && !strcmp(view.op.requested,arg);
    const bool queued = gate.load() != Gate::Idle && view.activeAction == action &&
        sameCaller(view.activeCaller,key,request) && !strcmp(view.activeArg,arg);
    if (saved) describe(view.op,reply,cap);
    else if (queued) strlcpy(reply,"queued; use update status",cap);
    portEXIT_CRITICAL(&viewLock);
    return saved || queued;
}
void transferProgress(uint32_t& written, uint32_t& total, uint32_t& minimumRam) {
    total = imageTotal.load();
    minimumRam = imageMinimumRam.load();
    written = total ? std::min(total,imageWritten.load()) : 0;
}

bool command(const char* line, const uint8_t* key, uint64_t request, char* reply, size_t cap, bool replayOnly) {
    // MeshCore companions can prepend a three-byte correlation tag to a CLI command.
    // The tag belongs to the reply envelope, not to the stored operation.
    if (key) {
        while (*line == ' ') ++line;
        if (strlen(line) > 4 && line[2] == '|') {
            if (cap <= 3 || !access::hexDigit(line[0]) || !access::hexDigit(line[1])) return false;
            memcpy(reply, line, 3);
            line += 3;
            reply += 3;
            cap -= 3;
        }
    }
    if (previousResult(line,key,request,reply,cap)) return true;
    char trimmed[160];
    line = commandText(line,trimmed);
    Work work{};
    const bool listing = !strcmp(line,"update list"), status = !strcmp(line,"update status");
    if (!strcmp(line,"update check")) work.action = Action::Check;
    else if (!strcmp(line,"ota rollback")) work.action = Action::Rollback;
    else if (!strcmp(line,"update install") || !strncmp(line,"update install ",15)) {
        const char* version = line[14] ? line+15 : "";
        if ((line[14] && !*version) || strlen(version) >= sizeof(op.requested) || strchr(version,' ')) {
            strlcpy(reply,"invalid release version",cap); return true;
        }
        work.action = Action::Install; strlcpy(work.arg,version,sizeof(work.arg));
    } else if (!strncmp(line,"set update.source ",18)) {
        if (!validSource(line+18)) { strlcpy(reply,"expected HTTPS catalog base without a query",cap); return true; }
        work.action = Action::Source; strlcpy(work.arg,line+18,sizeof(work.arg));
    } else if (!strncmp(line,"set update.channel ",19)) {
        if (strcmp(line+19,"normal") && strcmp(line+19,"preview")) { strlcpy(reply,"expected normal or preview",cap); return true; }
        work.action = Action::Channel; strlcpy(work.arg,line+19,sizeof(work.arg));
    } else if (!strncmp(line,"set update.policy ",18)) {
        strlcpy(reply,!strcmp(line+18,"0") ? "manual (0)" : "automatic installation unavailable",cap); return true;
    } else if (!strncmp(line,"set update.interval ",20) || !strcmp(line,"get update.interval")) {
        strlcpy(reply,"periodic checks unavailable; use update check",cap); return true;
    } else if (!strcmp(line,"get update.policy")) { strlcpy(reply,"manual (0)",cap); return true; }
    else if (!strcmp(line,"get ota.state")) {
        portENTER_CRITICAL(&viewLock);
        const auto running = view.running, boot = view.boot, psram = view.psramBytes;
        const auto schema = view.configSchema;
        portEXIT_CRITICAL(&viewLock);
        snprintf(reply,cap,"running=0x%lx boot=0x%lx pending=%u root=%s",static_cast<unsigned long>(running),
                 static_cast<unsigned long>(boot),pendingBoot.load(),publisherRootBytes ? "pinned" : "missing");
        const size_t used = strlen(reply);
        if (schema && used < cap) {
            snprintf(reply+used,cap-used," psram=%lu schema=%u",static_cast<unsigned long>(psram),unsigned(schema));
        }
        return true;
    } else if (!strcmp(line,"update cancel")) {
        if (replayOnly) { strlcpy(reply,"use update status",cap); return true; }
        portENTER_CRITICAL(&viewLock);
        const bool owner = key ? view.activeCaller.radio && !memcmp(key,view.activeCaller.key,32) : !view.activeCaller.radio;
        Gate open = Gate::Open;
        const bool cancellable = view.activeAction == Action::Install || view.activeAction == Action::Check || view.activeAction == Action::Rollback;
        const bool accepted = owner && cancellable && gate.compare_exchange_strong(open,Gate::Cancel);
        const bool idle = gate.load() == Gate::Idle;
        portEXIT_CRITICAL(&viewLock);
        strlcpy(reply,idle ? "no active operation" : !owner ? "different operation owner" : !cancellable ? "too late to cancel" : accepted || open == Gate::Cancel ? "cancellation requested" :
            open == Gate::Sealed ? "too late to cancel" : "no active operation",cap);
        return true;
    } else if (!listing && !status && strcmp(line,"get update.source") && strcmp(line,"get update.channel")) return false;

    portENTER_CRITICAL(&viewLock);
    const bool ready = view.ready;
    if (status) {
        if (!ready) strlcpy(reply,view.check[0] ? view.check : "OTA state unavailable",cap);
        else if (!view.lastWasCheck && view.op.phase != Phase::None) describe(view.op,reply,cap);
        else strlcpy(reply,view.check[0] ? view.check : "idle",cap);
    } else if (listing) {
        const size_t size = strlcpy(reply,view.list[0] ? view.list : view.check[0] ? view.check : "use update check first",cap);
        if (size >= cap && cap > 12) {
            reply[cap-12] = 0;
            char* last = strrchr(reply,',');
            if (last) *last = 0;
            strlcat(reply," ... WebUI",cap);
        }
    }
    else if (!strcmp(line,"get update.source")) strlcpy(reply,view.settings.source[0] ? view.settings.source : "unset",cap);
    else if (!strcmp(line,"get update.channel")) strlcpy(reply,view.settings.preview ? "preview" : "normal",cap);
    portEXIT_CRITICAL(&viewLock);
    if (listing || status || !strncmp(line,"get ",4)) return true;
    if (replayOnly) { strlcpy(reply,"no saved result for this request",cap); return true; }
    if (!ready || !workerTask) { strlcpy(reply,"OTA state unavailable",cap); return true; }
    if (!request) { strlcpy(reply,"missing request identifier",cap); return true; }
    work.caller.radio = key != nullptr; work.caller.request = request;
    if (key) memcpy(work.caller.key,key,32);
    if (access::busy()) { strlcpy(reply,"settings busy",cap); return true; }
    Gate idle = Gate::Idle;
    portENTER_CRITICAL(&viewLock);
    const bool reserved = gate.compare_exchange_strong(idle,Gate::Open);
    const bool alreadyQueued = !reserved && view.activeAction == work.action && sameCaller(view.activeCaller,key,request) &&
        !strcmp(view.activeArg,work.arg);
    if (reserved) {
        view.activeCaller = work.caller;
        view.activeAction = work.action;
        strlcpy(view.activeArg,work.arg,sizeof(view.activeArg));
        view.lastWasCheck = true;
        strlcpy(view.check,work.action == Action::Check ? "checking catalog" : "queued; use update status",sizeof(view.check));
    }
    portEXIT_CRITICAL(&viewLock);
    if (!reserved) { strlcpy(reply,alreadyQueued ? "queued; use update status" : "another operation is active",cap); return true; }
    if (xQueueSend(queue,&work,0) != pdTRUE) { gate.store(Gate::Idle); strlcpy(reply,"worker unavailable",cap); return true; }
    strlcpy(reply,"queued; use update status",cap);
    return true;
}

bool pendingNotice(uint8_t (&key)[32], char (&text)[96], uint64_t& request) {
    portENTER_CRITICAL(&viewLock);
    if (!view.noticeArmed || view.op.notice != Notice::Attempting) { portEXIT_CRITICAL(&viewLock); return false; }
    view.noticeArmed = false;
    request = view.op.caller.request;
    memcpy(key,view.op.caller.key,32);
    const size_t prefix = strlcpy(text,"OTA ",sizeof(text));
    describe(view.op,text+prefix,sizeof(text)-prefix,true);
    portEXIT_CRITICAL(&viewLock);
    return true;
}
void noticeResult(const uint8_t (&key)[32], uint64_t request, bool queued) {
    portENTER_CRITICAL(&viewLock);
    if (view.op.notice == Notice::Attempting && sameCaller(view.op.caller,key,request))
        view.noticeOutcome = queued ? Notice::Queued : Notice::Unavailable;
    portEXIT_CRITICAL(&viewLock);
}
void armBootGuard() {
    const auto* running = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    if (running && esp_ota_get_state_partition(running,&state) == ESP_OK && state == ESP_OTA_IMG_PENDING_VERIFY) {
        pendingBoot.store(true);
        stage(Step::Worker);
        wdt_hal_init(&bootGuard,WDT_RWDT,0,false);
        wdt_hal_write_protect_disable(&bootGuard);
        wdt_hal_config_stage(&bootGuard,WDT_STAGE0,30 * rtc_clk_slow_freq_get_hz(),WDT_STAGE_ACTION_RESET_SYSTEM);
        wdt_hal_enable(&bootGuard);
        wdt_hal_feed(&bootGuard);
        wdt_hal_write_protect_enable(&bootGuard);
    }
}

} // namespace ota
} // namespace nodus

extern "C" bool verifyRollbackLater() {
    nodus::ota::armBootGuard();
    return true;
}
