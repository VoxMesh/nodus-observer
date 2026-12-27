#include "first_access.h"
#include <helpers/AdvertDataHelpers.h>
#include "../../examples/simple_repeater/MyMesh.h"
#include <SHA256.h>
#include <atomic>
#include <new>
#include <errno.h>
#include <math.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_timer.h>

namespace nodus {
namespace access {
namespace {

constexpr char fresh[] = "/spiffs/access.f";
constexpr char waiting[] = "/spiffs/access.w";
constexpr char sealed[] = "/spiffs/access.s";
struct Files { const char *current, *stage, *previous; };
constexpr Files prefs{"/spiffs/prefs.json", "/spiffs/prefs-web.tmp", "/spiffs/prefs-web.bak"};
constexpr Files contacts{"/spiffs/s_contacts", "/spiffs/acl.tmp", "/spiffs/acl.bak"};
constexpr size_t recordSize = 136;
constexpr size_t capacity = MAX_CLIENTS * recordSize;
static_assert(MAX_CLIENTS == 32 && PUB_KEY_SIZE == 32 && MAX_PATH_SIZE >= 64, "native ACL layout");

enum class Step : uint8_t { Idle, Reserved, Request, Prepare, Prepared, Commit, Done, Receipt };
enum class Job : uint8_t { Usb, Login, Permission, Web, Cli, Route };

std::atomic<Mode> state{Mode::Guard};
std::atomic<Step> step{Step::Idle};
bool blank, saved, webPending, webDone, webOk;
struct Stamp {
    size_t size;
    uint8_t hash[32];
};

struct Slot {
    Job job;
    bool webCli;
    Mode from;
    uint8_t key[32], actor[32], path[64], pathLen, hashSize, flags;
    uint32_t timestamp;
    bool flood, ok, uncertain;
    bool repeatWrite, repeatSaved, rotateAdmin;
    uint64_t repeatRevision;
    char reply[164];
    uint64_t deadline;
    NodeFields fields;
    Stamp oldPrefs, oldAcl, next;
    size_t used;
    uint8_t buffer[capacity];
};
Slot* slot;
char nonce[33];
Stamp context;
uint64_t expires;

void digest(const uint8_t* b, size_t n, Stamp& dest) {
    dest.size = n;
    SHA256 h;
    h.reset();
    h.update(b,n);
    h.finalize(dest.hash,sizeof(dest.hash));
}

// VFS is used here because Arduino File::close() cannot report an error.
bool absent(const char* path) {
    struct stat s{};
    return stat(path,&s) < 0 && errno == ENOENT;
}
bool readExact(const char* path, uint8_t* data, size_t& n, bool empty = false) {
    struct stat st{};
    if (stat(path,&st) || st.st_size < 0 || size_t(st.st_size) > capacity ||
        (empty != (st.st_size == 0))) return false;
    n = st.st_size;
    const int fd = open(path,O_RDONLY);
    if (fd < 0) return false;
    uint8_t extra;
    const bool ok = (!n || read(fd,data,n) == ssize_t(n)) && read(fd,&extra,1) == 0;
    return close(fd) == 0 && ok;
}
bool matches(const char* path, const Stamp& expected) {
    if (!expected.size) return absent(path);
    uint8_t buf[192];
    Scrub scrub{buf,sizeof(buf)};
    const int fd = open(path,O_RDONLY);
    if (fd < 0) return false;
    SHA256 hash;
    hash.reset();
    size_t left = expected.size;
    while (left) {
        size_t n = left < sizeof(buf) ? left : sizeof(buf);
        if (read(fd,buf,n) != ssize_t(n)) break;
        hash.update(buf,n);
        left -= n;
    }
    const bool ok = !left && read(fd,buf,1) == 0;
    hash.finalize(buf,32);
    return close(fd) == 0 && ok && !memcmp(buf,expected.hash,32);
}

bool marker(Mode m) {
    const char* wanted = m == Mode::Fresh ? fresh : m == Mode::Waiting ? waiting : sealed;
    for (auto path : {fresh, waiting, sealed}) {
        size_t n;
        if (path == wanted ? !readExact(path,nullptr,n,true) : !absent(path)) return false;
    }
    return true;
}

bool cleanDir(Mode m) {
    if (!marker(m) || !absent("/spiffs/com_prefs")) return false;
    for (const auto& f : {prefs,contacts}) {
        if (!absent(f.stage) || !absent(f.previous)) return false;
    }
    DIR* dir = opendir("/spiffs");
    if (!dir) return false;
    unsigned markers = 0;
    errno = 0;
    while (auto entry = readdir(dir)) {
        const char* name = entry->d_name;
        if (*name == '/') ++name;
        if (!strncmp(name,"access.",7)) ++markers;
    }
    const bool ok = !errno && markers == 1;
    return closedir(dir) == 0 && ok;
}

class Buffer : public Stream {
    size_t pos = 0;
    bool verify;
public:
    bool ok = true;
    explicit Buffer(bool check = false) : verify(check) {}
    int available() override { return slot->used - pos; }
    int peek() override { return available() ? slot->buffer[pos] : -1; }
    int read() override { return available() ? slot->buffer[pos++] : -1; }
    void flush() override {}
    size_t write(uint8_t byte) override {
        if (verify) {
            if (read() != byte) ok = false;
        } else if (slot->used < capacity) slot->buffer[slot->used++] = byte;
        else ok = false;
        return ok ? 1 : 0;
    }
};

// Accept only what this writer can reproduce byte for byte. This also rejects
// ignored extensions, truncated tokens, duplicate keys and a second root.
bool decode(NodePrefs& decoded) {
    // The pinned profile has no dynamic extensions. Do not lose future fields.
    constexpr char tail[] = "custom:{}}";
    if (slot->used < sizeof(tail)-1 ||
        memcmp(slot->buffer+slot->used-(sizeof(tail)-1),tail,sizeof(tail)-1)) return false;
    Buffer input, comparison(true);
    return slot->used && decoded.loadSerial(input) && !input.available() &&
        decoded.saveSerial(comparison) && comparison.ok && !comparison.available() &&
        isfinite(decoded.node_lat) && isfinite(decoded.node_lon) && isfinite(decoded.freq) &&
        isfinite(decoded.bw) && isfinite(decoded.airtime_factor) && isfinite(decoded.adc_multiplier) &&
        isfinite(decoded.rx_delay_base) && isfinite(decoded.tx_delay_factor) && isfinite(decoded.direct_tx_delay_factor) &&
        individual(decoded.password, decoded.guest_password, decoded.ro_password);
}
bool sameCredentials(const NodeFields& a,const NodeFields& b) {
    return equalSlot(a.password,b.password) && equalSlot(a.guest_password,b.guest_password) &&
        equalSlot(a.ro_password,b.ro_password);
}

// Keep credentials and forwarding policy separate. Retain the interval chosen by MeshCore.
bool retainAccess(NodeFields& proposed) {
    NodePrefs original;
    Scrub wipe{static_cast<NodeFields*>(&original),sizeof(NodeFields)};
    if (!readExact(prefs.current,slot->buffer,slot->used) || !decode(original)) return false;
    if (slot->rotateAdmin) {
        if (slot->job != Job::Cli || slot->from != Mode::Sealed ||
            !equalSlot(original.guest_password,proposed.guest_password) ||
            !equalSlot(original.ro_password,proposed.ro_password)) return false;
        // Only the admin password and the interval chosen by CommonCLI
        // belong to this write. Do not copy transient radio state to Flash.
        memcpy(original.password,proposed.password,sizeof(original.password));
        original.advert_interval = proposed.advert_interval;
        proposed = original;
    } else if (!sameCredentials(original,proposed)) return false;
    if (!memchr(proposed.node_name,0,sizeof(proposed.node_name))) return false;
    proposed.disable_fwd = original.disable_fwd;
    return true;
}

// Compare the values declared by NodePrefs::structure and its nested serializers.
// guard, discovery_mod_timestamp and extra_sf are not persisted by this profile.
bool sameSettings(const NodeFields& a, const NodeFields& b) {
    return sameCredentials(a,b) && !strcmp(a.node_name,b.node_name) && !strcmp(a.owner_info,b.owner_info) &&
        a.advert_interval == b.advert_interval && a.flood_advert_interval == b.flood_advert_interval &&
        a.node_lat == b.node_lat && a.node_lon == b.node_lon &&
        a.freq == b.freq && a.bw == b.bw && a.sf == b.sf && a.cr == b.cr && a.cad_enabled == b.cad_enabled &&
        a.interference_threshold == b.interference_threshold && a.rx_boosted_gain == b.rx_boosted_gain &&
        a.radio_fem_rxgain == b.radio_fem_rxgain && a.radio_fem_txgain == b.radio_fem_txgain &&
        a.tx_power_dbm == b.tx_power_dbm && a.owner_radio_profile == b.owner_radio_profile &&
        a.airtime_factor == b.airtime_factor && a.rx_delay_base == b.rx_delay_base &&
        a.tx_delay_factor == b.tx_delay_factor && a.direct_tx_delay_factor == b.direct_tx_delay_factor &&
        a.agc_reset_interval == b.agc_reset_interval && a.path_hash_mode == b.path_hash_mode &&
        a.multi_acks == b.multi_acks && a.bridge_enabled == b.bridge_enabled &&
        a.bridge_delay == b.bridge_delay && a.bridge_pkt_src == b.bridge_pkt_src &&
        a.bridge_baud == b.bridge_baud && a.bridge_channel == b.bridge_channel &&
        !strcmp(a.bridge_secret,b.bridge_secret) &&
        a.gps_enabled == b.gps_enabled && a.gps_interval == b.gps_interval &&
        a.gps_period == b.gps_period && a.advert_loc_policy == b.advert_loc_policy &&
        a.gps_first_fix == b.gps_first_fix &&
#ifdef GPS_GUARD
        a.gps_fence == b.gps_fence && a.gps_guard == b.gps_guard &&
#endif
        a.disable_fwd == b.disable_fwd && a.flood_max == b.flood_max &&
        a.flood_max_unscoped == b.flood_max_unscoped && a.flood_max_advert == b.flood_max_advert &&
        a.loop_detect == b.loop_detect && a.allow_read_only == b.allow_read_only &&
        a.adc_multiplier == b.adc_multiplier && a.powersaving_enabled == b.powersaving_enabled;
}

bool encode() {
    NodePrefs proposed;
    static_cast<NodeFields&>(proposed) = slot->fields;
    Scrub scrub{static_cast<NodeFields*>(&proposed),sizeof(NodeFields)};
    if (slot->job != Job::Usb && !retainAccess(proposed)) return false;
    // ConfigSerializer writes strings until NUL, regardless of the declared width.
    if (!memchr(proposed.node_name,0,sizeof(proposed.node_name)) ||
        !memchr(proposed.owner_info,0,sizeof(proposed.owner_info)) ||
        !memchr(proposed.bridge_secret,0,sizeof(proposed.bridge_secret)) ||
        !memchr(proposed.password,0,sizeof(proposed.password)) ||
        !memchr(proposed.guest_password,0,sizeof(proposed.guest_password)) ||
        !memchr(proposed.ro_password,0,sizeof(proposed.ro_password))) return false;
    Buffer out;
    slot->used = 0;
    if (!proposed.saveSerial(out) || !out.ok) return false;
    NodePrefs check;
    Scrub wipeCheck{static_cast<NodeFields*>(&check),sizeof(NodeFields)};
    return decode(check) && sameSettings(proposed,check);
}

bool hasRecords(const uint8_t* data, size_t n, bool first) {
    if (!n || n % recordSize || n > capacity || (first && n != recordSize)) return false;
    bool admin = false;
    for (size_t i = 0; i < n/recordSize; ++i) {
        if (!validRecord(data,i)) return false;
        if ((data[i*recordSize+32] & 3) == 3) admin = true;
    }
    return admin;
}

bool isPrefs(Job job) { return job == Job::Usb || job == Job::Web || job == Job::Cli; }

class Replacement {
    Slot& s;
    const Files& files;
    const bool settings;
    bool original() const {
        return marker(s.from) && matches(prefs.current,s.oldPrefs) && matches(contacts.current,s.oldAcl);
    }
public:
    explicit Replacement(Slot& item) : s(item), files(isPrefs(item.job) ? prefs : contacts), settings(isPrefs(item.job)) {}
    bool prepare() {
        if (!cleanDir(s.from) || !original()) return false;
        if (settings ? !encode() : !hasRecords(s.buffer,s.used,s.from == Mode::Waiting)) return false;
        digest(s.buffer,s.used,s.next);
        const int fd = open(files.stage,O_WRONLY|O_CREAT|O_EXCL,0600);
        if (fd < 0) return false;
        const bool ok = write(fd,s.buffer,s.used) == ssize_t(s.used);
        return close(fd) == 0 && ok && prepared();
    }
    bool prepared() const {
        return original() && matches(files.stage,s.next) && absent(files.previous)
            && absent(settings ? contacts.stage : prefs.stage)
            && absent(settings ? contacts.previous : prefs.previous) && absent("/spiffs/com_prefs");
    }
    bool advance(Mode next) const {
        return rename(next == Mode::Waiting ? fresh : waiting,next == Mode::Waiting ? waiting : sealed) == 0 && marker(next);
    }
    bool retire() const {
        return rename(files.current,files.previous) == 0 && absent(files.current) &&
            matches(files.previous,settings ? s.oldPrefs : s.oldAcl);
    }
    bool publish() const { return absent(files.current) && rename(files.stage,files.current) == 0; }
    bool verify() const { return absent(files.stage) && matches(files.current,s.next); }
    bool removePrevious() const { return unlink(files.previous) == 0 && absent(files.previous); }
    bool complete() const {
        return cleanDir(s.job == Job::Usb ? Mode::Waiting : settings ? s.from : Mode::Sealed)
            && matches(prefs.current,settings ? s.next : s.oldPrefs)
            && matches(contacts.current,settings ? s.oldAcl : s.next);
    }
};

bool reserve(Job job) {
    Step idle = Step::Idle;
    if (!step.compare_exchange_strong(idle,Step::Reserved)) return false;
    if (!slot || !alpha::accessAvailable()) {
        step.store(Step::Idle);
        return false;
    }
    slot->rotateAdmin = false;
    slot->repeatWrite = false;
    slot->repeatSaved = false;
    slot->job = job;
    slot->webCli = false;
    slot->from = state.load();
    slot->ok = slot->uncertain = false;
    return true;
}

void release() {
    clear(slot->buffer,sizeof(slot->buffer));
    clear(&slot->fields,sizeof(slot->fields));
    clear(slot->reply,sizeof(slot->reply));
    slot->used = 0;
    step.store(Step::Idle);
}

bool readStorage(NodePrefs& active, ClientACL& acl, const mesh::LocalIdentity& self) {
    if (cleanDir(Mode::Fresh) && blank && absent(prefs.current) && absent(contacts.current)) {
        state = Mode::Fresh;
        return true;
    }
    const bool waitingMode = cleanDir(Mode::Waiting);
    if (!waitingMode && !cleanDir(Mode::Sealed)) return false;
    NodePrefs checked;
    Scrub wipeCheck{static_cast<NodeFields*>(&checked),sizeof(NodeFields)};
    if (!readExact(prefs.current,slot->buffer,slot->used) || !decode(checked)) return false;
    digest(slot->buffer,slot->used,slot->oldPrefs);
    if (waitingMode) {
        if (!absent(contacts.current)) return false;
    } else {
        if (!readExact(contacts.current,slot->buffer,slot->used) ||
            !hasRecords(slot->buffer,slot->used,false)) return false;
        digest(slot->buffer,slot->used,slot->oldAcl);
        for (size_t i = 0; i < slot->used; i += recordSize) {
            uint8_t* p = slot->buffer + i;
            self.calcSharedSecret(p+104,p);
            if (!nonzero(p+104,32) || !memcmp(p,self.pub_key,32)) return false;
        }
        for (size_t i = 0; i < slot->used; i += recordSize) {
            uint8_t* p = slot->buffer + i;
            ClientInfo* c = acl.putClient(mesh::Identity(p),p[32],false);
            if (!c) return false;
            memcpy(&c->extra.room.sync_since,p+33,4);
            c->out_path_len = p[39];
            memcpy(c->out_path,p+40,64);
            memcpy(c->shared_secret,p+104,32);
        }
    }
    static_cast<NodeFields&>(active) = checked;
    state = waitingMode ? Mode::Waiting : Mode::Sealed;
    return true;
}

bool permanent(const ClientInfo* c) {
    return c && !c->shared_login && (c->permissions & PERM_ACL_ROLE_MASK);
}

// Routes, timestamps and activity belong to the live mesh. Never restore a
// serialized contact table over the live one when a write completes.
bool snapshot(ClientACL& acl, const mesh::LocalIdentity& self) {
    Slot& s = *slot;
    s.used = 0;
    bool found = false;
    int count = 0;
    for (int i = 0; i < acl.getNumClients(); ++i) {
        ClientInfo* c = acl.getClientByIdx(i);
        if (!permanent(c)) continue;
        ++count;
        const bool same = s.job != Job::Route && !memcmp(c->id.pub_key,s.key,32);
        if (same) found = true;
        if (same && !s.flags) continue;
        uint8_t* p = s.buffer + s.used;
        memcpy(p,c->id.pub_key,32);
        p[32] = same ? s.flags : c->permissions;
        memcpy(p+33,&c->extra.room.sync_since,4);
        p[37] = p[38] = 0;
        p[39] = c->out_path_len;
        memcpy(p+40,c->out_path,64);
        memcpy(p+104,c->shared_secret,32);
        s.used += recordSize;
    }
    if (s.oldAcl.size != count*recordSize) return false;
    if (!found && s.job != Job::Route) {
        if (!s.flags || s.used == capacity || !memcmp(self.pub_key,s.key,32)) return false;
        uint8_t* p = s.buffer + s.used;
        memset(p,0,recordSize);
        memcpy(p,s.key,32);
        p[32] = s.flags;
        p[39] = OUT_PATH_UNKNOWN;
        self.calcSharedSecret(p+104,s.key);
        if (!nonzero(p+104,32)) return false;
        s.used += recordSize;
    }
    return hasRecords(s.buffer,s.used,s.from == Mode::Waiting);
}
} // namespace

Mode mode() { return state.load(); }
bool configured() { const Mode m = mode(); return m == Mode::Waiting || m == Mode::Sealed; }
bool busy() { return step.load() != Step::Idle; }

Exclusion::Exclusion() {
    Step idle = Step::Idle;
    acquired = step.compare_exchange_strong(idle,Step::Reserved);
}
Exclusion::~Exclusion() {
    if (acquired) step.store(Step::Idle);
}
void boot(bool emptyConfig) { blank = emptyConfig; }
// Called only by load(), while the mesh owner still holds Step::Reserved.
// Persist the effective legacy name before retiring its Config slot. If power
// fails between the two commits, equality skips a second prefs write.
// Empty, versioned receipt only. Keep the two Config banks and revision
// intact. Its presence is meaningful only with validated native preferences.
constexpr char nameReceipt[] = "/spiffs/name.mc1";

static bool adoptName(NodePrefs& active, const char* name) {
    if (strlen(name) >= sizeof(active.node_name) || !AdvertDataParser::isValidName(name)) return false;
    if (strcmp(active.node_name,name)) {
        slot->job = Job::Web;
        slot->from = mode();
        slot->fields = active;
        strcpy(slot->fields.node_name,name);
        Replacement fs(*slot);
        if (!fs.prepare() || !commit(fs,slot->from,true,false)) return false;
        slot->oldPrefs = slot->next;
        strcpy(active.node_name,name);
    }
    // A cut just before creation leaves the verified native value in place.
    // The equality check above avoids another prefs write at the next boot.
    const int fd = open(nameReceipt,O_WRONLY|O_CREAT|O_EXCL,0600);
    size_t n;
    return fd >= 0 && close(fd) == 0 && readExact(nameReceipt,nullptr,n,true);
}

static bool loadName(NodePrefs& active) {
    size_t n;
    if (!absent(nameReceipt)) return readExact(nameReceipt,nullptr,n,true);
    return alpha::migrateName(active,adoptName);
}

bool load(NodePrefs& active, ClientACL& acl, const mesh::LocalIdentity& self) {
    Step idle = Step::Idle;
    if (!step.compare_exchange_strong(idle,Step::Reserved)) return false;
    if (slot) { step.store(Step::Idle); return false; }
    void* memory = heap_caps_calloc(1,sizeof(Slot),MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!memory) { step.store(Step::Idle); return false; }
    slot = new(memory) Slot{};
    bool ok = readStorage(active,acl,self);
    if (ok && configured() && !blank && !loadName(active)) {
        state = Mode::Guard;
        ok = false;
    }
    release();
    return ok;
}

void cancelUsb() {
    clear(nonce,sizeof(nonce));
    clear(&context,sizeof(context));
    expires = 0;
}

bool usb(char* frame, const char* binding, uint64_t now, bool clean, char* reply, size_t capacityBytes) {
    if (strncmp(frame,"@N1",3)) return false;
    snprintf(reply,capacityBytes,"@N1 blocked");
    const size_t size = strlen(frame);
    const Mode m = mode();
    if (size == 37 && !strncmp(frame,"@N1? ",5)) {
        cancelUsb();
        for (size_t i = 5; i < size; ++i) if (!hexDigit(frame[i])) return true;
        if (!binding || !*binding || m == Mode::Guard || busy()) return true;
        if (m == Mode::Fresh) {
            if (!clean) return true;
            uint8_t random[16];
            esp_fill_random(random,sizeof(random));
            if (!nonzero(random,sizeof(random))) return true;
            for (size_t i = 0; i < sizeof(random); ++i) snprintf(nonce+2*i,3,"%02x",random[i]);
            digest(reinterpret_cast<const uint8_t*>(binding),strlen(binding),context);
            expires = now + 30000;
        }
        const int n = snprintf(reply,capacityBytes,"@N1 %s %c %s %s",frame+5,
            m == Mode::Fresh ? 'F' : m == Mode::Waiting ? 'W' : 'S',binding,*nonce ? nonce : "-");
        if (n <= 0 || size_t(n) >= capacityBytes) {
            cancelUsb();
            snprintf(reply,capacityBytes,"@N1 blocked");
        }
        return true;
    }
    Stamp check{};
    if (binding) digest(reinterpret_cast<const uint8_t*>(binding),strlen(binding),check);
    const bool allowed = m == Mode::Fresh && clean && *nonce && now < expires &&
        check.size == context.size && !memcmp(context.hash,check.hash,32) &&
        size >= 52 && size <= 55 && !strncmp(frame,"@N1! ",5) && !memcmp(frame+5,nonce,32) &&
        frame[37] == ' ' && frame[38] == '1' && frame[39] == '0'+int(size-50) &&
        acceptable(frame+40,size-40) && !common(frame+40);
    const uint64_t until = expires;
    cancelUsb();
    if (!allowed || !reserve(Job::Usb)) return true;
    slot->deadline = until;
    memcpy(slot->reply,frame+5,32);
    slot->reply[32] = 0;
    memcpy(slot->fields.password,frame+40,size-40);
    slot->fields.password[size-40] = 0;
    *reply = 0;
    step.store(Step::Request);
    return true;
}

void consoleTick() {
    if (expires && uint64_t(esp_timer_get_time()/1000) >= expires) cancelUsb();
    const Step current = step.load();
    if (current != Step::Prepare && current != Step::Commit) return;
    Slot& s = *slot;
    Replacement fs(s);
    if (current == Step::Prepare) {
        if (fs.prepare()) {
            step.store(Step::Prepared);
            return;
        }
    } else {
        s.ok = commit(fs,s.from,isPrefs(s.job),s.from == Mode::Waiting && s.job == Job::Login);
        // Keep the native preferences result (including the stock timer).
        // Report success only when the separate Config write also verifies.
        if (s.ok && s.repeatWrite)
            s.repeatSaved = alpha::persistRepeat(s.repeatRevision,!s.fields.disable_fwd);
    }
    if (!s.ok) {
        s.uncertain = current == Step::Commit || !cleanDir(s.from) ||
            !matches(prefs.current,s.oldPrefs) || !matches(contacts.current,s.oldAcl);
    }
    step.store(Step::Done);
}
bool takeReceipt(char* result, size_t n) {
    if (step.load() != Step::Receipt) return false;
    snprintf(result,n,"@N1 %s %s",slot->reply,slot->ok ? "saved" : "blocked");
    release();
    return true;
}
void captureSave() { saved = true; }
bool savedByCli() { return saved; }
void resetSave(bool companion) {
    saved = false;
    alpha::cliIntent() = companion ? alpha::CliIntent::Companion : alpha::CliIntent::Draft;
}
bool changePrefs(NodePrefs& proposed, bool web, bool webCli) {
    // Only the native draft can request repeat. The value comes from
    // CommonCLI. A failed reservation must not affect a later form save.
    const bool repeat = saved && alpha::cliIntent() == alpha::CliIntent::Repeat;
    const bool rotate = saved && alpha::cliIntent() == alpha::CliIntent::Password;
    alpha::cliIntent() = alpha::CliIntent::None;
    if (rotate && (web || mode() != Mode::Sealed)) return false;
    if (!configured() || webPending || !reserve(web ? Job::Web : Job::Cli)) return false;
    if (repeat) {
        slot->repeatRevision = alpha::radioRevision();
        if (!slot->repeatRevision) { release(); return false; }
        slot->repeatWrite = true;
    }
    slot->rotateAdmin = rotate;
    slot->fields = proposed;
    slot->webCli = web && webCli;
    webPending = web;
    step.store(web ? Step::Prepare : Step::Request);
    return true;
}
bool writingWeb() { return webPending; }
bool takeWebResult(bool& success) {
    if (!webDone) return false;
    success = webOk;
    webPending = webDone = false;
    return true;
}

} // namespace access
} // namespace nodus

using namespace nodus::access;

uint8_t MyMesh::handleLoginReq(const mesh::Identity& sender, const uint8_t* secret,
                               uint32_t timestamp, uint8_t* data, size_t length, mesh::Packet* packet) {
    char value[16]{};
    Scrub wipe{value,sizeof(value)};
    if (!configured() || busy() || !nonzero(secret,32) || !nonzero(sender.pub_key,32) ||
        !memcmp(self_id.pub_key,sender.pub_key,32) || !decodeLogin(data,length,value)) return 0;
    auto* c = acl.getClient(sender.pub_key,PUB_KEY_SIZE);
    const Login decision = authorize(mode(),_prefs,value,permanent(c),c ? c->permissions : 0,
                                     timestamp,c ? c->last_timestamp : 0);
    if (decision == Login::Deny) return 0;
    if (decision == Login::Grant) {
        if (!reserve(Job::Login)) return 0;
        slot->flags = (c ? c->permissions : 0) | PERM_ACL_ADMIN;
        memcpy(slot->key,sender.pub_key,32);
        slot->timestamp = timestamp;
        slot->flood = packet->isRouteFlood();
        slot->pathLen = mesh::Packet::copyPath(slot->path,packet->path,packet->path_len);
        slot->hashSize = packet->getPathHashSize();
        step.store(Step::Request);
        return 0;  // send only after verified persistence
    }
    if (!c) c = acl.putClient(sender,0,true);
    if (!c) return 0;
    if (decision == Login::Reader || decision == Login::Guest) {
        c->permissions = decision == Login::Reader ? PERM_ACL_READ_ONLY : PERM_ACL_GUEST;
        c->shared_login = true;
        memcpy(c->shared_secret,secret,32);
    }
    c->last_timestamp = timestamp;
    return loginResponse(c,packet->isRouteFlood());
}

bool MyMesh::queuePermissions(const char* args) {
    const size_t n = strlen(args);
    if (n < 66 || n > 68 || args[64] != ' ' || mode() != Mode::Sealed) return false;
    for (size_t i = 0; i < 64; ++i) if (!hexDigit(args[i])) return false;
    unsigned flags = 0;
    for (size_t i = 65; i < n; ++i) {
        if (args[i] < '0' || args[i] > '9') return false;
        flags = flags*10 + args[i]-'0';
    }
    uint8_t key[32]{};
    char encoded[65]{};
    memcpy(encoded,args,64);
    if (flags > 255 || (flags && !(flags & 3)) || !mesh::Utils::fromHex(key,32,encoded)
        || !nonzero(key,32) || !reserve(Job::Permission)) return false;
    memcpy(slot->key,key,32);
    slot->flags = flags;
    step.store(Step::Request);
    return true;
}

void MyMesh::finishCommand(ClientInfo* actor, char* reply, uint8_t hashSize) {
    if (step.load() != Step::Request || (slot->job != Job::Permission && slot->job != Job::Cli)) return;
    memcpy(slot->actor,actor->id.pub_key,32);
    slot->timestamp = actor->last_timestamp;
    slot->hashSize = hashSize;
    strlcpy(slot->reply,reply,sizeof(slot->reply));
    *reply = 0;
}

void MyMesh::pollAccess() {
    Step phase = step.load();
    if (phase == Step::Idle) {
        if (dirty_contacts_expiry && millisHasNowPassed(dirty_contacts_expiry) &&
            mode() == Mode::Sealed && reserve(Job::Route)) {
            dirty_contacts_expiry = 0;
            step.store(Step::Request);
        }
        return;
    }
    if (phase != Step::Request && phase != Step::Prepared && phase != Step::Done) return;
    Slot& s = *slot;
    const bool usb = s.job == Job::Usb;
    const bool login = s.job == Job::Login;
    const bool web = s.job == Job::Web;
    const bool change = s.job == Job::Permission;
    const bool command = change || s.job == Job::Cli;
    ClientInfo* actor = command ? acl.getClient(s.actor,32) : nullptr;
    auto allowed = [&]() {
        if (mode() != s.from || !nodus::alpha::accessAvailable()) return false;
        if (usb) return s.from == Mode::Fresh && uint64_t(esp_timer_get_time()/1000) < s.deadline;
        if (command) return permanent(actor) && actor->isAdmin() && actor->last_timestamp == s.timestamp;
        if (login) {
            ClientInfo* old = acl.getClient(s.key,32);
            return !old || old->last_timestamp < s.timestamp;
        }
        return configured();
    };
    if (phase == Step::Request) {
        bool ok = allowed();
        if (ok && usb) {
            char value[16];
            memcpy(value,s.fields.password,16);
            s.fields = _prefs;
            ok = individual(value,_prefs.guest_password,_prefs.ro_password);
            memcpy(s.fields.password,value,16);
            clear(value,sizeof(value));
        } else if (ok && !isPrefs(s.job)) {
            ok = snapshot(acl,self_id);
        }
        if (ok) { step.store(Step::Prepare); return; }
    } else if (phase == Step::Prepared) {
        if (allowed()) { step.store(Step::Commit); return; }
        s.uncertain = true; // T exists and cannot be ignored on reboot
    }

    if (s.ok && isPrefs(s.job) && !applySavedTune(s.fields,s.job == Job::Cli || s.webCli)) {
        s.ok = false;
        s.uncertain = true;
    }
    if (s.ok && isPrefs(s.job)) {
        const auto oldLocal = _prefs.advert_interval, oldFlood = _prefs.flood_advert_interval;
        const auto oldForward = _prefs.disable_fwd;
#ifdef ESP_PLATFORM
        const bool updateFem = s.webCli && _prefs.radio_fem_rxgain != s.fields.radio_fem_rxgain;
#endif
        static_cast<NodeFields&>(_prefs) = s.fields;
        _prefs.disable_fwd = oldForward;
#ifdef ESP_PLATFORM
        if (updateFem) board.attachDynamicPrefs(_prefs.getCustom());
#endif
        s.oldPrefs = s.next;
        if (usb) state = Mode::Waiting;
        if (oldLocal != _prefs.advert_interval) updateAdvertTimer();
        if (oldFlood != _prefs.flood_advert_interval) updateFloodAdvertTimer();
    } else if (s.ok) {
        s.oldAcl = s.next;
        if ((login || change) && !acl.applyPermissions(self_id,s.key,32,s.flags)) {
            s.ok = false;
            s.uncertain = true;
        }
        if (login && s.ok) {
            state = Mode::Sealed;
            auto* c = acl.getClient(s.key,32);
            c->last_timestamp = s.timestamp;
            sendLoginResponse(c,s.flood,s.path,s.pathLen,s.hashSize);
        }
    }
    if (s.repeatWrite && !s.repeatSaved) s.ok = false;
    if (s.uncertain) state = Mode::Guard;
    if (s.job == Job::Route && !s.ok && !s.uncertain && !dirty_contacts_expiry)
        dirty_contacts_expiry = futureMillis(routeDelayMs);
    if (web) {
        webOk = s.ok;
        webDone = true;
    }
    if (usb) {
        clear(s.buffer,sizeof(s.buffer));
        clear(&s.fields,sizeof(s.fields));
        step.store(Step::Receipt);
        return;
    }
    if (command && !s.uncertain) {
        actor = acl.getClient(s.actor,32);
        if (permanent(actor) && actor->isAdmin()) {
            if (!s.ok) strcpy(s.reply+(s.reply[2]=='|' ? 3 : 0),"Error: not saved");
            sendAccessReply(actor,s.reply,s.hashSize);
        }
    }
    release();
}
