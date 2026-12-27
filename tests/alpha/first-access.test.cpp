// Run with first_access_host.py. Synthetic board, file system and packet transport.
// NodePrefs serializer, ACL admission, owner/worker handoff and commit are production code.
#include <array>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <math.h>
#include "owner_commands.h"
#include <cerrno>

using Bytes = std::vector<uint8_t>;
using Image = std::map<std::string,Bytes>;
static Image disk;
static std::string opened;
static size_t pos, event, failAt;
static bool inRadio;
static std::vector<Image> cuts;
static bool fail() {
    assert(!inRadio);
    if (++event != failAt) return false;
    errno = EIO;
    return true;
}
struct FakeStat { long st_size; };
static int fsStat(const char* path, FakeStat* info) {
    if (fail()) return -1;
    if (!disk.count(path)) { errno = ENOENT; return -1; }
    info->st_size = disk.at(path).size();
    return 0;
}
static int fsOpen(const char* path, int flags, ...) {
    if (fail()) return -1;
    if (flags ? disk.count(path)!=0 : !disk.count(path)) return -1;
    if (flags) { disk[path] = {}; cuts.push_back(disk); }
    opened=path; pos=0;
    return 1;
}
static int fsClose(int) { opened.clear(); return fail() ? -1 : 0; }
static long fsRead(int, void* data, size_t n) {
    const auto& file=disk.at(opened);
    n=std::min(n,file.size()-pos);
    if (fail()) return n > 1 ? long(n-1) : -1;
    if (n) memcpy(data,file.data()+pos,n);
    pos+=n;
    return n;
}
static long fsWrite(int,const void* source,size_t n) {
    auto p=static_cast<const uint8_t*>(source);
    if (fail()) n/=2;
    disk.at(opened)=Bytes(p,p+n);
    cuts.push_back(disk);
    return n;
}
static int fsRename(const char* a,const char* b) {
    if (fail() || !disk.count(a) || disk.count(b)) return -1;
    disk[b]=disk.at(a);
    disk.erase(a);
    cuts.push_back(disk);
    return 0;
}
static int fsUnlink(const char* p) {
    if (fail() || !disk.erase(p)) return -1;
    cuts.push_back(disk);
    return 0;
}
static Image::iterator cursor;
struct Entry { const char* d_name; } entry;
struct Directory {} directory;
static Directory* fsOpenDir(const char*) { cursor=disk.begin(); return fail()?nullptr:&directory; }
static Entry* fsReadDir(Directory*) {
    if (fail() || cursor==disk.end()) return nullptr;
    entry.d_name = cursor++->first.c_str()+8;
    return &entry;
}
static int fsCloseDir(Directory*) { return fail()?-1:0; }

static size_t testCopyAccessReply(char* dst,const char* text,size_t n) {
    if (n) snprintf(dst,n,"%s",text);
    return strlen(text);
}
#define read fsRead
#define write fsWrite
struct Stream {
    virtual ~Stream() = default;
    virtual int available()=0;
    virtual int peek()=0;
    virtual int read()=0;
    virtual void flush()=0;
    virtual size_t write(uint8_t)=0;
    size_t print(const char* s) { size_t n=0; while (*s) n+=write(*s++); return n; }
    size_t print(char* text) { return print(static_cast<const char*>(text)); }
    size_t print(char c) { return write(c); }
    template<typename T> size_t print(T v,int precision=0) {
        char buf[64];
        if (std::is_floating_point<T>::value) snprintf(buf,sizeof(buf),"%.*f",precision,double(v));
        else snprintf(buf,sizeof(buf),"%lld",(long long)v);
        return print(static_cast<const char*>(buf));
    }
};
class SensorManager;
#define MAX_LORA_TX_POWER 22
#define NODUS_ALPHA 1
#define PUB_KEY_SIZE 32
#define MAX_CLIENTS 32
#define MAX_PATH_SIZE 64
#define FILESYSTEM void

namespace mesh {
struct Identity {
    uint8_t pub_key[32]{};
    Identity()=default;
    explicit Identity(const uint8_t* v) { memcpy(pub_key,v,32); }
    bool matches(const Identity& other) const { return !memcmp(pub_key,other.pub_key,32); }
};
class LocalIdentity: public Identity {
public:
    void calcSharedSecret(uint8_t* dest,const uint8_t* p) const { memcpy(dest,p,32); }
};
struct Utils {
    static bool fromHex(uint8_t* dest, int n,const char* src) {
        if (strlen(src)!=size_t(n*2)) return false;
        for (int i=0;i<n;++i) {
            unsigned x;
            if (sscanf(src+2*i,"%02x",&x)!=1) return false;
            dest[i]=x;
        }
        return true;
    }
    static void printHex(Stream& out,uint8_t* p,size_t n) {
        while (n--) { char b[3]; snprintf(b,3,"%02x",*p++); out.print((const char*)b); }
    }
    static int parseTextParts(char* text,const char** parts,int limit,char separator) {
        int n=0;
        while (*text && n<limit) {
            parts[n++]=text;
            auto next=strchr(text,separator);
            if (!next) break;
            *next=0;
            text=next+1;
        }
        return n;
    }
};
struct Packet {
    uint8_t path[64]{},path_len=0;
    bool isRouteFlood() const { return true; }
    uint8_t getPathHashSize() const { return 1; }
    static uint8_t copyPath(uint8_t* dest,const uint8_t* p,uint8_t n) { memcpy(dest,p,n); return n; }
};
}
#include "native.inc"
#include <helpers/AdvertDataHelpers.h>
// Do not rename SettingsOwner::read in the storage declarations and checks.
#undef read
#undef write
#include "storage.fixture.inc"
#include "alpha/mesh_settings.h"
#include "network/utf8.h"
#include "first_access.h"
#include "name-cli.inc"
static nodus::alpha::SettingsOwner* migration=nullptr;
namespace nodus { namespace alpha {

uint64_t radioRevision() {
    return 0;
}
bool persistRepeat(uint64_t, bool) {
    std::abort();  // These name and login cases must never change forwarding.
}
bool migrateName(NodePrefs& active,bool (*apply)(NodePrefs&,const char*)) {
    return !migration || migration->migrateName(active,apply);
}
} }
using nodus::alpha::MeshRequest;
using nodus::alpha::MeshView;
using nodus::alpha::MeshAction;

static bool available=true;
namespace nodus { namespace alpha { bool accessAvailable() { return available; } } }
static unsigned replies;
static std::string lastReply;
class MyMesh {
public:
    NodePrefs _prefs;
    struct Cli {
        void withDraft(NodePrefs& draft,uint32_t,char* command,char* reply) {
            nativeCommand(&draft,command,reply);
        }
    } _cli;
    void companion(uint32_t sender_timestamp, char* command, char* reply) {
        #include "companion.inc"
    }
    void handleCommand(uint32_t,char* command,char* reply) { nativeCommand(&_prefs,command,reply); }
    Status dispatch(const MeshRequest& request, MeshView& out) {
        uint64_t terminalRevision=0;
        bool region_load_active=false;
        #include "bridge.inc"
        return Status::Invalid;
    }
    ClientACL acl;
    mesh::LocalIdentity self_id;
    unsigned long dirty_contacts_expiry=0;
    bool millisHasNowPassed(unsigned long) { return true; }
    unsigned long futureMillis(unsigned long delay) { return delay; }
    void updateAdvertTimer() {}
    void updateFloodAdvertTimer() {}
    bool applySavedTune(const NodeFields&,bool) { return true; }
    uint8_t handleLoginReq(const mesh::Identity&,const uint8_t*,uint32_t,uint8_t*,size_t,mesh::Packet*);
    uint8_t loginResponse(ClientInfo*,bool) { return 13; }
    bool queuePermissions(const char*);
    void finishCommand(ClientInfo*,char*,uint8_t);
    void pollAccess();
    void sendLoginResponse(ClientInfo*,bool,uint8_t*,uint8_t,uint8_t) { ++replies; }
    void sendAccessReply(ClientInfo*,const char* text,uint8_t) { lastReply=text; ++replies; }
};

// Deterministic equality check only. No cryptographic property is tested here.
struct SHA256 {
    uint8_t d[32]{};
    size_t i=0;
    void reset(){}
    void update(const uint8_t* p,size_t n) { while(n--){ auto& v=d[i++%32]; v=uint8_t(31*v+*p++); } }
    void finalize(uint8_t* out,size_t n){memcpy(out,d,n);}
};
static uint64_t ticks;
static uint64_t esp_timer_get_time() { return ticks*1000; }
static void esp_fill_random(void* out,size_t n){memset(out,0xab,n);}
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
static bool memoryReady=true;
static void* heap_caps_calloc(size_t count,size_t n,int) { return memoryReady ? calloc(count,n) : nullptr; }
#define DIR Directory
#define opendir fsOpenDir
#define readdir fsReadDir
#define closedir fsCloseDir
#define stat FakeStat
#define FakeStat(...) fsStat(__VA_ARGS__)
#define read fsRead
#define write fsWrite
#define open fsOpen
#define close fsClose
#define rename fsRename
#define unlink fsUnlink
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 2
#define O_EXCL 4
#define strlcpy testCopyAccessReply
#include "first_access.cpp"
#undef strlcpy
#undef read
#undef write
#undef close
#undef open
#undef rename
#undef unlink
#undef stat
#undef DIR

static MyMesh meshOwner;
static const std::string firstValue(12,'x');
static const char* bound="verified-public-session";
static const Image freshImage{{"/spiffs/access.f",{}}};
static Mode restart(const Image& source,bool empty=true) {
    if (slot) { free(slot); slot=nullptr; }
    state=Mode::Guard;
    step=Step::Idle;
    webDone=webPending=false;
    cancelUsb();
    meshOwner.~MyMesh();
    new(&meshOwner) MyMesh{};
    disk=source;
    cuts.clear(); event=failAt=0; replies=0;
    boot(empty);
    load(meshOwner._prefs,meshOwner.acl,meshOwner.self_id);
    return mode();
}
static std::string frame(std::string in,const char* contextId=bound) {
    char out[512]{};
    assert(usb(&in[0],contextId,ticks,true,out,sizeof(out)));
    assert(std::string(out).find(firstValue)==std::string::npos);
    return out;
}
static std::string challenge() {
    auto response=frame("@N1? "+std::string(32,'1'));
    assert(response.find(" F ")!=std::string::npos);
    return "@N1! "+response.substr(response.size()-32)+" 12"+firstValue;
}
static void poll() {
    inRadio=true;
    meshOwner.pollAccess();
    inRadio=false;
}
static void service() {
    for (int i=0;i<5 && busy() && step.load()!=Step::Receipt;++i) {
        poll();
        consoleTick();
    }
}
static bool receipt() {
    char r[64]{};
    assert(takeReceipt(r,sizeof(r)));
    assert(!strstr(r,firstValue.c_str()));
    return strstr(r," saved")!=nullptr;
}
static int login(const std::string& value,uint32_t time,uint8_t id=1) {
    mesh::Identity sender;
    sender.pub_key[0]=id;
    uint8_t bytes[32]{};
    memcpy(bytes+4,value.data(),value.size());
    mesh::Packet packet;
    inRadio=true;
    int result=meshOwner.handleLoginReq(sender,sender.pub_key,time,bytes,value.size()>12?32:16,&packet);
    inRadio=false;
    return result;
}

static void inputs() {
    for (size_t n=0;n<=16;++n) {
        char value[16]{};
        uint8_t bytes[32]{};
        memset(bytes+4,'x',n);
        assert(decodeLogin(bytes,n>12?32:16,value)==(n<=15));
        assert(acceptable((char*)bytes+4,n)==(n>=12 && n<=15));
        if (n<=12) assert(!decodeLogin(bytes,32,value));
    }
    for (int x=0;x<256;++x) {
        std::string input(12,'x');
        input[4]=char(x);
        assert(acceptable(input.data(),12)==(x>=33 && x<=126 && x!=34 && x!=39 && x!=92));
    }
    uint8_t bytes[32]{};
    bytes[10]=1;
    char value[16]{};
    assert(!decodeLogin(bytes,16,value) && !decodeLogin(bytes,15,value));
    memoryReady=false;
    assert(restart(freshImage)==Mode::Guard && !busy());
    memoryReady=true;
    assert(restart(freshImage,false)==Mode::Guard);
    assert(restart({})==Mode::Guard);
    assert(restart(freshImage)==Mode::Fresh);
    auto request=challenge();
    assert(frame(request,"different")=="@N1 blocked");
    assert(frame(request)=="@N1 blocked");
    request=challenge(); ticks+=30000;
    assert(frame(request)=="@N1 blocked");
    assert(frame(challenge()+"x")=="@N1 blocked");
    assert(frame(challenge().substr(0,39))=="@N1 blocked");
    assert(frame(challenge()).empty());
    assert(frame(request)=="@N1 blocked");
    service();
    assert(receipt() && mode()==Mode::Waiting);
}

static void permission(const std::string& args) {
    auto* actor=meshOwner.acl.getClientByIdx(0);
    assert(meshOwner.queuePermissions(args.c_str()));
    char reply[16]="ab|OK";
    meshOwner.finishCommand(actor,reply,1);
    assert(!*reply);
    service();
}

static void faultMatrix(const Image& before,int operation) {
    size_t end=0;
    for (size_t i=0;i<=end;++i) {
        const auto initial=restart(before);
        event=0; failAt=i;
        const std::string replacement(14, 'q');
        if (operation==0) assert(frame(challenge()).empty());
        else if (operation==1) assert(login(firstValue,11)==0);
        else if (operation==2) permission(std::string(64,'2')+" 131");
        else if (operation==3) permission(std::string(64,'2')+" 0");
        else if (operation==5) {
            char command[172]{}, reply[172]{};
            strcpy(command, ("password " + replacement).c_str());
            lastReply.clear();
            auto* client = meshOwner.acl.getClientByIdx(0);
            client->last_timestamp = 19;
            meshOwner.companion(19, command, reply);
            meshOwner.finishCommand(client, reply, 1);
            assert(busy() && !*reply);
        } else {
            NodePrefs next;
            static_cast<NodeFields&>(next)=meshOwner._prefs;
            next.node_lon=1;
            assert(changePrefs(next,true));
        }
        service();
        bool ok=false;
        if (operation==4) {
            assert(takeWebResult(ok));
            assert(!ok || (mode()==Mode::Waiting && meshOwner._prefs.node_lon==1));
        } else if (operation==5) {
            ok = replies == 1 && lastReply == "password now: " + replacement;
            assert(ok || lastReply.empty() || lastReply == "Error: not saved");
            assert(disk.at(contacts.current) == before.at(contacts.current));
            lastReply.clear();
        } else if (operation==0) ok=receipt();
        else ok=replies && mode()==Mode::Sealed && meshOwner.acl.getNumClients()==(operation==2?2:1);
        if (!i) {
            assert(ok);
            end=event;
            const auto snapshots=cuts;
            for (const auto& cut:snapshots) {
                const auto after=restart(cut);
                assert(after==Mode::Guard || ((operation==0 || operation==4) ? after==Mode::Waiting : after==Mode::Sealed));
            }
        } else {
            assert(!ok);
            assert(mode()==Mode::Guard || mode()==initial);
            if (mode()!=Mode::Guard) assert(disk==before);
            const auto saved=disk;
            const auto after=restart(saved);
            assert(after==Mode::Guard || after==initial || (operation==0?after==Mode::Waiting:after==Mode::Sealed));
            if (operation == 5 && after == Mode::Sealed) {
                const std::string current = meshOwner._prefs.password;
                assert(current == firstValue || current == replacement);
                assert(login("", 31) == 13 && meshOwner.acl.getClientByIdx(0)->isAdmin());
            }
            if (operation!=0) assert(after!=Mode::Fresh);
            if (operation==4) assert(after!=Mode::Sealed);
        }
    }
    printf("operation %d: %zu injected storage failures\n",operation,end);
}

static void existing(const Image& initial) {
    // Change the fixture, not a radio or USB interface. Older individual values
    // are not subject to the 12-byte minimum for newly provisioned boards.
    auto older=initial;
    auto& p=older[prefs.current];
    auto it=std::search(p.begin(),p.end(),firstValue.begin(),firstValue.end());
    assert(it!=p.end());
    p.erase(it+6,it+12);
    auto& b=older[contacts.current];
    b[32]=0x83;
    assert(restart(older)==Mode::Sealed);
    assert(login(firstValue.substr(0,6),12)==13 && login("",13)==13);
    const auto& admin=*meshOwner.acl.getClientByIdx(0);
    assert(admin.permissions==0x83);
    auto& active=meshOwner._prefs;
    strcpy(active.guest_password,"demo");
    strcpy(active.ro_password,"readonly");
    assert(!login("demo",14) && !login("readonly",14) && !login("wrong",14));
    assert(!login("password",14) && !login(firstValue,14));
    assert(admin.last_timestamp==13 && admin.permissions==0x83 && disk==older);
    assert(login("readonly",14,2)==13 && meshOwner.acl.getClientByIdx(1)->shared_login);
    assert(!login("",15,2) && login("demo",15,3)==13);
    assert(!login(firstValue.substr(0,6),16,2) && busy());
    service();
    const auto saved=disk;
    assert(restart(saved)==Mode::Sealed);
    assert(meshOwner.acl.getNumClients()==2);
    assert(meshOwner.acl.getClientByIdx(0)->permissions==0x83);
    assert(meshOwner.acl.getClientByIdx(1)->permissions==3);
    auto full=older;
    auto& records=full[contacts.current];
    for(int id=2;id<=MAX_CLIENTS;++id) {
        auto client=b;
        client[0]=client[104]=id;
        client[32]=0x82;
        records.insert(records.end(),client.begin(),client.end());
    }
    assert(restart(full)==Mode::Sealed && login("",18,2)==13);
    auto* reader=meshOwner.acl.getClientByIdx(1);
    assert(reader->permissions==0x82);
    assert(!login("",19,33) && !busy());
    assert(!login(firstValue.substr(0,6),20,33));
    service();
    assert(disk==full && meshOwner.acl.getNumClients()==MAX_CLIENTS && !replies);
    assert(!login(firstValue.substr(0,6),21,2));
    service();
    assert(reader->permissions==0x83 && replies==1);
    const auto elevated=disk;
    assert(restart(elevated)==Mode::Sealed && meshOwner.acl.getClientByIdx(1)->permissions==0x83);
}

static void concurrent(const Image& initial) {
    assert(restart(initial)==Mode::Sealed);
    {
        Exclusion config;
        assert(config && !login(firstValue,12,2));
        Exclusion other;
        assert(!other && !meshOwner.queuePermissions(std::string(64,'2').append(" 3").c_str()));
    }
    assert(!busy());
    available=false;
    assert(!login(firstValue,12,2) && !busy());
    available=true;
    assert(!login(firstValue,12,2) && busy());
    assert(!login(firstValue,13,3));
    poll(); consoleTick();
    assert(step.load()==Step::Prepared);
    auto* actor=meshOwner.acl.getClientByIdx(0);
    actor->out_path[0]=42;
    actor->out_path_len=1;
    meshOwner.dirty_contacts_expiry=17;
    poll(); consoleTick(); poll();
    assert(replies==1 && actor->out_path[0]==42 && meshOwner.dirty_contacts_expiry==17);
    assert(disk.at(contacts.current).at(39)==0xff);
    poll(); service();
    const auto saved=disk;
    assert(restart(saved)==Mode::Sealed);
    assert(meshOwner.acl.getClientByIdx(0)->out_path[0]==42);

    assert(!login(firstValue,20,3));
    poll(); consoleTick();
    available=false;
    poll();
    available=true;
    assert(mode()==Mode::Guard && !replies);
    const auto stale=disk;
    assert(restart(stale)==Mode::Guard);
}

// Start with two permanent owners. Check the reply only at the radio boundary.
static void rotateAdmin(const Image& initial) {
    assert(restart(initial) == Mode::Sealed);
    assert(!login(firstValue, 12, 2) && busy());
    service();
    const auto both = disk;
    assert(restart(both) == Mode::Sealed && meshOwner.acl.getNumClients() == 2);
    const auto interval = meshOwner._prefs.advert_interval;
    const auto flood = meshOwner._prefs.flood_advert_interval;
    const std::string shorter(8, 'u');
    const std::string command = "ab|password " + shorter;
    char line[172]{}, reply[172]{};
    strcpy(line, command.c_str());
    assert(!nodus::alpha::webCommand(line) && !nodus::alpha::webCommand(line + 3));
    meshOwner.companion(0, line, reply);
    assert(!busy() && disk == both && std::string(reply).find(shorter) == std::string::npos);

    auto* actor = meshOwner.acl.getClientByIdx(0);
    actor->last_timestamp = 19;
    meshOwner.companion(19, line, reply);
    assert(busy() && savedByCli());
    lastReply.clear();
    meshOwner.finishCommand(actor, reply, 1);
    assert(!*reply && !replies);
    poll(); consoleTick();
    assert(!replies);
    poll(); consoleTick();
    assert(!replies);
    poll();
    assert(!busy() && replies == 1 && lastReply == "ab|password now: " + shorter);
    lastReply.clear();
    assert(disk.at(contacts.current) == both.at(contacts.current));
    assert(!login(firstValue, 20, 3) && !busy());
    assert(login(shorter, 21, 1) == 13);

    const auto result = disk;
    assert(restart(result) == Mode::Sealed && meshOwner.acl.getNumClients() == 2);
    assert(meshOwner._prefs.advert_interval == (interval < 30 ? 0 : interval));
    assert(meshOwner._prefs.flood_advert_interval == flood);
    assert(login("", 22, 1) == 13 && login("", 22, 2) == 13);
    for (int i = 0; i < 2; ++i) assert(meshOwner.acl.getClientByIdx(i)->isAdmin());
    assert(!login(firstValue, 23, 3) && !busy() && disk == result);
    assert(!login(shorter, 24, 3) && busy());
    service();
    const auto three = disk;
    assert(restart(three) == Mode::Sealed && meshOwner.acl.getNumClients() == 3);
    assert(login("", 25, 3) == 13 && meshOwner.acl.getClientByIdx(2)->isAdmin());
    printf("PASS password rotation, ACL 2+1, reload, local minutes %u -> %u, flood unchanged\n",
           interval * 2U, meshOwner._prefs.advert_interval * 2U);
}

static void defaultSettings(unsigned intervalChoice) {
    // Simple repeater defaults for the pinned Heltec profile, with synthetic identifiers.
    assert(restart(freshImage) == Mode::Fresh);
    auto& p = meshOwner._prefs;
    p.airtime_factor = 1.0f;
    p.tx_delay_factor = 0.5f;
    p.direct_tx_delay_factor = 0.3f;
    p.freq = 868.731f;
    p.bw = 62.5f;
    p.sf = 8;
    p.cr = 6;
    p.tx_power_dbm = -9;
    p.advert_interval = intervalChoice;
    p.flood_advert_interval = 47;
    p.flood_max = p.flood_max_unscoped = 64;
    p.flood_max_advert = 8;
    p.loop_detect = LOOP_DETECT_MINIMAL;
    p.bridge_enabled = p.bridge_channel = 1;
    p.bridge_delay = 500;
    p.bridge_baud = 115200;
    p.advert_loc_policy = ADVERT_LOC_PREFS;
    p.rx_boosted_gain = p.radio_fem_rxgain = 1;
    strcpy(p.node_name,"Test repeater");
    strcpy(p.bridge_secret,"synthetic");
    NodeFields expected = p;
    strcpy(expected.password,firstValue.c_str());
    assert(frame(challenge()).empty());
    service();
    assert(receipt() && sameSettings(p,expected));
    const auto saved = disk;
    assert(restart(saved) == Mode::Waiting && sameSettings(meshOwner._prefs,expected));
    // Compare the values before/after reloading to the exact CommonCLI response.
    for(const auto path:{MeshAction::UsbName,MeshAction::RunCommand}){
        for(const char* label: {"New repeater","Test repeater"}){
            assert(restart(saved)==Mode::Waiting);
            MeshRequest req{};MeshView out{};
            req.action=path;
            std::string cmd=std::string("set name ")+label;
            strcpy(req.command,cmd.c_str());
            const auto prior=meshOwner._prefs.advert_interval;
            auto oracle=meshOwner._prefs;
            char ack[64]{};
            resetSave();
            meshOwner._cli.withDraft(oracle,0,&cmd[0],ack);
            assert(!strcmp(ack,"OK") && savedByCli());
            assert(meshOwner.dispatch(req,out)==Status::Ok && !strcmp(out.reply,"OK"));
            if(writingWeb()){
              service();bool ok=false;assert(takeWebResult(ok)&&ok);
            }
            assert(sameSettings(oracle,meshOwner._prefs));
            const auto written=disk;
            assert(restart(written)==Mode::Waiting && sameSettings(oracle,meshOwner._prefs));
            printf("CHECK %s repeated=%u interval=%u->%u match after reboot\n",path==MeshAction::UsbName?"USB":"web",unsigned(!strcmp(label,expected.node_name)),unsigned(prior),unsigned(oracle.advert_interval));
        }
    }
    // Reload the initial settings before each type of manual change.
    assert(restart(saved) == Mode::Waiting && meshOwner._prefs.advert_interval == intervalChoice);
    assert(login(firstValue,11)==0);
    service();
    const auto authorized=disk;
    rotateAdmin(authorized);
    assert(restart(authorized)==Mode::Sealed);
    for(const char* label: {"New repeater","Test repeater"}){
        assert(restart(authorized)==Mode::Sealed);
        NodePrefs tmp;
        static_cast<NodeFields&>(tmp)=meshOwner._prefs;
        const auto initial=tmp.advert_interval;
        auto cmd=std::string("set name ")+label;
        char reply[64]{};
        resetSave();
        meshOwner._cli.withDraft(tmp,12,&cmd[0],reply);
        assert(!strcmp(reply,"OK") && savedByCli() && changePrefs(tmp,false));
        meshOwner.finishCommand(meshOwner.acl.getClientByIdx(0),reply,1);
        service();
        auto ack=lastReply=="OK";
        auto result=disk;
        assert(restart(result)==Mode::Sealed);
        bool repeated=!strcmp(label,expected.node_name);
        assert(ack && meshOwner._prefs.advert_interval==(initial<30?0:initial) && !strcmp(label,meshOwner._prefs.node_name));
        printf("Native radio initial timer: repeated=%d ACK=%d advert=%u->%u\n",int(repeated),int(ack),unsigned(initial),unsigned(meshOwner._prefs.advert_interval));
    }
    assert(restart(saved) == Mode::Waiting && sameSettings(meshOwner._prefs,expected));
    for (auto field : {&NodeFields::airtime_factor, &NodeFields::adc_multiplier,
                       &NodeFields::tx_delay_factor, &NodeFields::direct_tx_delay_factor,
                       &NodeFields::freq, &NodeFields::bw, &NodeFields::rx_delay_base}) {
        NodePrefs draft;
        static_cast<NodeFields&>(draft) = expected;
        draft.*field = 1.23456f;
        assert(changePrefs(draft,true));
        service();
        bool ok = true;
        assert(takeWebResult(ok) && !ok && disk == saved && cuts.empty());
        assert(mode() == Mode::Waiting && sameSettings(meshOwner._prefs,expected));
    }
    for (int i=0; i<2; ++i) {
        NodePrefs draft;
        static_cast<NodeFields&>(draft) = expected;
        if (i) memset(draft.owner_info,'x',sizeof(draft.owner_info));
        else draft.node_lon = 1.23456789;
        assert(changePrefs(draft,true));
        service();
        bool ok = true;
        assert(takeWebResult(ok) && !ok && disk == saved && cuts.empty());
    }
    assert(restart(saved) == Mode::Waiting && sameSettings(meshOwner._prefs,expected));
}

static bool precision(const Image& initial, bool web, float delay) {
    const auto phase = restart(initial);
    const bool waiting = phase == Mode::Waiting;
    assert(waiting || phase == Mode::Sealed);
    assert(!waiting || web);
    NodePrefs draft;
    static_cast<NodeFields&>(draft) = meshOwner._prefs;
    const auto previous = draft.rx_delay_base;
    const std::string info = draft.owner_info;
    draft.rx_delay_base = delay;
    strcpy(draft.owner_info, "check");
    assert(changePrefs(draft, web));
    if (!web) {
        char reply[16] = "ab|OK";
        meshOwner.finishCommand(meshOwner.acl.getClientByIdx(0), reply, 1);
        assert(!*reply);
    }
    service();
    bool ok = false;
    if (web) assert(takeWebResult(ok));
    else {
        assert(replies == 1);
        ok = lastReply == "ab|OK";
        assert(ok || lastReply == "ab|Error: not saved");
    }
    const auto live = meshOwner._prefs.rx_delay_base;
    const auto saved = disk;
    const bool untouched = disk == initial && cuts.empty();
    assert(mode() == phase && !busy());
    assert(!strcmp(meshOwner._prefs.password, firstValue.c_str()));
    if (!waiting) assert(saved.at(contacts.current) == initial.at(contacts.current));
    assert(restart(saved) == phase);
    const auto rebooted = meshOwner._prefs.rx_delay_base;
    printf("%c %s %.5f ok=%d live=%.5f reboot=%.5f unchanged=%d\n",
           waiting ? 'W' : 'S', web ? "Web" : "CLI", delay, ok, live, rebooted, untouched);
    fflush(stdout);
    assert(!strcmp(meshOwner._prefs.password, firstValue.c_str()));
    const bool exact = delay == 1.25f;
    const auto expected = exact ? delay : previous;
    return ok == exact && (exact || untouched) && live == expected && rebooted == expected &&
        meshOwner._prefs.owner_info == (exact ? std::string("check") : info);
}

#include "queue.inc"
static void singleName(const Image& w) {
    using namespace nodus::alpha;
    // First setup with no network yet. The Installer v1 name is applied via the USB
    // command, while every network save leaves the retired field empty.
    {
        Media virgin;
        auto backend=virgin.open(kNamedReceiverSchema);
        assert(backend.provisionIdentity(kIdentity,sizeof(kIdentity))==Status::Ok);
        SettingsOwner first(backend);
        assert(restart(w)==Mode::Waiting);
        SettingsDraft d{};
        d.config=networkDraft();
        d.config.common.schema=kAlphaConfigSchema;
        d.hasOperation=true;
        d.config.operation=defaultOperation();
        d.wifiSecretAction=d.brokerSecretAction=SecretAction::Replace;
        strcpy(d.writeId,"0123456789abcdef0123456789abcdef");
        strcpy(d.config.nodeName,u8"Волга");
        assert(first.validate(d,0)==Status::Ok);
        MeshRequest q{}; MeshView reply{};
        q.action=MeshAction::UsbName;
        strcpy(q.command,u8"set name Волга");
        assert(meshOwner.dispatch(q,reply)==Status::Ok);
        service(); bool done=false;assert(takeWebResult(done)&&done);
        assert(first.apply(d,0)==Status::Ok);
        migration=&first;
        auto next=disk;
        assert(restart(next,false)==Mode::Waiting && disk==next);
        assert(!strcmp(meshOwner._prefs.node_name,u8"Волга"));
        NetworkConfig check{};
        assert(backend.readNetworkConfig(check,1)==Status::Ok && !check.nodeName[0]);
        assert(first.apply(d,0)==Status::Stale);
        migration=nullptr;
        puts("PASS cold setup via USB without Wi-Fi, native name first, empty retired slot, stale POST refused");
    }
    Media memory;
    auto store=memory.open(kNamedReceiverSchema);
    assert(store.provisionIdentity(kIdentity,sizeof(kIdentity))==Status::Ok);
    auto old=networkDraft();
    old.common.schema=kOperatingConfigSchema;
    old.operation=defaultOperation();
    old.operation.frontEnd=RadioFrontEnd::Kct8103l;
    old.operation.txAllowed=old.operation.meshcoretelEnabled=old.operation.customEnabled=true;
    old.repeater=true;
    strcpy(old.nodeName,"Old-effective");
    assert(store.applyNetworkConfig(old,0)==Status::Ok);
    SettingsOwner settings(store);
    assert(restart(w)==Mode::Waiting && strcmp(meshOwner._prefs.node_name,old.nodeName));
    const auto original=meshOwner._prefs;
    // Every cut in the original network transaction is now unreachable.
    const auto identityA=memory.identity.data(Bank::A),identityB=memory.identity.data(Bank::B);
    const auto configA=memory.config.data(Bank::A),configB=memory.config.data(Bank::B);
    memory.config.trace();
    migration=&settings;
    assert(restart(w,false)==Mode::Waiting && !strcmp(meshOwner._prefs.node_name,old.nodeName));
    assert(sameCredentials(original,meshOwner._prefs));
    auto once=disk;
    assert(once.at(nameReceipt).empty());
    const auto transitions=cuts;
    assert(!transitions.empty());
    for(const auto& item: memory.config.accesses) assert(item.operation==Operation::Read);
    memory.config.resume();
    assert(restart(once,false)==Mode::Waiting && disk==once && cuts.empty());
    assert(store.load().config.revision==1);
    expectNetwork(memory,1,old);
    auto pending=once;
    pending.erase(nameReceipt);
    assert(restart(pending,false)==Mode::Waiting && disk==once && cuts.size()==1);
    auto damaged=once; damaged[nameReceipt].push_back(1);
    assert(restart(damaged,false)==Mode::Guard && disk==damaged);
    unsigned safe=0,stopped=0;
    for(const auto& cut:transitions) {
        const auto status=restart(cut,false);
        if(status==Mode::Waiting) {assert(disk==once); ++safe;}
        else {
            assert(status==Mode::Guard && disk==cut);
            const auto prior=w.at(prefs.current);
            assert((disk.count(prefs.current)&&disk.at(prefs.current)==prior) ||
                   (disk.count(prefs.previous)&&disk.at(prefs.previous)==prior));
            ++stopped;
        }
    }
    assert(memory.config.data(Bank::A)==configA && memory.config.data(Bank::B)==configB);
    assert(memory.identity.data(Bank::A)==identityA && memory.identity.data(Bank::B)==identityB);
    printf("PASS no Config write, both banks and identity identical, no native re-save. VFS cuts: complete %u, original retained in Guard %u\n",safe,stopped);
    assert(restart(once,false)==Mode::Waiting && disk==once);
    old.nodeName[0]=0;
    auto check=[&](const std::string& value,MeshAction action,bool success) {
        const auto previous=disk;
        MeshRequest q{}; MeshView reply{};
        q.action=action;
        strcpy(q.command,("set name "+value).c_str());
        const Status status=meshOwner.dispatch(q,reply);
        if(!success) {assert(status!=Status::Ok && disk==previous && !busy());return;}
        assert(status==Status::Ok && writingWeb() && !strcmp(reply.reply,"OK"));
        service(); bool done=false;
        assert(takeWebResult(done) && done);
        // Ignore the acknowledgement. Reopen, then inspect the native name.
        const auto next=disk;
        assert(restart(next,false)==Mode::Waiting && disk==next && store.load().config.revision==1);
        q.action=MeshAction::UsbName;
        strcpy(q.command,"get name");
        assert(meshOwner.dispatch(q,reply)==Status::Ok && std::string(reply.reply)=="> "+value);
        assert(sameCredentials(original,meshOwner._prefs));
        NodePrefs expected;
        static_cast<NodeFields&>(expected)=original;
        strcpy(expected.node_name,value.c_str());
        if(expected.advert_interval<30)expected.advert_interval=0;
        assert(sameSettings(expected,meshOwner._prefs));
    };
    check(u8"Волга 7",MeshAction::RunCommand,true);
    check("",MeshAction::UsbName,true);
    check("North Hub",MeshAction::UsbName,true);
    check("Tower \"B\"",MeshAction::UsbName,true);
    check(std::string(29,'a')+u8"я",MeshAction::RunCommand,true);
    check(std::string(32,'z'),MeshAction::RunCommand,false);
    for(char c: std::string("[]\\:,?*")) check(std::string("bad")+c,MeshAction::UsbName,false);
    for(int i=1;i<=255;++i) {
        char s[2]={static_cast<char>(i),0};
        assert(isValidName(s)==AdvertDataParser::isValidName(s));
    }
    const auto good=disk;
    MeshRequest q{}; MeshView reply{};
    q.action=MeshAction::UsbName;
    strcpy(q.command,"get prv.key"); assert(meshOwner.dispatch(q,reply)==Status::Invalid);
    strcpy(q.command,"set name IOError");assert(meshOwner.dispatch(q,reply)==Status::Ok);
    failAt=event+1;
    service();bool saved=true; assert(takeWebResult(saved) && !saved && disk==good);
    assert(restart(good,false)==Mode::Waiting);
    // Network form still carries the old name after another owner has renamed the radio.
    SettingsDraft stale{};
    stale.config=old;
    stale.config.common.schema=kAlphaConfigSchema;
    strcpy(stale.config.nodeName,"Old-effective");
    strcpy(stale.config.ssid,"New wireless");
    stale.wifiSecretAction=stale.brokerSecretAction=SecretAction::Replace;
    strcpy(stale.writeId,"0123456789abcdef0123456789abcdef");
    const std::string nativeName=meshOwner._prefs.node_name;
    assert(!nativeName.empty() && nativeName!=stale.config.nodeName);
    assert(settings.apply(stale,1)==Status::Ok);
    assert(disk==good);
    const Image afterNetwork=disk;
    strcpy(old.ssid,stale.config.ssid);
    expectNetwork(memory,2,old);
    assert(restart(afterNetwork,false)==Mode::Waiting && disk==good && store.load().config.revision==2);
    assert(nativeName==meshOwner._prefs.node_name);
    strcpy(q.command,"get name");
    assert(meshOwner.dispatch(q,reply)==Status::Ok && reply.reply=="> "+nativeName);
    puts("PASS stale network input preserved the native name and get name after restart");
    WifiRecoveryDraft recovery{};
    strcpy(recovery.ssid,"Owner WiFi");
    strcpy(recovery.wifiPassphrase,old.wifiPassphrase);
    strcpy(recovery.writeId,"1123456789abcdef0123456789abcdef");
    assert(settings.recoverWifi(recovery,2)==Status::Ok);
    strcpy(old.ssid,recovery.ssid);
    expectNetwork(memory,3,old);
    assert(restart(good,false)==Mode::Waiting && disk==good && store.load().config.revision==3);
    puts("PASS stale v1 form, USB Wi-Fi recovery, unchanged native preferences, identity, two destinations and radio");
    strcpy(old.nodeName,"Bad:old");
    assert(store.applyNetworkConfig(old,3)==Status::Ok);
    assert(restart(good,false)==Mode::Waiting && disk==good);
    assert(restart(w,false)==Mode::Guard && disk==w && store.load().config.revision==4);
    migration=nullptr;
    puts("PASS Config vs native, one migration, two boots, UTF-8/31 bytes, invalid names, old credentials, radio, brokers, VFS failure, lost ACK, ambiguous migration");
}

int main() {
    testAlphaSettingsOwner();
    puts("PASS settings owner and retired network name");
    for (auto line : {"password", "password test", "get guest.password", "get ro.password",
                      "set guest.password test", "set ro.password test", "get prv.key", "set prv.key test"})
        assert(nodus::alpha::blocksLegacyCommand(line,true));
    for(unsigned i: {1u,0u,30u,120u}) defaultSettings(i);
    inputs();
    const Image w=disk;
    queueTest(w);
    singleName(w);
    assert(restart(w)==Mode::Waiting);
    {
        const auto prior=std::string(meshOwner._prefs.node_name);
        NodePrefs rename;
        static_cast<NodeFields&>(rename)=meshOwner._prefs;
        strcpy(rename.node_name,u8"Казань 5");
        assert(changePrefs(rename,true));
        service();
        bool committed=false;
        assert(takeWebResult(committed) && committed);
        const Image after=disk;
        assert(restart(after)==Mode::Waiting);
        bool hasNew=!strcmp(meshOwner._prefs.node_name,u8"Казань 5");
        bool blocked=nodus::alpha::blocksLegacyCommand("set name ABC",true);
#ifdef EXPECT_OLD
        assert(blocked && !hasNew && meshOwner._prefs.node_name==prior);
        puts("REPRODUCED set name blocked, transaction reports OK but reboot reads original name");
#else
        assert(!blocked && hasNew);
        puts("PASS set name available, UTF-8 persisted via native serializer after restart");
#endif
    }
    assert(restart(w)==Mode::Waiting && frame("@N1? "+std::string(32,'2')).find(" W ")!=std::string::npos);
    assert(!login("password",1) && !login("wrong",2) && !busy());
    NodePrefs proposed;
    static_cast<NodeFields&>(proposed)=meshOwner._prefs;
    proposed.password[0]='z';
    assert(changePrefs(proposed,true));
    service();
    bool denied;
    assert(takeWebResult(denied) && !denied && disk==w && mode()==Mode::Waiting);
    static_cast<NodeFields&>(proposed)=meshOwner._prefs;
    proposed.node_lat=1;
    strcpy(proposed.node_name,"runtime-only");
    proposed.disable_fwd=1;
    assert(changePrefs(proposed,true));
    service();
    bool ok;
    assert(takeWebResult(ok) && ok && mode()==Mode::Waiting);
    const Image wifi=disk;
    assert(!strcmp(meshOwner._prefs.node_name,"runtime-only") && !meshOwner._prefs.disable_fwd);
    assert(restart(wifi,false)==Mode::Waiting && meshOwner._prefs.node_lat==1);
    assert(!strcmp(meshOwner._prefs.node_name,"runtime-only") && !meshOwner._prefs.disable_fwd);
    assert(!login(firstValue,4) && !replies && busy());
    poll(); consoleTick();
    assert(!replies && !meshOwner.acl.getNumClients());
    poll(); consoleTick();
    assert(!replies && !meshOwner.acl.getNumClients());
    poll();
    assert(replies==1 && mode()==Mode::Sealed);
    const auto s=disk;
    remoteTest(s);
    assert(restart(s)==Mode::Sealed);
    assert(login("",5)==13 && !login("",5) && !login(firstValue,4));
    assert(!login("wrong",6) && !login("password",7));
    assert(login(firstValue,6)==13 && !busy() && disk==s);
    assert(!meshOwner.queuePermissions("01 0"));
    permission("01"+std::string(62,'0')+" 0");
    assert(disk==s && meshOwner.acl.getNumClients()==1);
    permission(std::string(64,'2')+" 131");
    const auto two=disk;
    assert(restart(two)==Mode::Sealed && meshOwner.acl.getClientByIdx(1)->permissions==131);
    assert(login("",10,1)==13);
    permission(std::string(64,'2')+" 0");
    assert(disk==s);
    for (const auto* name:{contacts.current,prefs.current,sealed}) {
        auto broken=s;
        broken.erase(name);
        assert(restart(broken)==Mode::Guard && !login(firstValue,8));
    }
    for (const auto* name:{waiting,fresh,prefs.stage,contacts.stage,prefs.previous,contacts.previous,"/spiffs/com_prefs"}) {
        auto broken=s;
        broken[name]={};
        assert(restart(broken)==Mode::Guard);
    }
    for (int damage=0;damage<9;++damage) {
        auto broken=two;
        auto& b=broken[contacts.current];
        auto& p=broken[prefs.current];
        if (damage==0) b.pop_back();
        if (damage==1) std::copy_n(b.begin(),32,b.begin()+136);
        if (damage==2) b[39]=0xc1;
        if (damage==3) b[32]=0;
        if (damage==4) b.clear();
        if (damage==5) p.clear();
        if (damage==6) p={'{','}'};
        if (damage==7) p.push_back('}');
        if (damage==8) {
            const std::string duplicate="pass:\"extra\",";
            p.insert(p.begin()+1,duplicate.begin(),duplicate.end());
        }
        assert(restart(broken)==Mode::Guard);
    }
    bool consistent = true;
    for (float delay : {1.23456f, 1.25f}) {
        consistent &= precision(w, true, delay);
        consistent &= precision(s, true, delay);
        consistent &= precision(s, false, delay);
    }
    assert(consistent);
    existing(s);
    concurrent(s);
    faultMatrix(freshImage,0);
    faultMatrix(w,1);
    faultMatrix(s,2);
    faultMatrix(two,3);
    faultMatrix(w,4);
    faultMatrix(s,5);
    printf("PASS owner, console, companion decisions, restart, ACL changes. Slot host bytes %zu\n",sizeof(Slot));
    free(slot);
}
