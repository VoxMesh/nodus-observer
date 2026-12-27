// Deterministic execution of production queue code; no USB or RTOS thread.
namespace nodus {namespace alpha {
struct WebChangeResult {Status status;bool unauthorized;};
using MeshAccess = Status (*)(const MeshRequest&, MeshView&);
enum class TxRequest {None,Arm,Lock};
struct Lock { Lock(int,int){} operator bool() const {return true;} };
struct Printer { std::string last; void println(const char* x) {last=x;} };
struct Runtime {
    enum class MeshState : uint8_t {Idle,Queued,Working,Done};
    std::atomic<MeshState> meshState_{MeshState::Idle};
    std::atomic_flag meshCaller_=ATOMIC_FLAG_INIT;
    MeshRequest meshRequest_{};
    MeshView meshView_{};
    WebChangeResult meshResult_{};
    char meshAuthorization_[72]{},bootId_[17]="0123456789abcdef";
    std::atomic<bool> restartPending_{false},reload_{false};
    bool wifiTrial_=false,manuallyLocked_=false,savedTxAllowed_=false;
    std::atomic<TxRequest> txRequest_{TxRequest::None};
    uint64_t restartAtMs_=0;
    int mutex_=0;
    bool authorized=true,stall=false,holdWeb=false;
    int attempts=0,steps=0;
    Printer output;Printer* console_=&output;
    uint64_t nowMs() const{return ticks;}
    bool accepts(const char* auth,size_t len) {return ++attempts && authorized && len==5 && !strcmp(auth,"owner");}
    static void wipe(void* p,size_t n) {memset(p,0,n);}
    void serviceMesh(bool,MeshAccess);
    Status usbName(const char*,bool);
    WebChangeResult mesh(const MeshRequest&,MeshView&,const char*,size_t);
    void vTaskDelay(int) {
        ++steps;
        if(stall)return;
        if(holdWeb)access::consoleTick();
        ::poll();inRadio=true;
        serviceMesh(true,[](const MeshRequest& q,MeshView& v){return meshOwner.dispatch(q,v);});
        inRadio=false;
    }
};
#define pdMS_TO_TICKS(x) (x)
#include "dispatch.inc"
#undef pdMS_TO_TICKS
}}
static void queueTest(const Image& w){
    using namespace nodus::alpha;
    assert(restart(w)==Mode::Waiting);
    Runtime r;
    assert(r.usbName("set name Tower",true)==Status::Ok && r.output.last=="OK");
    assert(r.usbName("get name",true)==Status::Ok && r.output.last=="> Tower");
    assert(repeatWrite("set repeat on") && repeatWrite("set repeat off"));
    assert(!repeatWrite("set repeat invalid"));
    assert(r.usbName("set repeat invalid",false)==Status::Invalid);
    const auto image=disk;
    MeshRequest q{};MeshView out{};q.action=MeshAction::RunCommand;
    strcpy(q.command,"set name New");
    assert(!meshPublicRead(q));
    assert(r.mesh(q,out,"",0).unauthorized && disk==image);
    strcpy(q.expectedBootId,"1234567890abcdef");
    assert(r.mesh(q,out,"owner",5).status==Status::Stale && disk==image);
    strcpy(q.expectedBootId,r.bootId_);
    r.holdWeb=true; r.stall=true;
    assert(r.mesh(q,out,"owner",5).status==Status::Unavailable && disk==image);
    r.stall=false;
    // Simulated radio is now free. No delayed dispatch of a cancelled request.
    r.vTaskDelay(1);
    assert(disk==image && !busy());
    r.attempts=0;
    assert(r.mesh(q,out,"owner",5).status==Status::Ok && r.attempts==2 && !strcmp(out.reply,"OK"));
    assert(r.usbName("get name",true)==Status::Ok && r.output.last=="> New");
    const auto after=disk;
    assert(restart(after)==Mode::Waiting && !strcmp(meshOwner._prefs.node_name,"New"));
    puts("PASS production mesh/serviceMesh/usbName dispatch, local USB, signed-in Web, viewer, wrong boot, aborted queue");
}
static void remoteTest(const Image& s) {
    assert(restart(s)==Mode::Sealed);
    auto before=meshOwner._prefs;
    NodePrefs draft;
    static_cast<NodeFields&>(draft)=before;
    char command[]="set name Remote";
    char reply[64]{};
    resetSave(true);
    meshOwner._cli.withDraft(draft,8,command,reply);
    assert(!strcmp(reply,"OK") && savedByCli() && changePrefs(draft,false));
    meshOwner.finishCommand(meshOwner.acl.getClientByIdx(0),reply,1);
    assert(!*reply && !replies);
    service();
    assert(replies==1 && lastReply=="OK" && disk.at(contacts.current)==s.at(contacts.current));
    const auto after=disk;
    assert(restart(after)==Mode::Sealed && !strcmp(meshOwner._prefs.node_name,"Remote"));
    strcpy(before.node_name,"Remote");
    assert(sameSettings(before,meshOwner._prefs));
    // Exercise native limits without treating a different value as the requested one.
    for(const std::string& value:{std::string("Remote"),std::string(30,'x'),std::string(31,'x'),
        std::string(28,'x')+u8"я",std::string(29,'x')+u8"я",std::string(u8"Казань"),
        std::string(u8"яяяяяяяяяяяяяяя"),std::string(u8"яяяяяяяяяяяяяяяa"),std::string(u8"яяяяяяяяяяяяяяяя"),
        std::string(30,'x')+u8"я",std::string(32,'x'),std::string(60,'x'),std::string("bad?")}){
        assert(restart(after)==Mode::Sealed);
        static_cast<NodeFields&>(draft)=meshOwner._prefs;
        auto initial=draft.advert_interval;
        std::string cmd="set name "+value;
        char reply[64]{};
        resetSave(true);
        meshOwner._cli.withDraft(draft,8,&cmd[0],reply);
        if(value.size()>31 || value=="bad?") {
            assert(!savedByCli() && !busy() && disk==after);
            assert(!strcmp(reply, value.size()>31?"Err - name too long":"Error, bad chars"));
            assert(sameSettings(draft,meshOwner._prefs));
            assert(restart(after)==Mode::Sealed && !strcmp("Remote",meshOwner._prefs.node_name));
            printf("EXPECTED REFUSAL length=%zu, before save, unchanged after restart\n",value.size());
            continue;
        }
        assert(!strcmp(reply,"OK") && savedByCli() && changePrefs(draft,false));
        meshOwner.finishCommand(meshOwner.acl.getClientByIdx(0),reply,1);
        service();
        auto result=disk;
        bool acknowledged=lastReply=="OK";
        auto mode=restart(result);
        assert(mode==Mode::Sealed || (mode==Mode::Guard && !acknowledged));
        const auto* name=meshOwner._prefs.node_name;
        assert(acknowledged && mode==Mode::Sealed && value==name && nodus::validUtf8(name,strlen(name)));
        printf("Native radio edge: requested=%u stored=%u validUTF8=%d exact=%d ACK=%d advert=%u->%u\n",
          unsigned(value.size()),unsigned(strlen(name)),int(nodus::validUtf8(name,strlen(name))),
          int(value==name),int(acknowledged),unsigned(initial),unsigned(meshOwner._prefs.advert_interval));
    }
    puts("PASS remote owner persistence after authorization, deferred ACK, preserved ACL, credentials and radio");
}
