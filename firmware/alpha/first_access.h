#pragma once
#include "access_rules.h"
#include "owner_commands.h"

class NodePrefs;
class ClientACL;
namespace mesh { class LocalIdentity; }

namespace nodus {
namespace alpha {
bool accessAvailable();
uint64_t radioRevision();
bool persistRepeat(uint64_t revision, bool requested);
bool migrateName(NodePrefs& active, bool (*adopt)(NodePrefs&,const char*));
}
namespace access {

// Published state contains no credentials. Only the mesh owner changes it.
constexpr uint32_t routeDelayMs = 5000;
Mode mode();
bool configured();
bool busy();
// Exclude a concurrent Config write or transition without blocking the mesh.
class Exclusion {
    bool acquired;
public:
    Exclusion();
    ~Exclusion();
    Exclusion(const Exclusion&) = delete;
    Exclusion& operator=(const Exclusion&) = delete;
    explicit operator bool() const { return acquired; }
};
void boot(bool emptyConfig);
bool load(NodePrefs&, ClientACL&, const mesh::LocalIdentity&);

// Private USB protocol, handled by the console task.
void consoleTick();
void cancelUsb();
bool usb(char* frame, const char* binding, uint64_t now, bool clean, char* reply, size_t capacity);
bool takeReceipt(char* result, size_t capacity);
bool writingWeb();
bool takeWebResult(bool& success);

// Mesh task. No FS or heap calls.
bool changePrefs(NodePrefs& proposed, bool web, bool webCli = false);
void captureSave();
bool savedByCli();
void resetSave(bool companion = false);
} // namespace access
} // namespace nodus
