#pragma once

#include <string.h>

namespace nodus {
namespace alpha {

// Only the mesh owner calls the CommonCLI filter and resetSave(). Remember
// the kind of write, not its value. TX lock can hide a saved "on", so the
// effective flag alone cannot distinguish "off" from an unrelated command.
enum class CliIntent : unsigned char { None, Draft, Companion, Repeat, Password };
inline CliIntent& cliIntent() { static CliIntent intent = CliIntent::None; return intent; }
inline bool repeatWrite(const char* line) {
    return !strcmp(line, "set repeat on") || !strcmp(line, "set repeat off");
}

// Match the same prefixes as the pinned CommonCLI before dispatching to it.
inline bool blocksLegacyCommand(const char* command, bool localSleepOnly = false) {
    // resetSave() brackets a native draft. Region import and arbitrary
    // calls without a draft retain the existing command block.
    const bool companion = cliIntent() == CliIntent::Companion;
    const bool draft = companion || cliIntent() == CliIntent::Draft;
    cliIntent() = CliIntent::None;
    if (companion && !strncmp(command, "password ", 9)) {
        cliIntent() = CliIntent::Password;
        return false;
    }
    if (draft && repeatWrite(command)) {
        cliIntent() = CliIntent::Repeat;
        return false;
    }
    static constexpr const char* prefixes[] = {
        "password", "get guest.password", "set guest.password", "get ro.password", "set ro.password",
        "set repeat ", "set prv.key ", "get prv.key", "start ota"
    };
    for (const char* prefix : prefixes) {
        if (strncmp(command, prefix, strlen(prefix)) == 0) return true;
    }
    if (localSleepOnly && (strncmp(command, "poweroff", 8) == 0 || strncmp(command, "shutdown", 8) == 0
        || strncmp(command, "powersaving on", 14) == 0 || strncmp(command, "powersaving off", 15) == 0)) {
        return true;
    }
    return strcmp(command, "erase") == 0;
}

// Web is an authenticated non-serial channel. CommonCLI remains the dispatcher.
// Keep unresolved transport/credential collisions explicit and testable.
inline bool webCommand(const char* line) {
    if (!*line || *line == ' ' || (strlen(line) >= 3 && line[2] == '|') ||
        strpbrk(line,"\r\n\t")) return false;
    static constexpr const char* conflicts[] = {
        "password", "get guest.password", "set guest.password", "get ro.password",
        "set ro.password", "get prv.key", "set prv.key", "get acl", "setperm ",
        "start ota", "erase", "set freq ", "clock sync", "reboot", "get bridge.secret", "set bridge.secret",
#if NODUS_ALPHA_OLED
        "poweroff", "shutdown", "powersaving on", "powersaving off",
#endif
    };
    for (auto prefix : conflicts) if (!strncmp(line,prefix,strlen(prefix))) return false;
    if (!strncmp(line,"clkreboot",9) && strcmp(line,"clkreboot")) return false;
    if (!strncmp(line,"region",6)) {
        const auto next = strchr(line,' ');
        if (next && !strncmp(next + strspn(next," "), "load", 4)) return false;
    }
    if (!strncmp(line,"log",3) && strcmp(line,"log start") && strcmp(line,"log stop") &&
        strcmp(line,"log erase")) return false;
    // Stock CommonCLI copies these arguments into tmp[PRV_KEY_SIZE*2+4].
    return (strncmp(line,"tempradio ",10) || strlen(line+10) < 132) &&
           (strncmp(line,"sensor set ",11) || strlen(line+11) < 132) &&
           (strncmp(line,"set extra.sf ",13) || strlen(line+13) < 132);
}

} // namespace alpha
} // namespace nodus
