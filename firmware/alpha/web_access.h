#pragma once

#include <stddef.h>
#include <stdint.h>

namespace nodus {
namespace alpha {

enum class AccessMode : uint8_t { Setup, Password, Open, Unavailable };
enum class AccessAction { Read, Login, SetPassword, Disable, Logout, SetLanguage };
enum class AccessResult { Ok, Denied, Limited, Invalid, Unavailable };

struct AccessReply {
    AccessMode mode = AccessMode::Unavailable;
    char token[65]{};
    uint32_t credentialMs = 0;
};

// A missing record offers first-time setup. Only an explicit choice stores Open.
struct WebCredential {
    uint8_t format = 1;
    AccessMode mode = AccessMode::Setup;
    uint8_t salt[16]{};
    uint8_t verifier[32]{};

    static WebCredential load();
    static void loadLanguage(char (&code)[3]);
    static bool saveLanguage(const char* code);
    bool save() const;
    bool setPassword(const char* password, size_t length);
    AccessResult check(const char* password, size_t length) const;
};

} // namespace alpha
} // namespace nodus
