#include "ota_catalog.h"

#include <cJSON.h>
#include <mbedtls/sha256.h>
#include <sodium/crypto_sign_ed25519.h>
#include <esp_heap_caps.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

namespace nodus {
namespace ota {

namespace {

using Json = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;
using Buffer = std::unique_ptr<uint8_t, decltype(&heap_caps_free)>;
constexpr size_t kTargetsCap = 16384;
const cJSON* field(const cJSON* obj, const char* key) { return cJSON_GetObjectItemCaseSensitive(obj, key); }
const char* str(const cJSON* obj, const char* key) {
    const auto* node = field(obj, key);
    return cJSON_IsString(node) ? node->valuestring : "";
}
bool eq(const cJSON* obj, const char* key, const char* value) { return !strcmp(str(obj,key),value); }
int64_t integer(const cJSON* node) {
    if (!cJSON_IsNumber(node) || !(node->valuedouble >= 0 && node->valuedouble <= INT32_MAX)) return -1;
    const auto value = static_cast<int64_t>(node->valuedouble);
    return value == node->valuedouble ? value : -1;
}
int64_t number(const cJSON* obj, const char* key) { return integer(field(obj,key)); }

// Bound depth before cJSON recurses. Exclude embedded NUL, floats and ambiguous integer encodings.
bool wire(const uint8_t* data, size_t len) {
    bool quoted = false;
    unsigned depth = 0;
    for (size_t i = 0; i < len; ++i) {
        const unsigned c = data[i];
        if (!c) return false;
        if (quoted) {
            if (c == '"') quoted = false;
            else if (c == '\\') {
                if (++i == len) return false;
                if (data[i] == 'u' && i + 4 < len && !memcmp(data + i + 1, "0000", 4)) return false;
            } else if (c < 32) return false;
            else if (c >= 128) {
                unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
                unsigned v = c & (0x7f >> (n + 1));
                if (c < 0xc2 || c > 0xf4 || i + n >= len) return false;
                for (unsigned j = 0; j < n; ++j) {
                    const unsigned next = data[++i];
                    if ((next & 0xc0) != 0x80) return false;
                    v = (v << 6) | (next & 63);
                }
                if ((n == 2 && v < 0x800) || (n == 3 && v < 0x10000) || v > 0x10ffff ||
                    (v >= 0xd800 && v <= 0xdfff)) return false;
            }
        } else if (c == '"') quoted = true;
        else if (c == '{' || c == '[') { if (++depth > 12) return false; }
        else if (c == '}' || c == ']') { if (depth == 0) return false; --depth; }
        else if (c >= '0' && c <= '9') {
            if (c == '0' && i + 1 < len && data[i+1] >= '0' && data[i+1] <= '9') return false;
            while (i + 1 < len && data[i+1] >= '0' && data[i+1] <= '9') ++i;
            if (i + 1 < len && (data[i+1] == '.' || data[i+1] == 'e' || data[i+1] == 'E')) return false;
        } else if (c == '-' || c == '+' || c >= 128) return false;
    }
    return depth == 0 && !quoted;
}

// TUF canonical JSON sorts object keys by code point (valid UTF-8 has the same byte order).
struct Canonical {
    uint8_t* out;
    size_t max, used;
    bool append(const char* s, size_t n) {
        if (n > max - used) return false;
        memcpy(out + used, s, n); used += n; return true;
    }
    bool string(const char* s) {
        if (!s || !append("\"",1)) return false;
        for (; *s; ++s) {
            if (static_cast<unsigned char>(*s) < 32) return false;
            if ((*s == '"' || *s == '\\') && !append("\\",1)) return false;
            if (!append(s,1)) return false;
        }
        return append("\"",1);
    }
    bool value(const cJSON* node) {
        if (!node) return false;
        if (cJSON_IsObject(node)) {
            if (!append("{",1)) return false;
            const char* previous = nullptr;
            const int count = cJSON_GetArraySize(node);
            if (count > 64) return false;
            for (int i = 0; i < count; ++i) {
                const cJSON* next = nullptr;
                for (auto* p = node->child; p; p = p->next) {
                    if ((!previous || strcmp(p->string,previous) > 0) && (!next || strcmp(p->string,next->string) < 0)) next = p;
                }
                if (!next || (i && !append(",",1)) || !string(next->string) || !append(":",1) || !value(next)) return false;
                previous = next->string;
            }
            return append("}",1);
        }
        if (cJSON_IsArray(node)) {
            if (!append("[",1)) return false;
            for (auto* p = node->child; p; p = p->next)
                if ((p != node->child && !append(",",1)) || !value(p)) return false;
            return append("]",1);
        }
        if (cJSON_IsString(node)) return string(node->valuestring);
        if (cJSON_IsTrue(node)) return append("true",4);
        if (cJSON_IsFalse(node)) return append("false",5);
        if (cJSON_IsNull(node)) return append("null",4);
        const auto v = integer(node);
        if (v < 0) return false;
        char buf[12];
        const int len = snprintf(buf,sizeof(buf),"%ld",static_cast<long>(v));
        return append(buf,len);
    }
};

Json parse(const uint8_t* data, size_t len, uint8_t* scratch) {
    Json json(nullptr,cJSON_Delete);
    if (!wire(data,len)) return json;
    const char* end = nullptr;
    auto* begin = reinterpret_cast<const char*>(data);
    json.reset(cJSON_ParseWithLengthOpts(begin,len,&end,false));
    if (!json) return json;
    while (end < begin + len && (*end == ' ' || *end == '\r' || *end == '\n' || *end == '\t')) ++end;
    // Validate the entire envelope, including duplicate keys outside signed.
    Canonical check{scratch,kTargetsCap,0};
    if (end != begin + len || !check.value(json.get())) json.reset();
    return json;
}

int64_t expiry(const char* s) {
    if (strlen(s) != 20) return 0;
    const char format[] = "0000-00-00T00:00:00Z";
    for (size_t i = 0; i < 20; ++i)
        if (format[i] == '0' ? s[i] < '0' || s[i] > '9' : s[i] != format[i]) return 0;
    const int year = atoi(s), month = atoi(s+5), day = atoi(s+8), hour = atoi(s+11), min = atoi(s+14), sec = atoi(s+17);
    constexpr int lengths[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (year < 2026 || year > 2099 || month < 1 || month > 12 || day < 1 ||
        day > lengths[month-1] + (month == 2 && year % 4 == 0) || hour > 23 || min > 59 || sec > 59) return 0;
    int64_t days = (year-1970)*365 + (year-1969)/4;
    for (int m = 1; m < month; ++m) days += lengths[m-1] + (m == 2 && year % 4 == 0);
    return ((days+day-1)*24+hour)*3600 + min*60 + sec;
}

bool signatures(const cJSON* env, const cJSON* root, const char* name, uint8_t* scratch) {
    const auto* allowed = field(field(root,"roles"),name);
    const auto* ids = field(allowed,"keyids");
    const auto threshold = number(allowed,"threshold");
    const auto* sigs = field(env,"signatures");
    const int total = cJSON_GetArraySize(sigs), count = cJSON_GetArraySize(ids);
    if (!cJSON_IsArray(sigs) || !cJSON_IsArray(ids) || total < 1 || total > 4 || count > 4 ||
        threshold < 1 || threshold > count) return false;
    Canonical data{scratch,kTargetsCap,0};
    if (!data.value(field(env,"signed"))) return false;
    unsigned verified = 0;
    for (auto* entry = sigs->child; entry; entry = entry->next) {
        const char* id = str(entry,"keyid");
        uint8_t key[32], sig[64];
        if (strlen(id) != 64 || !fromHex(str(entry,"sig"),sig,sizeof(sig))) continue;
        for (int i = 0; i < count; ++i) {
            const auto* candidate = cJSON_GetArrayItem(ids,i);
            if (!cJSON_IsString(candidate) || strcmp(candidate->valuestring,id)) continue;
            const auto* description = field(field(root,"keys"),id);
            if (eq(description,"keytype","ed25519") && eq(description,"scheme","ed25519") &&
                fromHex(str(field(description,"keyval"),"public"),key,sizeof(key)) &&
                crypto_sign_ed25519_verify_detached(sig,scratch,data.used,key) == 0) verified |= 1U << i;
            break; // Duplicate IDs/signatures cannot satisfy a threshold twice.
        }
    }
    return __builtin_popcount(verified) >= threshold;
}

struct Link { uint32_t version; size_t length; uint8_t hash[32]; };
bool link(const cJSON* obj, const char* name, size_t cap, Link& out) {
    const auto* ref = field(field(obj,"meta"),name);
    auto v = number(ref,"version"), len = number(ref,"length");
    if (v < 1 || len < 1 || size_t(len) > cap || !fromHex(str(field(ref,"hashes"),"sha256"),out.hash,32)) return false;
    out.version = v; out.length = len; return true;
}
bool contains(const cJSON* list, const char* value) {
    if (!cJSON_IsArray(list)) return false;
    for (auto* p = list->child; p; p = p->next) if (cJSON_IsString(p) && !strcmp(p->valuestring,value)) return true;
    return false;
}

bool token(const char* s, size_t max) {
    const size_t n = strlen(s);
    return n && n <= max && strspn(s,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+") == n;
}

bool semver(const char* s, bool prerelease) {
    if (!*s) return false;
    for (unsigned i = 0; i < 3; ++i) {
        const char* begin = s;
        while (*s >= '0' && *s <= '9') ++s;
        if (s == begin || (s-begin > 1 && *begin == '0') || (i < 2 && *s++ != '.')) return false;
    }
    if (!prerelease) return !*s;
    if (*s++ != '-') return false;
    for (;;) {
        const char* begin = s;
        bool numeric = true;
        while ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '-' || (*s >= '0' && *s <= '9')) {
            if (*s < '0' || *s > '9') numeric = false;
            ++s;
        }
        if (s == begin || (numeric && s-begin > 1 && *begin == '0')) return false;
        if (!*s) return true;
        if (*s++ != '.') return false;
    }
}

bool targets(const cJSON* body, const Board& board, Catalog& catalog, uint8_t* scratch) {
    const auto* control = field(field(body,"custom"),"nodus");
    const auto* entries = field(body,"targets");
    if (number(control,"schema") != 1 || !cJSON_IsBool(field(control,"auto_install_paused")) ||
        !cJSON_IsArray(field(control,"rollback_edges")) || cJSON_GetArraySize(field(control,"rollback_edges")) > 8 ||
        field(body,"delegations") || !cJSON_IsObject(entries) || cJSON_GetArraySize(entries) > int(kMaxTargets)) return false;
    for (auto* e = field(control,"rollback_edges")->child; e; e = e->next) {
        if (!eq(e,"target_id","heltec_v4") || !eq(e,"partition_layout","nodus-ab-v1") ||
            !eq(e,"update_line","heltec_v4/observer_repeater/nodus-ab-v1/standard") || !eq(e,"migration_id","identity-v1")) continue;
        auto& edge = catalog.edges[catalog.edgeCount++];
        edge.expires = expiry(str(e,"expires"));
        if (!edge.expires || !fromHex(str(e,"from_sha256"),edge.from,32) ||
            !fromHex(str(e,"to_sha256"),edge.to,32)) return false;
    }
    for (auto* item = entries->child; item; item = item->next) {
        const auto* custom = field(field(item,"custom"),"nodus");
        const auto* a = field(custom,"artifact");
        const auto* assessment = field(custom,"assessment");
        if (number(custom,"schema") != 1) return false;
        if (!eq(a,"target_id","heltec_v4") || !contains(field(a,"pcb_profiles"),board.pcb) ||
            !eq(a,"role","observer_repeater") || !eq(a,"artifact_kind","app")) continue;
        uint8_t commit[32];
        const char* source = str(a,"source_commit");
        const char* file = str(a,"artifact_filename");
        const char* suffix = strrchr(file,'.');
        if (!token(str(a,"release_id"),128) || !*str(a,"display_version") || strlen(str(a,"display_version")) > 128 ||
            !token(file,160) || !suffix || strcmp(suffix,".bin") || !fromHex(str(a,"meshcore_commit"),commit,20) ||
            (!fromHex(source,commit,20) && !fromHex(source,commit,32)) || !token(str(a,"assets_bundle"),128) ||
            !token(str(a,"build_profile"),96) || !token(str(a,"toolchain_id"),96) ||
            !expiry(str(assessment,"changed_at")) || !token(str(assessment,"reason_code"),64) ||
            !token(str(assessment,"evidence_id"),128)) return false;
        if (number(a,"api_schema") != 1) continue;
        if ((!eq(assessment,"maturity","Testing") && !eq(assessment,"maturity","Pilot") && !eq(assessment,"maturity","Stable")) ||
            number(assessment,"revision") < 1 || !eq(a,"update_line","heltec_v4/observer_repeater/nodus-ab-v1/standard") ||
            !eq(a,"partition_layout","nodus-ab-v1") || !eq(a,"boot_contract","heltec-v4-idf447-ab-v1") ||
            !eq(a,"chip","esp32s3") || number(a,"flash_bytes") != 0x1000000 || number(a,"psram_min_bytes") < 1 ||
            uint64_t(number(a,"psram_min_bytes")) > board.psram || !eq(a,"security_profile","standard") ||
            number(a,"security_version") != 0 || field(a,"required_capabilities")) continue;
        const auto* cfg = field(a,"config");
        const auto* schemas = field(cfg,"read_schemas");
        bool readable = false;
        if (cJSON_IsArray(schemas)) for (auto* p = schemas->child; p; p = p->next) readable |= integer(p) == board.schema;
        if (!readable || number(cfg,"write_schema") != board.schema || number(cfg,"rollback_read_schema") != board.schema ||
            !eq(cfg,"migration_id","identity-v1")) continue;
        const char* version = str(a,"version");
        const bool preview = eq(a,"release_kind","preview");
        char full[32];
        if ((!preview && !eq(a,"release_kind","normal")) || !semver(str(a,"nodus_version"),preview) ||
            !semver(str(a,"meshcore_version"),false) || snprintf(full,sizeof(full),"%s+mc.%s",str(a,"nodus_version"),
                str(a,"meshcore_version")) >= int(sizeof(full)) || strcmp(full,version)) return false;
        const char* digest = str(field(item,"hashes"),"sha256");
        const auto bytes = number(item,"length"), order = number(a,"release_order");
        Target t{};
        if (!fromHex(digest,t.hash,32) || bytes < 256 || bytes > int64_t(kMaxImage) || order < 1) return false;
        char path[96];
        snprintf(path,sizeof(path),"blobs/sha256/%s/app.bin",digest);
        if (strcmp(path,item->string)) return false;
        Canonical artifact{scratch,kTargetsCap,0};
        if (!artifact.value(a) || mbedtls_sha256_ret(scratch,artifact.used,t.descriptor,0)) return false;
        for (size_t i=0; i<catalog.count; ++i) {
            const auto& other = catalog.targets[i];
            const int cmp = precedence(other.version,version);
            if (!cmp || other.order == order || (cmp < 0) != (other.order < order)) return false;
        }
        strcpy(t.version,version); t.bytes = bytes; t.order = order; t.preview = preview;
        t.available = eq(assessment,"distribution","Available");
        t.revoked = eq(assessment,"distribution","Revoked");
        if (!t.available && !t.revoked && !eq(assessment,"distribution","Paused")) return false;
        catalog.targets[catalog.count++] = t;
    }
    return true;
}

} // namespace

// Inputs have passed semver(). Numeric identifiers may exceed a machine integer.
int precedence(const char* lhs, const char* rhs) {
    bool pre = false;
    for (unsigned part = 0;; ++part) {
        const char* a = lhs; const char* b = rhs;
        const char* delimiters = pre ? ".+" : ".-+";
        const size_t an = strcspn(a,delimiters), bn = strcspn(b,delimiters);
        const bool ai = strspn(a,"0123456789") == an, bi = strspn(b,"0123456789") == bn;
        if (ai != bi) return ai ? -1 : 1;
        if (ai && an != bn) return an < bn ? -1 : 1;
        const int cmp = memcmp(a,b,std::min(an,bn));
        if (cmp) return cmp;
        if (an != bn) return an < bn ? -1 : 1;
        lhs += an; rhs += bn;
        if (!pre && part == 2) {
            if ((*lhs == '-') != (*rhs == '-')) return *lhs == '-' ? -1 : 1;
            if (*lhs != '-') return 0;
            pre = true;
        } else if (pre && (*lhs != '.' || *rhs != '.')) {
            return (*lhs == '.') - (*rhs == '.');
        }
        ++lhs; ++rhs;
    }
}

const char* readCatalog(const uint8_t* rootBytes, size_t rootLen, Read read, void* context,
                        const storage::Trust& floor, int64_t latestUtc, const Board& board, Catalog& out) {
    out = {};
    if (!rootLen || rootLen > 8192) return "publisher root unavailable";
    if (latestUtc < 1767225600) return "trusted time unavailable";
    Buffer data(static_cast<uint8_t*>(heap_caps_malloc(kTargetsCap+1,MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)),heap_caps_free);
    Buffer scratch(static_cast<uint8_t*>(heap_caps_malloc(kTargetsCap,MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)),heap_caps_free);
    if (!data || !scratch) return "metadata memory unavailable";
    auto root = parse(rootBytes,rootLen,scratch.get());
    const auto* keys = field(root.get(),"signed");
    const auto rv = number(keys,"version");
    out.expires = expiry(str(keys,"expires"));
    if (!eq(keys,"_type","root") || !eq(keys,"spec_version","1.0.37") || rv < 1 || rv < floor.root ||
        !cJSON_IsTrue(field(keys,"consistent_snapshot")) || out.expires <= latestUtc ||
        !signatures(root.get(),keys,"root",scratch.get())) return "publisher root rejected";
    out.floors.root = rv;
    if (mbedtls_sha256_ret(rootBytes,rootLen,out.roleHashes[0],0)) return "root digest unavailable";
    const char* roles[] = {"timestamp","snapshot","targets"};
    const size_t caps[] = {2048,4096,kTargetsCap};
    const uint32_t floors[] = {floor.timestamp,floor.snapshot,floor.targets};
    uint32_t* versions[] = {&out.floors.timestamp,&out.floors.snapshot,&out.floors.targets};
    Link expected{};
    for (unsigned i = 0; i < 3; ++i) {
        char path[48];
        if (i) snprintf(path,sizeof(path),"%lu.%s.json",static_cast<unsigned long>(expected.version),roles[i]);
        else strcpy(path,"timestamp.json");
        size_t len = 0;
        if (!read(context,path,data.get(),caps[i],len) || !len || len > caps[i]) return "could not read signed catalog";
        if (mbedtls_sha256_ret(data.get(),len,out.roleHashes[i+1],0)) return "catalog digest unavailable";
        if (i) {
            if (expected.length != len || memcmp(expected.hash,out.roleHashes[i+1],32))
                return "catalog length or hash differs";
        }
        auto env = parse(data.get(),len,scratch.get());
        const auto* body = field(env.get(),"signed");
        const auto v = number(body,"version");
        const auto until = expiry(str(body,"expires"));
        if (!eq(body,"_type",roles[i]) || !eq(body,"spec_version","1.0.37") || v < 1 || v < floors[i] ||
            (i && uint32_t(v) != expected.version) || until <= latestUtc ||
            !signatures(env.get(),keys,roles[i],scratch.get())) return "catalog signature, version or expiry rejected";
        out.expires = std::min(until,out.expires);
        *versions[i] = v;
        if (i < 2 && !link(body,i ? "targets.json" : "snapshot.json",caps[i+1],expected)) return "invalid catalog reference";
        if (i == 2 && !targets(body,board,out,scratch.get())) return "invalid release descriptor";
    }
    return nullptr;
}

} // namespace ota
} // namespace nodus
