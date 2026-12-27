#include "mesh_settings.h"
#include "manual_ota.h"
#include "../../examples/simple_repeater/MyMesh.h"
#include <SHA256.h>
#include <helpers/AdvertDataHelpers.h>
#include "first_access.h"
#include "owner_commands.h"
#include "../network/utf8.h"
#include <algorithm>
#include <cmath>
#include <iterator>

using nodus::alpha::MeshAction;
using nodus::alpha::MeshRequest;
using nodus::alpha::MeshRadio;
using nodus::alpha::MeshView;
using nodus::storage::Status;

namespace {
struct NativeFile {
    const char* current;
    const char* stage;
    const char* previous;
};
constexpr NativeFile regionsFile{"/regions2", "/regions-web.tmp", "/regions-web.bak"};

bool recover(fs::FS& fs, const NativeFile& path) {
    return fs.exists(path.current) || !fs.exists(path.previous) || fs.rename(path.previous, path.current);
}

// SPIFFS refuses to rename over an existing entry. A reset between the two
// renames restores the last committed file before MeshCore reads preferences.
bool install(fs::FS& fs, const NativeFile& path) {
    if (!recover(fs, path)) return false;
    if (fs.exists(path.previous) && !fs.remove(path.previous)) return false;
    if (fs.exists(path.current) && !fs.rename(path.current, path.previous)) return false;
    if (!fs.rename(path.stage, path.current)) {
        recover(fs, path);
        return false;
    }
    // A previous file left after a power cut is harmless with a committed current file.
    if (fs.exists(path.previous)) fs.remove(path.previous);
    return true;
}

bool describeRegions(RegionMap& map, MeshView& out) {
    static_assert(MAX_REGION_ENTRIES + 1 <= sizeof(out.regions) / sizeof(out.regions[0]), "region view capacity");
    SHA256 hash;
    hash.reset();
    const auto* home = map.getHomeRegion();
    const auto* def = map.getDefaultRegion();
    out.home = home ? home->id : 0;
    out.defaultRegion = def ? def->id : 0;
    hash.update(&out.home, sizeof(out.home));
    hash.update(&out.defaultRegion, sizeof(out.defaultRegion));
    out.count = map.getCount() + 1;
    for (unsigned i = 0; i < out.count; ++i) {
        const auto* native = i ? map.getByIdx(i - 1) : map.getRoot();
        const size_t n = strnlen(native->name, sizeof(native->name));
        if (n == 0 || n >= sizeof(native->name)) return false;
        auto& row = out.regions[i];
        row.id = native->id;
        row.parent = native->parent;
        row.flood = !(native->flags & REGION_DENY_FLOOD);
        memcpy(row.name, native->name, n + 1);
        hash.update(&row.id, sizeof(row.id));
        hash.update(&row.parent, sizeof(row.parent));
        hash.update(&native->flags, sizeof(native->flags));
        hash.update(row.name, n + 1);
    }
    hash.finalize(&out.revision, sizeof(out.revision));
    return true;
}

bool changeRegion(RegionMap& map, const MeshRequest& request) {
    if (request.action == MeshAction::Add) {
        if (!request.name[0] || !map.findById(request.parent) || map.findByName(request.name)) return false;
        auto* added = map.putRegion(request.name, request.parent);
        if (!added) return false;
        if (request.flood) added->flags &= ~REGION_DENY_FLOOD;
        return true;
    }
    auto* entry = map.findById(request.id);
    if (!entry) return false;
    switch (request.action) {
    case MeshAction::Flood:
        if (request.flood) entry->flags &= ~REGION_DENY_FLOOD;
        else entry->flags |= REGION_DENY_FLOOD;
        return true;
    case MeshAction::Home:
        map.setHomeRegion(entry);
        return true;
    case MeshAction::Default:
        if (entry->id) entry->flags &= ~REGION_DENY_FLOOD;
        map.setDefaultRegion(entry->id ? entry : nullptr);
        return true;
    case MeshAction::Remove:
        return entry != map.getHomeRegion() && entry != map.getDefaultRegion() && map.removeRegion(*entry);
    default: return false;
    }
}

// MeshCore serializes fields individually. Keep those small writes in RAM and
// check the complete native representation in flash before installing it.
bool describeLocation(const NodePrefs& prefs, MeshView& out) {
    if (!std::isfinite(prefs.node_lat) || !std::isfinite(prefs.node_lon) ||
        std::fabs(prefs.node_lat) > 90 || std::fabs(prefs.node_lon) > 180) return false;
    out.locationPolicy = prefs.advert_loc_policy;
    out.latitudeE6 = std::lround(prefs.node_lat * 1e6);
    out.longitudeE6 = std::lround(prefs.node_lon * 1e6);
    SHA256 hash;
    hash.reset();
    hash.update(&out.locationPolicy, sizeof(out.locationPolicy));
    hash.update(&out.latitudeE6, sizeof(out.latitudeE6));
    hash.update(&out.longitudeE6, sizeof(out.longitudeE6));
    hash.finalize(&out.revision, sizeof(out.revision));
    return true;
}

Status changeLocation(NodePrefs& prefs, const MeshRequest& request, MeshView& out) {
    if (!describeLocation(prefs, out)) return Status::Damaged;
    if (request.action == MeshAction::Location) return Status::Ok;
    if (out.revision != request.expectedRevision) return Status::Stale;
    NodePrefs saved;
    nodus::access::Scrub wipe{static_cast<NodeFields*>(&saved),sizeof(NodeFields)};
    static_cast<NodeFields&>(saved) = prefs;
    if (request.action == MeshAction::SetLocation) {
        saved.advert_loc_policy = ADVERT_LOC_PREFS;
        saved.node_lat = request.latitudeE6 / 1e6;
        saved.node_lon = request.longitudeE6 / 1e6;
    } else saved.advert_loc_policy = ADVERT_LOC_NONE;

    if (!describeLocation(saved,out)) return Status::Invalid;
    return nodus::access::changePrefs(saved,true) ? Status::Ok : Status::Unavailable;
}

// MeshCore serializes MHz with four decimal places. Compare in those same
// 100-Hz units rather than exposing the binary32 rounding of the SX1262 input.
bool describeRadio(const NodePrefs& prefs, MeshView& out) {
    if (!std::isfinite(prefs.freq) || prefs.freq < 150 || prefs.freq > 2500 ||
        !std::isfinite(prefs.bw) || prefs.bw <= 0 || prefs.bw > 500) return false;
    auto& r = out.radio;
    r = {uint32_t(std::lround(double(prefs.freq) * 10000)) * 100,
         uint32_t(std::lround(double(prefs.bw) * 1000)), uint16_t(prefs.advert_interval * 2),
         prefs.flood_advert_interval, prefs.sf, prefs.cr, uint8_t(prefs.path_hash_mode + 1), prefs.tx_power_dbm};
    SHA256 hash;
    hash.reset();
    hash.update(&r.frequencyHz, sizeof(r.frequencyHz));
    hash.update(&r.bandwidthHz, sizeof(r.bandwidthHz));
    hash.update(&r.advertMinutes, sizeof(r.advertMinutes));
    hash.update(&r.floodHours, sizeof(r.floodHours));
    hash.update(&r.sf, sizeof(r.sf));
    hash.update(&r.cr, sizeof(r.cr));
    hash.update(&r.pathBytes, sizeof(r.pathBytes));
    hash.update(&r.powerDbm, sizeof(r.powerDbm));
    hash.finalize(&out.revision, sizeof(out.revision));
    return true;
}

bool validRadio(const MeshRadio& radio, const MeshRadio& current) {
    static constexpr uint32_t widths[] = {7800, 10400, 15600, 20800, 31250, 41700, 62500, 125000, 250000, 500000};
    return radio.frequencyHz >= 863000000 && radio.frequencyHz <= 928000000 && radio.frequencyHz % 100 == 0
        && std::find(std::begin(widths), std::end(widths), radio.bandwidthHz) != std::end(widths)
        && radio.sf >= 5 && radio.sf <= 12 && radio.cr >= 5 && radio.cr <= 8
        && CommonRadioPrefs::validTxPower(radio.powerDbm) && radio.pathBytes >= 1 && radio.pathBytes <= 3
        && (radio.advertMinutes == current.advertMinutes || !radio.advertMinutes ||
           (radio.advertMinutes >= 60 && radio.advertMinutes <= 240 && radio.advertMinutes % 2 == 0))
        && (radio.floodHours == current.floodHours || !radio.floodHours || (radio.floodHours >= 3 && radio.floodHours <= 168));
}

void selectRadio(NodePrefs& prefs, const MeshRadio& r) {
    prefs.freq = float(r.frequencyHz / 1e6);
    prefs.bw = float(r.bandwidthHz / 1e3);
    prefs.sf = r.sf;
    prefs.cr = r.cr;
    prefs.tx_power_dbm = r.powerDbm;
    prefs.path_hash_mode = r.pathBytes - 1;
    prefs.advert_interval = r.advertMinutes / 2;
    prefs.flood_advert_interval = r.floodHours;
}

bool sameTune(const MeshRadio& a, const MeshRadio& b) {
    return a.frequencyHz == b.frequencyHz && a.bandwidthHz == b.bandwidthHz && a.sf == b.sf && a.cr == b.cr && a.powerDbm == b.powerDbm;
}

Status changeRadio(NodePrefs& prefs, const MeshRequest& request, MeshView& out, bool terminalHash = false) {
    if (!describeRadio(prefs, out)) return Status::Damaged;
    if (request.action == MeshAction::Radio) return Status::Ok;
    if (!terminalHash && out.revision != request.expectedRevision) return Status::Stale;
    const MeshRadio original = out.radio;
    auto desired = terminalHash ? original : request.radio;
    NodePrefs saved;
    nodus::access::Scrub wipe{static_cast<NodeFields*>(&saved),sizeof(NodeFields)};
    static_cast<NodeFields&>(saved) = prefs;
    if (terminalHash) {
        char reply[160]{};
        if (!saved.getRadioPrefs()->handleCommand(request.command, 0, reply) || strcmp(reply, "OK")) return Status::Invalid;
        desired.pathBytes = saved.path_hash_mode + 1;
    }
    if (!validRadio(desired, original)) return Status::Invalid;
    const bool tune = !sameTune(desired, original);
    if (tune && !radio_driver.canRetune()) return Status::Unavailable;
    selectRadio(saved, desired);
    saved.owner_radio_profile = 1;
    if (!describeRadio(saved,out) || !sameTune(out.radio,desired)) return Status::Invalid;
    return nodus::access::changePrefs(saved,true) ? Status::Ok : Status::Unavailable;
}

} // namespace

bool MyMesh::applySavedTune(const NodeFields& next, bool cli) {
    // The stock CLI applies frequency changes on reboot, power and gain immediately.
    if (cli) {
        if (_prefs.rx_boosted_gain != next.rx_boosted_gain &&
            !radio_driver.setRxBoostedGainMode(next.rx_boosted_gain)) return false;
        return _prefs.tx_power_dbm == next.tx_power_dbm ||
            radio_driver.trySetTxPower(next.tx_power_dbm) == RADIOLIB_ERR_NONE;
    }
    if (_prefs.freq == next.freq && _prefs.bw == next.bw && _prefs.sf == next.sf &&
        _prefs.cr == next.cr && _prefs.tx_power_dbm == next.tx_power_dbm) return true;
    if (!radio_driver.canRetune()) return false;
    const bool armed = radio_driver.nodusTxArmed();
    radio_driver.setNodusTxArmed(false);
    discardPendingTransmissions();
    radio_driver.setParams(next.freq,next.bw,next.sf,next.cr);
    if (!radio_driver.radioParamsReady() || radio_driver.trySetTxPower(next.tx_power_dbm) != RADIOLIB_ERR_NONE)
        return false;
    if (armed) radio_driver.setNodusTxArmed(true);
    return true;
}

bool nodus::alpha::recoverMeshFiles(fs::FS& fs) {
    return recover(fs, regionsFile);
}

void MyMesh::sendOtaNotice() {
    uint8_t key[32]{};
    char text[96]{};
    uint64_t request = 0;
    if (!nodus::access::configured() || nodus::access::busy() || !nodus::ota::pendingNotice(key,text,request)) return;
    ClientInfo* client = acl.getClient(key,PUB_KEY_SIZE);
    mesh::Packet* packet = nullptr;
    if (client && client->isAdmin() && !memcmp(client->id.pub_key,key,PUB_KEY_SIZE)) {
        uint8_t payload[5 + sizeof(text)]{};
        const uint32_t timestamp = getRTCClock()->getCurrentTimeUnique();
        memcpy(payload,&timestamp,4);
        payload[4] = TXT_TYPE_CLI_DATA << 2;
        const size_t len = strlen(text);
        memcpy(payload+5,text,len);
        _reply_echo.note(payload,len+5);
        packet = createDatagram(PAYLOAD_TYPE_TXT_MSG,client->id,client->shared_secret,payload,len+5);
        if (packet) {
            if (client->out_path_len == OUT_PATH_UNKNOWN) sendFloodScoped(default_scope,packet,0,_prefs.path_hash_mode+1);
            else sendDirect(packet,client->out_path,client->out_path_len,0);
        }
    }
    nodus::ota::noticeResult(key,request,packet != nullptr);
}

Status MyMesh::meshSettings(const MeshRequest& request, MeshView& out) {
    // Only the radio task enters here. A completed command consumes one
    // generation for this boot even if the HTTP reply gets lost.
    static uint64_t terminalRevision = 0;
    if (request.action == MeshAction::RunCommand &&
        (!request.command[0] || strpbrk(request.command,"\r\n"))) return Status::Invalid;
    if (request.action == MeshAction::UsbName ||
        (request.action == MeshAction::RunCommand && nodus::alpha::nameWrite(request.command))) {
        if (region_load_active) return Status::Unavailable;
        char command[sizeof(request.command)]{};
        memcpy(command, request.command, sizeof(command));
        // UsbName is the private, non-JSON local command channel. Never
        // grant that channel to the network terminal.
        if (request.action == MeshAction::UsbName && nodus::alpha::repeatWrite(command)) {
            handleCommand(0, command, out.reply);
            return nodus::access::writingWeb() ? Status::Ok : Status::Unavailable;
        }
        if (request.action == MeshAction::UsbName &&
            (!strcmp(command,"get name") || !strcmp(command,"get repeat"))) {
            handleCommand(0, command, out.reply);
            return !strncmp(out.reply,"> ",2) ? Status::Ok : Status::Unavailable;
        }
        if (!nodus::alpha::nameWrite(command)) return Status::Invalid;
        const char* name = command + 9;
        // A complete transport value must fit without cutting a UTF-8 character.
        // CommonCLI itself decides which characters MeshCore accepts.
        const size_t size = strlen(name);
        if (size >= sizeof(_prefs.node_name) || !nodus::validUtf8(name,size) ||
            strpbrk(name,"\r\n")) return Status::Invalid;
        if (request.action == MeshAction::RunCommand && request.expectedRevision != terminalRevision)
            return Status::Stale;
        NodePrefs draft;
        nodus::access::Scrub wipe{static_cast<NodeFields*>(&draft),sizeof(NodeFields)};
        static_cast<NodeFields&>(draft) = _prefs;
        nodus::access::resetSave();
        _cli.withDraft(draft,request.action == MeshAction::UsbName ? 0 : 1,command,out.reply);
        if (strcmp(out.reply,"OK") || !nodus::access::savedByCli() || strcmp(draft.node_name,name))
            return Status::Invalid;
        if (terminalRevision == UINT64_MAX) return Status::Unavailable;
        if (strcmp(draft.node_name,_prefs.node_name) || draft.advert_interval != _prefs.advert_interval) {
            if (!nodus::access::changePrefs(draft,true)) return Status::Unavailable;
        }
        out.revision = ++terminalRevision;
        return Status::Ok;
    }
    if (request.action == MeshAction::PerformRestart) {
        if (!radio_driver.canRetune()) return Status::Unavailable;
        board.reboot();
        return Status::IoError; // A completed hardware reboot does not return.
    }
    if (request.action == MeshAction::Terminal || request.action == MeshAction::RunCommand || request.action == MeshAction::ScheduleRestart) {
        out.reply[0] = 0;
        out.revision = terminalRevision;
        if (request.action == MeshAction::Terminal) return Status::Ok;
        if (request.action == MeshAction::RunCommand && nodus::alpha::terminalRead(request.command)) {
      if (region_load_active) return Status::Unavailable;
            if (nodus::ota::command(request.command, nullptr, 0, out.reply, sizeof(out.reply))) return Status::Ok;
            char command[sizeof(request.command)]{};
            memcpy(command, request.command, sizeof(command));
            handleCommand(1, command, out.reply);
            return Status::Ok;
        }
        const uint64_t id = strtoull(request.requestId, nullptr, 16);
        if (request.action == MeshAction::RunCommand &&
            nodus::ota::previousResult(request.command, nullptr, id, out.reply, sizeof(out.reply))) return Status::Ok;
        if (request.expectedRevision != terminalRevision) return Status::Stale;
        if (region_load_active || terminalRevision == UINT64_MAX) return Status::Unavailable;
        if (request.action == MeshAction::ScheduleRestart) {
            out.revision = ++terminalRevision;
            strcpy(out.reply, "OK restart scheduled");
            return Status::Ok;
        }
        if (nodus::ota::command(request.command, nullptr, id, out.reply, sizeof(out.reply))) {
            out.revision = ++terminalRevision;
            return Status::Ok;
        }
        if (!strncmp(request.command, "gps once",8)) {
            if (_prefs.advert_loc_policy == ADVERT_LOC_SHARE) {
                strcpy(out.reply, "Error, disable live location sharing before GNSS diagnostics");
                return Status::Invalid;
            }
            char command[sizeof(request.command)];
            strcpy(command, request.command);
            handleCommand(1, command, out.reply);
            out.revision = ++terminalRevision;
            return Status::Ok;
        }
        const char* line = request.command;
        if (!strcmp(line,"card private") || !strcmp(line,"card current")) {
            mesh::Packet* pkt;
            if (!strcmp(line,"card private")) {
                uint8_t data[MAX_ADVERT_DATA_SIZE];
                AdvertDataBuilder builder(ADV_TYPE_REPEATER, _prefs.node_name);
                const auto n = builder.encodeTo(data);
                pkt = createAdvert(self_id, data, n);
            } else {
                pkt = createSelfAdvert();
            }
            if (!pkt) return Status::Unavailable;
            // Same frame as Companion CMD_EXPORT_CONTACT, without its response byte.
            pkt->header |= ROUTE_TYPE_FLOOD;
            pkt->path_len = 0;
            uint8_t bytes[2 + PUB_KEY_SIZE + 4 + SIGNATURE_SIZE + MAX_ADVERT_DATA_SIZE];
            const unsigned n = pkt->writeTo(bytes);
            releasePacket(pkt);
            static_assert(sizeof(out.reply) >= 12 + 2 * sizeof(bytes), "card size");
            strcpy(out.reply, "meshcore://");
            mesh::Utils::toHex(out.reply + 11, bytes, n);
            out.reply[11 + 2*n] = 0;
        } else if (!strncmp(line,"advert",6)) {
            const bool local = !strcmp(line,"advert.zerohop");
            if (!local && strcmp(line,"advert")) return Status::Invalid;
            if (!radio_driver.nodusTxArmed()) return Status::Unavailable;
            auto* pkt = createSelfAdvert();
            if (!pkt) return Status::Unavailable;
            if (local) sendZeroHop(pkt,1500);
            else sendFloodScoped(default_scope,pkt,1500,_prefs.path_hash_mode + 1);
            strcpy(out.reply,"queued");
        } else if (!strcmp(line,"stats-core")) {
            formatStatsReply(out.reply);
        } else if (!strcmp(line,"stats-radio")) {
            formatRadioStatsReply(out.reply);
        } else if (!strcmp(line,"stats-packets")) {
            formatPacketStatsReply(out.reply);
        } else if (!strncmp(line,"discover.neighbors",18)) {
            if (!radio_driver.nodusTxArmed()) return Status::Unavailable;
            char command[sizeof(request.command)]{};
            strcpy(command,line);
            handleCommand(1,command,out.reply);
        } else {
            if (!nodus::alpha::webCommand(line)) return Status::Invalid;
            if ((!strncmp(line,"set tx ",7) || !strncmp(line,"set radio ",10) ||
                 !strncmp(line,"set radio.rxgain ",17) || !strncmp(line,"tempradio ",10)) &&
                (set_radio_at || revert_radio_at || !radio_driver.canRetune())) return Status::Unavailable;
            NodePrefs draft;
            nodus::access::Scrub wipe{static_cast<NodeFields*>(&draft),sizeof(NodeFields)};
            static_cast<NodeFields&>(draft) = _prefs;
            char command[sizeof(request.command)]{};
            strcpy(command,line);
            nodus::access::resetSave();
            // The nonzero discriminator excludes serial-only handlers. Web requests
            // have no signed sender timestamp and cannot perform clock sync.
            // The Heltec hook owns a separate pointer to dynamic preferences.
            // Keep it on the draft only during this synchronous call.
            const bool fem = !strncmp(line,"set radio.fem.rxgain ",21);
            if (fem) board.attachDynamicPrefs(draft.getCustom());
            _cli.withDraft(draft,1,command,out.reply);
            if (fem) board.attachDynamicPrefs(_prefs.getCustom());
            if (nodus::access::savedByCli()) {
                if (!strncmp(line,"set tx ",7) || !strncmp(line,"set radio ",10))
                    draft.owner_radio_profile = 1;
                if (!nodus::access::changePrefs(draft,true,true)) return Status::Unavailable;
            }
        }
        out.revision = ++terminalRevision;
        return Status::Ok;
    }
    if (request.action == MeshAction::Radio || request.action == MeshAction::SetRadio) {
        if (request.action == MeshAction::SetRadio && (set_radio_at || revert_radio_at || region_load_active)) return Status::Unavailable;
        return changeRadio(_prefs, request, out);
    }
    if (nodus::alpha::locationAction(request.action)) return changeLocation(_prefs, request, out);
    if (!describeRegions(region_map, out)) return Status::Damaged;
    if (request.action == MeshAction::Regions) return Status::Ok;
    if (request.expectedRevision != out.revision) return Status::Stale;
    if (region_load_active) return Status::Unavailable;

    temp_map = region_map;
    if (!changeRegion(temp_map, request) || !describeRegions(temp_map, out)) return Status::Invalid;
    const auto expected = out.revision;
    if (!temp_map.save(_fs, regionsFile.stage) || !temp_map.load(_fs, regionsFile.stage) ||
        !describeRegions(temp_map, out) || expected != out.revision || !install(*_fs, regionsFile))
        return Status::IoError;
    region_map = temp_map;
    if (request.action == MeshAction::Default) onDefaultRegionChanged(region_map.getDefaultRegion());
    return Status::Ok;
}
