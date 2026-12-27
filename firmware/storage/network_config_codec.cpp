#include "network_config_codec.h"

#include "record.h"
#include "../network/broker_presets.h"
#include "../network/utf8.h"

#include <string.h>
#include <initializer_list>

namespace nodus {
namespace storage {
OperatingConfig defaultOperation() {
    OperatingConfig value{};
    strcpy(value.ntpServer, "pool.ntp.org");
    value.customEnabled = true; // Schema 4 always attempted its TLS destination.
    value.customEvents = 7;
    value.contrastStep = 1;
    return value;
}

DestinationSettings defaultDestinations() {
    DestinationSettings value{};
    value.service[0] = BrokerService::MeshCoreTel;
    value.service[1] = BrokerService::Custom;
    value.events[0] = 1;
    value.events[1] = 7;
    for (auto& pref : value.preferences) pref.events = 1;
    value.preferences[receiverIndex(BrokerService::Custom)].events = 7;
    strcpy(value.customPath, "/mqtt");
    return value;
}

ProfileSettings defaultProfiles() {
    ProfileSettings p{};
    strcpy(p.ntpFallback, "162.159.200.123");
    p.temperatureWarn = 60;
    p.temperatureHot = 75;
    p.kctNoiseWarn = -80;
    p.kctNoiseHot = -70;
    p.gcNoiseWarn = -83;
    p.gcNoiseHot = -76;
    p.gcNoiseEnabled = true;
    p.oledTimeoutSeconds = 20;
    return p;
}

void rememberDestinationSlots(DestinationSettings& d, const OperatingConfig& op, const DestinationSettings* previous) {
    // An enabled slot is authoritative when an old record also assigned its service to an idle slot.
    for (bool active : {false, true}) {
        for (size_t i = 0; i < 2; ++i) {
            const auto service = d.service[i];
            if ((i ? op.customEnabled : op.meshcoretelEnabled) != active || service > BrokerService::Waev) continue;
            if (previous && !active && service == previous->service[i] && d.events[i] == previous->events[i]
                && !strncmp(d.region[i], previous->region[i], sizeof(d.region[i]))) continue;
            auto& pref = d.preferences[receiverIndex(service)];
            memcpy(pref.region, d.region[i], sizeof(pref.region));
            pref.events = d.events[i];
            if (service == BrokerService::CanadaPrimary || service == BrokerService::CanadaBackup)
                d.canadaBackup = service == BrokerService::CanadaBackup;
        }
    }
}

namespace detail {
namespace {

template <size_t Capacity>
size_t fieldLength(const char (&field)[Capacity]) {
    const auto* end = static_cast<const char*>(memchr(field, '\0', Capacity));
    return end ? static_cast<size_t>(end - field) : Capacity;
}

bool text(const char* field, size_t length, bool allowHighBytes = false) {
    for (size_t i = 0; i < length; ++i) {
        const auto byte = static_cast<unsigned char>(field[i]);
        if (byte < 32 || byte == 127 || (!allowHighBytes && byte > 127)) {
            return false;
        }
    }
    return true;
}

bool alphaNumeric(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool host(const char* value, size_t length) {
    size_t label = 0;
    for (size_t i = 0; i < length; ++i) {
        const char byte = value[i];
        if (byte == '.') {
            if (label == 0 || !alphaNumeric(value[i - 1])) {
                return false;
            }
            label = 0;
        } else {
            if ((!alphaNumeric(byte) && !(byte == '-' && label != 0)) || label == 63) {
                return false;
            }
            ++label;
        }
    }
    return label != 0 && alphaNumeric(value[length - 1]);
}

bool validProfiles(const NetworkConfig& config) {
    const auto& p = config.profiles;
    const auto fallback = fieldLength(p.ntpFallback);
    if (!fallback || fallback == sizeof(p.ntpFallback) || !host(p.ntpFallback, fallback)
        || p.temperatureWarn < -40 || p.temperatureHot > 125 || p.temperatureWarn >= p.temperatureHot
        || p.kctNoiseWarn < -160 || p.kctNoiseHot > 0 || p.kctNoiseWarn >= p.kctNoiseHot
        || p.gcNoiseWarn < -160 || p.gcNoiseWarn > 0 || p.gcNoiseHot < -160 || p.gcNoiseHot > 0
        || (p.gcNoiseEnabled && p.gcNoiseWarn >= p.gcNoiseHot)
        || p.oledTimeoutSeconds < 5 || p.oledTimeoutSeconds > 3600) return false;
    const char* previous = config.ssid;
    for (const auto& backup : config.backupWifi) {
        const auto n = fieldLength(backup.ssid), pass = fieldLength(backup.passphrase);
        if (!n && pass) return false;
        if (n && (!*previous || n == sizeof(backup.ssid) || !text(backup.ssid, n, true)
            || pass < 8 || pass == sizeof(backup.passphrase) || !text(backup.passphrase, pass)
            || !strcmp(config.ssid, backup.ssid) || !strcmp(previous, backup.ssid))) return false;
        previous = backup.ssid;
    }
    return true;
}

bool validReceiver(BrokerService service, uint8_t events, const char (&region)[4]) {
    if (service > BrokerService::Waev || !events || events > 7) return false;
    const auto* preset = network::preset(service);
    if (preset && (events & ~preset->events)) return false;
    const auto n = fieldLength(region);
    return !n || (n == 3 && region[0] >= 'A' && region[0] <= 'Z'
        && region[1] >= 'A' && region[1] <= 'Z' && region[2] >= 'A' && region[2] <= 'Z');
}

bool validDestinations(const NetworkConfig& config) {
    const auto& d = config.destinations;
    for (size_t i = 0; i < 2; ++i) {
        if (!validReceiver(d.service[i], d.events[i], d.region[i])) return false;
    }
    if (config.common.schema >= kServicePreferencesSchema) {
        for (size_t i = 0; i < kReceiverCount; ++i) {
            const auto& pref = d.preferences[i];
            if (!validReceiver(receiverService(i, d.canadaBackup), pref.events, pref.region)) return false;
        }
        for (size_t i = 0; i < 2; ++i) {
            if (!(i ? config.operation.customEnabled : config.operation.meshcoretelEnabled)) continue;
            const auto index = receiverIndex(d.service[i]);
            const auto& pref = d.preferences[index];
            if (receiverService(index, d.canadaBackup) != d.service[i] || pref.events != d.events[i]
                || strcmp(pref.region, d.region[i])) return false;
        }
    }
    const size_t name = fieldLength(d.customName);
    if (name == sizeof(d.customName) || (name && config.common.schema < kNamedReceiverSchema)
        || !text(d.customName, name, true) || !validUtf8(d.customName, name)) return false;
    const size_t audience = fieldLength(d.customAudience);
    if (audience == sizeof(d.customAudience) || (audience && !host(d.customAudience, audience))
        || (d.customJwt && (!audience || config.operation.customTransport != BrokerTransport::Wss))
        || (config.common.schema < kCustomLoginSchema && (d.customJwt || audience))) return false;
    const size_t path = fieldLength(d.customPath);
    if (!path || path >= sizeof(d.customPath) || d.customPath[0] != '/') return false;
    for (size_t i = 0; i < path; ++i) {
        const char ch = d.customPath[i];
        if (!alphaNumeric(ch) && ch != '/' && ch != '-' && ch != '_' && ch != '.' && ch != '~') return false;
    }
    const bool bothEnabled = config.operation.meshcoretelEnabled && config.operation.customEnabled;
    if (bothEnabled && d.service[0] == d.service[1]) return false;
    for (unsigned i = 0; i < 2; ++i) {
        const bool enabled = i == 0 ? config.operation.meshcoretelEnabled : config.operation.customEnabled;
        if (!enabled || d.service[i] != BrokerService::Custom) continue;
        // The observer protocol attaches raw data to RX/TX packets.
        if (d.customJwt && !(d.events[i] & 3)) return false;
        // A manually entered endpoint cannot change MeshCoreTel's RX-only contract.
        if (!strncasecmp(config.brokerHost, network::preset(BrokerService::MeshCoreTel)->host, sizeof(config.brokerHost))) return false;
        const auto* other = network::preset(d.service[1 - i]);
        if (bothEnabled && other && other->path && config.operation.customTransport == BrokerTransport::Wss
            && config.brokerPort == 443 && !strncasecmp(config.brokerHost, other->host, sizeof(config.brokerHost))
            && !strcmp(d.customPath, other->path)) return false;
    }
    return d.webIdleMinutes == 0 || d.webIdleMinutes == 15 || d.webIdleMinutes == 30 || d.webIdleMinutes == 60;
}

bool valid(const NetworkConfig& config) {
    const size_t ssid = fieldLength(config.ssid);
    const size_t passphrase = fieldLength(config.wifiPassphrase);
    const size_t name = fieldLength(config.brokerHost);
    const size_t user = fieldLength(config.brokerUser);
    const size_t password = fieldLength(config.brokerPassword);
    const bool routes = config.common.schema >= kDestinationConfigSchema && config.common.schema <= kNamedReceiverSchema;
    const bool profiles = routes || config.common.schema == kProfileConfigSchema;
    if (routes && !validDestinations(config)) return false;
    const bool operating = profiles || config.common.schema == kOperatingConfigSchema;
    const bool alpha = operating || config.common.schema == kAlphaConfigSchema;
    if (operating) {
        const auto& op = config.operation;
        const size_t server = fieldLength(op.ntpServer);
        if (!server || server == sizeof(op.ntpServer) || !host(op.ntpServer, server)
            || op.utcOffsetMinutes < -720 || op.utcOffsetMinutes > 840
            || op.frontEnd > RadioFrontEnd::Kct8103l || (op.txAllowed && op.frontEnd == RadioFrontEnd::Unselected)
            || op.customTransport > BrokerTransport::Wss || op.customEvents > 7
            || (op.customEnabled && !op.customEvents) || op.contrastStep > 3) return false;
    }
    const bool wifiUnset = operating && !ssid && !passphrase;
    const bool customUsed = routes
        ? (config.operation.meshcoretelEnabled && config.destinations.service[0] == BrokerService::Custom)
          || (config.operation.customEnabled && config.destinations.service[1] == BrokerService::Custom)
        : config.operation.customEnabled;
    const bool brokerUnset = operating && !customUsed && !name && !config.brokerPort && !user && !password;
    if ((!alpha && config.common.schema != kNetworkConfigSchema) || config.common.reportSeconds < 1
        || config.common.reportSeconds > 3600
        || (!wifiUnset && (!ssid || passphrase < 8)) || ssid == sizeof(config.ssid) || !text(config.ssid, ssid, !alpha || profiles)
        || passphrase == sizeof(config.wifiPassphrase) || !text(config.wifiPassphrase, passphrase)
        || (!brokerUnset && (!config.brokerPort || name == sizeof(config.brokerHost) || !host(config.brokerHost, name)))
        || user == sizeof(config.brokerUser) || password == sizeof(config.brokerPassword)
        || (user == 0) != (password == 0) || !text(config.brokerUser, user)
        || !text(config.brokerPassword, password) || fieldLength(config.region) != 3) {
        return false;
    }
    for (size_t i = 0; i < 3; ++i) {
        if (config.region[i] < 'A' || config.region[i] > 'Z') {
            return false;
        }
    }
    if (profiles && !validProfiles(config)) return false;
    const size_t nodeName = fieldLength(config.nodeName);
    return alpha ? (nodeName < sizeof(config.nodeName)
                    && text(config.nodeName, nodeName))
                 : (nodeName == 0 && !config.repeater);
}

template <size_t Capacity>
void append(uint8_t*& cursor, const char (&field)[Capacity]) {
    const size_t length = fieldLength(field);
    *cursor++ = static_cast<uint8_t>(length);
    memcpy(cursor, field, length);
    cursor += length;
}

template <size_t Capacity>
bool take(const uint8_t*& cursor, const uint8_t* end, char (&field)[Capacity]) {
    if (cursor == end) {
        return false;
    }
    const size_t length = *cursor++;
    if (length >= Capacity || length > static_cast<size_t>(end - cursor)
        || memchr(cursor, '\0', length)) {
        return false;
    }
    memcpy(field, cursor, length);
    field[length] = '\0';
    cursor += length;
    return true;
}

} // namespace

size_t encodeNetworkConfig(const NetworkConfig& config, uint8_t (&payload)[kNetworkPayloadLimit]) {
    if (!valid(config)) {
        return 0;
    }
    put(payload, 2, config.common.reportSeconds);
    payload[2] = config.common.localDisplay ? 1 : 0;
    put(payload + 3, 2, config.brokerPort);
    uint8_t* cursor = payload + 5;
    append(cursor, config.ssid);
    append(cursor, config.wifiPassphrase);
    append(cursor, config.brokerHost);
    append(cursor, config.brokerUser);
    append(cursor, config.brokerPassword);
    append(cursor, config.region);
    if (config.common.schema >= kAlphaConfigSchema) {
        append(cursor, config.nodeName);
        *cursor++ = config.repeater ? 1 : 0;
    }
    if (config.common.schema >= kOperatingConfigSchema) {
        const auto& op = config.operation;
        append(cursor, op.ntpServer);
        put(cursor, 2, static_cast<uint16_t>(op.utcOffsetMinutes + 720));
        cursor += 2;
        *cursor++ = static_cast<uint8_t>(op.frontEnd);
        *cursor++ = (op.txAllowed ? 1 : 0) | (op.meshcoretelEnabled ? 2 : 0)
            | (op.customEnabled ? 4 : 0) | (op.clockHome ? 8 : 0) | (op.displayAlwaysOn ? 16 : 0)
            | (op.customMeshFormat ? 32 : 0);
        *cursor++ = static_cast<uint8_t>(op.customTransport);
        *cursor++ = op.customEvents;
        *cursor++ = op.contrastStep;
    }
    if (config.common.schema >= kProfileConfigSchema) {
        const auto& p = config.profiles;
        for (const auto& network : config.backupWifi) {
            append(cursor, network.ssid);
            append(cursor, network.passphrase);
        }
        append(cursor, p.ntpFallback);
        const int16_t bounds[] = {p.temperatureWarn, p.temperatureHot, p.kctNoiseWarn, p.kctNoiseHot, p.gcNoiseWarn, p.gcNoiseHot};
        for (const auto bound : bounds) { put(cursor, 2, static_cast<uint16_t>(bound + 160)); cursor += 2; }
        *cursor++ = p.gcNoiseEnabled ? 1 : 0;
        put(cursor, 2, p.oledTimeoutSeconds);
        cursor += 2;
    }
    if (config.common.schema >= kDestinationConfigSchema) {
        const auto& d = config.destinations;
        for (size_t i = 0; i < 2; ++i) {
            *cursor++ = static_cast<uint8_t>(d.service[i]);
            *cursor++ = d.events[i];
            append(cursor, d.region[i]);
        }
        append(cursor, d.customPath);
        put(cursor, 2, d.webIdleMinutes);
        cursor += 2;
        if (config.common.schema >= kServicePreferencesSchema) {
            *cursor++ = d.canadaBackup ? 1 : 0;
            for (const auto& pref : d.preferences) {
                for (int i = 0; i < 3; ++i) *cursor++ = pref.region[0] ? pref.region[i] : 0;
                *cursor++ = pref.events;
            }
        }
    }
    if (config.common.schema >= kCustomLoginSchema) {
        *cursor++ = config.destinations.customJwt ? 1 : 0;
        append(cursor, config.destinations.customAudience);
    }
    if (config.common.schema >= kNamedReceiverSchema) append(cursor, config.destinations.customName);
    return static_cast<size_t>(cursor - payload);
}

bool decodeNetworkConfig(uint16_t schema, const uint8_t* payload, size_t length, NetworkConfig& config) {
    if (length < 5 || length > kNetworkPayloadLimit || payload[2] > 1) {
        return false;
    }
    const uint8_t* cursor = payload + 5;
    const uint8_t* end = payload + length;
    config = {};
    config.common = {schema, static_cast<uint16_t>(get(payload, 2)), payload[2] == 1};
    config.brokerPort = static_cast<uint16_t>(get(payload + 3, 2));
    if (!take(cursor, end, config.ssid) || !take(cursor, end, config.wifiPassphrase)
        || !take(cursor, end, config.brokerHost) || !take(cursor, end, config.brokerUser)
        || !take(cursor, end, config.brokerPassword) || !take(cursor, end, config.region)) {
        return false;
    }
    if (schema >= kAlphaConfigSchema && schema <= kNamedReceiverSchema) {
        if (!take(cursor, end, config.nodeName) || cursor == end || *cursor > 1) {
            return false;
        }
        config.repeater = *cursor++ == 1;
    }
    config.operation = defaultOperation();
    config.profiles = defaultProfiles();
    config.operation.customMeshFormat = schema < kOperatingConfigSchema;
    if (schema >= kOperatingConfigSchema && schema <= kNamedReceiverSchema) {
        auto& op = config.operation;
        if (!take(cursor, end, op.ntpServer) || end - cursor < 7 || get(cursor, 2) > 1560) return false;
        op.utcOffsetMinutes = static_cast<int16_t>(get(cursor, 2)) - 720;
        cursor += 2;
        op.frontEnd = static_cast<RadioFrontEnd>(*cursor++);
        const uint8_t flags = *cursor++;
        if (flags & ~63) return false;
        op.customMeshFormat = flags & 32;
        op.txAllowed = flags & 1;
        op.meshcoretelEnabled = flags & 2;
        op.customEnabled = flags & 4;
        op.clockHome = flags & 8;
        op.displayAlwaysOn = flags & 16;
        op.customTransport = static_cast<BrokerTransport>(*cursor++);
        op.customEvents = *cursor++;
        op.contrastStep = *cursor++;
    }
    if (schema >= kProfileConfigSchema) {
        for (auto& network : config.backupWifi) {
            if (!take(cursor, end, network.ssid) || !take(cursor, end, network.passphrase)) return false;
        }
        auto& p = config.profiles;
        if (!take(cursor, end, p.ntpFallback) || end - cursor < 15) return false;
        int16_t* bounds[] = {&p.temperatureWarn, &p.temperatureHot, &p.kctNoiseWarn, &p.kctNoiseHot, &p.gcNoiseWarn, &p.gcNoiseHot};
        for (auto* bound : bounds) {
            const auto encoded = get(cursor, 2);
            if (encoded > 285) return false;
            *bound = static_cast<int16_t>(encoded) - 160;
            cursor += 2;
        }
        if (*cursor > 1) return false;
        p.gcNoiseEnabled = *cursor++ != 0;
        p.oledTimeoutSeconds = static_cast<uint16_t>(get(cursor, 2));
        cursor += 2;
    }
    config.destinations = defaultDestinations();
    if (schema >= kDestinationConfigSchema) {
        auto& d = config.destinations;
        for (size_t i = 0; i < 2; ++i) {
            if (end - cursor < 2) return false;
            d.service[i] = static_cast<BrokerService>(*cursor++);
            d.events[i] = *cursor++;
            if (!take(cursor, end, d.region[i])) return false;
        }
        if (!take(cursor, end, d.customPath) || end - cursor < 2) return false;
        d.webIdleMinutes = static_cast<uint16_t>(get(cursor, 2));
        cursor += 2;
    } else config.destinations.events[1] = config.operation.customEvents ? config.operation.customEvents : 7;
    if (schema >= kServicePreferencesSchema) {
        auto& d = config.destinations;
        if (static_cast<size_t>(end - cursor) < 1 + kReceiverCount * 4 || *cursor > 1) return false;
        d.canadaBackup = *cursor++ != 0;
        for (auto& pref : d.preferences) {
            memcpy(pref.region, cursor, 3);
            cursor += 3;
            if (!pref.region[0] && (pref.region[1] || pref.region[2])) return false;
            pref.events = *cursor++;
        }
    } else rememberDestinationSlots(config.destinations, config.operation);
    if (schema >= kCustomLoginSchema) {
        if (cursor == end || *cursor > 1) return false;
        config.destinations.customJwt = *cursor++ != 0;
        if (!take(cursor, end, config.destinations.customAudience)) return false;
    }
    if (schema >= kNamedReceiverSchema && !take(cursor, end, config.destinations.customName)) return false;
    return cursor == end && valid(config);
}

} // namespace detail

bool validNetworkConfig(const NetworkConfig& config) {
    return detail::valid(config);
}

} // namespace storage
} // namespace nodus
