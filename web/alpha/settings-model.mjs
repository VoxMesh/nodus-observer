const maxUint64 = '18446744073709551615';
const utf8 = new TextEncoder();
export const publicFields = ['repeater', 'ssid', 'brokerHost', 'brokerPort', 'region'];
export const operationFields = ['ntpServer', 'utcOffsetMinutes', 'frontEnd', 'txAllowed', 'meshcoretelEnabled', 'customEnabled',
  'customTransport', 'customEvents', 'customMeshFormat', 'clockHome', 'displayAlwaysOn', 'contrastStep'];
export const profileFields = ['ssid2', 'ssid3', 'ntpFallback', 'temperatureWarn', 'temperatureHot', 'kctNoiseWarn', 'kctNoiseHot',
  'gcNoiseWarn', 'gcNoiseHot', 'gcNoiseEnabled', 'oledTimeoutSeconds'];
export const destinationFields = ['primaryService', 'secondaryService', 'primaryRegion', 'secondaryRegion', 'primaryEvents', 'secondaryEvents', 'customPath', 'webIdleMinutes'];
export const receiverKeys = ['meshcoretel', 'custom', 'letsMeshEu', 'letsMeshUs', 'analyzerEu', 'canada', 'meshMapper', 'waev'];
export const receiverOrder = [1, 2, 3, 4, 5, 0, 7, 8];
export const receiverKey = id => receiverKeys[id - Number(id >= 6)];
export function selectReceiver(d, op, id, enabled) {
  const slots = [['primary', 'meshcoretelEnabled'], ['secondary', 'customEnabled']];
  const same = slot => receiverKey(d[slot[0] + 'Service']) === receiverKey(id);
  const existing = slots.find(slot => op[slot[1]] && same(slot));
  if (!enabled) {
    if (existing) op[existing[1]] = false;
    return true;
  }
  const target = existing ?? slots.find(slot => !op[slot[1]] && same(slot)) ?? slots.find(slot => !op[slot[1]]);
  if (!target) return false;
  const [slot, flag] = target;
  d[slot + 'Service'] = id;
  d[slot + 'Region'] = d.preferences[receiverKey(id)].region;
  d[slot + 'Events'] = d.preferences[receiverKey(id)].events;
  op[flag] = true;
  return true;
}
export const isRevision = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value)
  && (value.length < maxUint64.length || value <= maxUint64);
export const isWriteId = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
export const isBootId = value => typeof value === 'string' && /^[\x21-\x7e]{1,128}$/.test(value);

function printable(value, min, max) {
  return typeof value === 'string' && /^[\x20-\x7e]*$/.test(value)
    && utf8.encode(value).length >= min && utf8.encode(value).length <= max;
}

function dnsName(value) {
  if (!printable(value, 1, 127)) return false;
  return value.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label));
}

export function publicDraft(config) {
  const draft = Object.fromEntries(publicFields.map(key => [key, config[key]]));
  if (config.operation) draft.operation = Object.fromEntries(operationFields.map(key => [key, config.operation[key]]));
  if (config.profiles) draft.profiles = Object.fromEntries(profileFields.map(key => [key, config.profiles[key]]));
  if (config.destinations) {
    const d = config.destinations;
    draft.destinations = Object.fromEntries(destinationFields.map(key => [key, d[key]]));
    if (d.preferences) draft.destinations.preferences = structuredClone(d.preferences);
    if (typeof d.customName === 'string') draft.destinations.customName = d.customName;
    if (typeof d.customJwt === 'boolean') Object.assign(draft.destinations, { customJwt: d.customJwt, customAudience: d.customAudience });
  }
  return draft;
}

export function rebaseDraft(base, edited, current) {
  const result = Object.fromEntries(publicFields.map(key => [key, edited[key] === base[key] ? current[key] : edited[key]]));
  if (current.operation) result.operation = Object.fromEntries(operationFields.map(key => [key,
    edited.operation && base.operation && edited.operation[key] !== base.operation[key] ? edited.operation[key] : current.operation[key]]));
  if (current.profiles) result.profiles = Object.fromEntries(profileFields.map(key => [key,
    edited.profiles && base.profiles && edited.profiles[key] !== base.profiles[key] ? edited.profiles[key] : current.profiles[key]]));
  if (current.destinations) result.destinations = Object.fromEntries(destinationFields.map(key => [key,
    edited.destinations && base.destinations && edited.destinations[key] !== base.destinations[key] ? edited.destinations[key] : current.destinations[key]]));
  if (current.destinations) {
    const d = result.destinations;
    const merge = (previous, edit, fresh) => edit !== undefined && edit !== previous ? edit : fresh;
    for (const key of ['customJwt', 'customAudience', 'customName']) if (Object.hasOwn(current.destinations, key))
      d[key] = merge(base.destinations?.[key], edited.destinations?.[key], current.destinations[key]);
    if (current.destinations.preferences) {
      const prev = base.destinations?.preferences, edit = edited.destinations?.preferences, fresh = current.destinations.preferences;
      d.preferences = { canadaBackup: merge(prev?.canadaBackup, edit?.canadaBackup, fresh.canadaBackup) };
      for (const key of receiverKeys) d.preferences[key] = Object.fromEntries(['region', 'events'].map(k =>
        [k, merge(prev?.[key]?.[k], edit?.[key]?.[k], fresh[key][k])]));
    }
  }
  return result;
}

export function sameBrokerEndpoint(base, host, port, transport, path) {
  return base.brokerHost === host && base.brokerPort === port && (!base.brokerAuthConfigured
    || (transport === base.operation?.customTransport && (transport !== 2 || !base.destinations || path === base.destinations.customPath)));
}

export function makeDraft(base, values, writeId) {
  const wifiPassphrase = values.wifiPassphrase;
  const knownNetworks = [base.wifiSecretConfigured ? base.ssid : '', base.profiles?.ssid2, base.profiles?.ssid3].filter(Boolean);
  const validSsid = value => typeof value === 'string' && value.length && !/[\u0000-\u001f\u007f]/u.test(value) && utf8.encode(value).length <= 32;
  const noWifi = values.operation && (!base.ssid || values.profiles) && !values.ssid && !wifiPassphrase;
  const d = values.destinations;
  const usesCustom = d ? (d.primaryService === 1 && values.operation.meshcoretelEnabled) || (d.secondaryService === 1 && values.operation.customEnabled)
    : values.operation?.customEnabled;
  const noBroker = values.operation && !usesCustom && !values.brokerHost && !values.brokerPort;
  const wifiSecretAction = noWifi ? 'clear' : wifiPassphrase ? 'replace' : 'keep';
  const brokerSecretAction = values.brokerMode === 'keep' && !base.brokerAuthConfigured &&
    !sameBrokerEndpoint(base, values.brokerHost, values.brokerPort, values.operation?.customTransport, d?.customPath) ? 'clear' : values.brokerMode;
  const brokerUser = brokerSecretAction === 'replace' ? values.brokerUser : '';
  const brokerPassword = brokerSecretAction === 'replace' ? values.brokerPassword : '';
  const checks = {
    ssid: noWifi || (values.profiles ? validSsid(values.ssid) : printable(values.ssid, 1, 32)),
    wifiPassphrase: noWifi || (wifiSecretAction === 'keep' ? knownNetworks.includes(values.ssid)
      : printable(wifiPassphrase, 8, 63)),
    brokerHost: noBroker || dnsName(values.brokerHost),
    brokerPort: noBroker || (Number.isInteger(values.brokerPort) && values.brokerPort >= 1 && values.brokerPort <= 65535),
    region: /^[A-Z]{3}$/.test(values.region),
    brokerMode: brokerSecretAction === 'keep' ? sameBrokerEndpoint(base, values.brokerHost, values.brokerPort, values.operation?.customTransport, d?.customPath)
      : ['replace', 'clear'].includes(brokerSecretAction),
    brokerUser: brokerSecretAction !== 'replace' || printable(brokerUser, 1, 64),
    brokerPassword: brokerSecretAction !== 'replace' || printable(brokerPassword, 1, 64),
  };
  if (values.operation) {
    const op = values.operation;
    checks.ntpServer = dnsName(op.ntpServer) && op.ntpServer.length < 64;
    checks.utcOffsetMinutes = Number.isInteger(op.utcOffsetMinutes) && op.utcOffsetMinutes >= -720 && op.utcOffsetMinutes <= 840;
    checks.frontEnd = [0, 1, 2].includes(op.frontEnd) && (!op.txAllowed || op.frontEnd !== 0);
    checks.customEvents = Number.isInteger(op.customEvents) && op.customEvents >= (op.customEnabled ? 1 : 0) && op.customEvents <= 7;
  }
  if (d) {
    for (const slot of ['primary', 'secondary']) {
      const service = d[slot + 'Service'], events = d[slot + 'Events'], region = d[slot + 'Region'];
      const entry = base.brokerPresets?.find(preset => preset.id === service);
      checks[slot + 'Service'] = service === 1 || Boolean(entry);
      checks[slot + 'Region'] = /^(?:[A-Z]{3})?$/.test(region);
      checks[slot + 'Events'] = Number.isInteger(events) && events >= 1 && events <= 7 && (events & (entry?.events ?? 7)) === events;
    }
    if (values.operation.meshcoretelEnabled && values.operation.customEnabled && d.primaryService === d.secondaryService) checks.secondaryService = false;
    if (usesCustom && (d.customJwt || values.operation.customMeshFormat) && d.preferences?.custom.events === 4)
      checks.customMeshFormat = false;
    if (usesCustom && values.brokerHost.toLowerCase() === 'mqtt.meshcoretel.ru') checks.brokerHost = false;
    if (usesCustom && values.operation.meshcoretelEnabled && values.operation.customEnabled) {
      const other = base.brokerPresets.find(p => p.id === (d.primaryService === 1 ? d.secondaryService : d.primaryService));
      if (other?.path && values.operation.customTransport === 2 && values.brokerPort === 443
        && values.brokerHost.toLowerCase() === other.host && d.customPath === other.path) checks.secondaryService = false;
    }
    if (Object.hasOwn(base.destinations, 'customName')) checks.customName = typeof d.customName === 'string' &&
      utf8.encode(d.customName).length <= 48 && !/[\u0000-\u001f\u007f]/.test(d.customName);
    checks.customPath = /^\/[a-zA-Z0-9._~/-]{0,47}$/.test(d.customPath);
    if (typeof d.customJwt === 'boolean') {
      checks.customAudience = (!d.customJwt && !d.customAudience) || (dnsName(d.customAudience) && d.customAudience.length < 64);
      if (d.customJwt) checks.customTransport = values.operation.customTransport === 2;
    }
    if (d.preferences) {
      for (const id of receiverOrder) {
        const pref = d.preferences[receiverKey(id)];
        const mask = base.brokerPresets.find(p => p.id === id)?.events ?? 7;
        if (!pref || !/^(?:[A-Z]{3})?$/.test(pref.region) || !Number.isInteger(pref.events)
            || !pref.events || (pref.events & mask) !== pref.events) checks[receiverKey(id) + 'Preference'] = false;
      }
    }
    checks.webIdleMinutes = [0, 15, 30, 60].includes(d.webIdleMinutes);
  }
  const published = publicDraft(values);
  if (values.profiles) {
    const p = published.profiles;
    const ids = [values.ssid, p.ssid2, p.ssid3];
    for (const i of [2, 3]) {
      const id = ids[i - 1], password = values['pass' + i] || '';
      checks['ssid' + i] = !id || (validSsid(id) && Boolean(ids[i - 2]) && ids.indexOf(id) === i - 1);
      checks['pass' + i] = id ? (password ? printable(password, 8, 63) : knownNetworks.includes(id)) : !password;
      p['pass' + i] = password;
      p['wifi' + i + 'Action'] = !id ? 'clear' : password ? 'replace' : 'keep';
    }
    checks.ntpFallback = dnsName(p.ntpFallback) && p.ntpFallback.length <= 63;
    const range = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
    for (const [prefix, min, max] of [['temperature', -40, 125], ['kctNoise', -160, 0], ['gcNoise', -160, 0]]) {
      checks[prefix + 'Warn'] = range(p[prefix + 'Warn'], min, max);
      checks[prefix + 'Hot'] = range(p[prefix + 'Hot'], min, max)
        && ((prefix === 'gcNoise' && !p.gcNoiseEnabled) || p[prefix + 'Hot'] > p[prefix + 'Warn']);
    }
    checks.oledTimeoutSeconds = range(p.oledTimeoutSeconds, 5, 3600);
  }
  const errors = Object.keys(checks).filter(key => !checks[key]);
  if (errors.length) return { errors };
  return { payload: {
    expectedRevision: base.revision, writeId, ...published,
      // Compatibility member required by the v1 envelope. Never a source of a rename.
      nodeName: base.nodeName ?? '',
    wifiSecretAction, wifiPassphrase, brokerSecretAction, brokerUser, brokerPassword,
  } };
}

export function randomWriteId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
}

const isSettingsFingerprint = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

export function settingsFingerprint(config) {
  const values = [...publicFields.map(key => config[key]), config.wifiSecretConfigured, config.brokerAuthConfigured];
  if (config.operation) values.push(operationFields.map(key => config.operation[key]));
  if (config.profiles) values.push(profileFields.map(key => config.profiles[key]));
  if (config.destinations) values.push(destinationFields.map(key => config.destinations[key]));
  const d = config.destinations;
  if (d?.preferences) values.push(d.preferences.canadaBackup, receiverKeys.map(key => [d.preferences[key].region, d.preferences[key].events]));
  if (typeof d?.customName === 'string') values.push(d.customName);
  if (typeof d?.customJwt === 'boolean') values.push(d.customJwt, d.customAudience);
  return crypto.subtle.digest('SHA-256', utf8.encode(JSON.stringify(values)))
    .then(bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join(''));
}

export function expectedSavedSettings(base, payload) {
  return {
    ...publicDraft(payload), wifiSecretConfigured: payload.wifiSecretAction !== 'clear',
    brokerAuthConfigured: payload.brokerSecretAction === 'keep'
      ? base.brokerAuthConfigured : payload.brokerSecretAction === 'replace',
  };
}

export function receiptCode({ bootId, expectedRevision, writeId, fingerprint }) {
  const parts = [bootId, expectedRevision, writeId];
  if (isSettingsFingerprint(fingerprint)) parts.push(fingerprint);
  return 'ND1.' + btoa(JSON.stringify(parts));
}

export function parseReceipt(code) {
  if (!/^ND1\.[A-Za-z0-9+/=]{12,516}$/.test(code)) return null;
  try {
    const parts = JSON.parse(atob(code.slice(4)));
    if (!Array.isArray(parts) || ![3, 4].includes(parts.length)) return null;
    const [bootId, expectedRevision, writeId, fingerprint] = parts;
    if (parts.length === 4 && !isSettingsFingerprint(fingerprint)) return null;
    if (isBootId(bootId) && isRevision(expectedRevision) && isWriteId(writeId)) {
      return { bootId, expectedRevision, writeId, ...(fingerprint && { fingerprint }) };
    }
  } catch { /* Invalid code. */ }
  return null;
}

export function confirmsReceipt(transaction, actual) {
  return actual.bootId === transaction.bootId && actual.lastWriteId === transaction.writeId
    && isRevision(actual.revision) && isRevision(transaction.expectedRevision)
    && BigInt(actual.revision) - BigInt(transaction.expectedRevision) === 1n;
}

export function confirmsSavedSettings(transaction, actual) {
  if (!isSettingsFingerprint(transaction.fingerprint) || !confirmsReceipt(transaction, actual)
    || !['pending', 'applied'].includes(actual.applyState)) return Promise.resolve(false);
  return settingsFingerprint(actual).then(value => value === transaction.fingerprint);
}
