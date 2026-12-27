import { isBootId, isRevision, isWriteId, publicFields, operationFields, profileFields, destinationFields, receiverKeys } from './settings-model.mjs';

const apiVersion = 1;
const prefix = '/api/v1';
const counters = ['uptimeMs', 'radioSampleMs', 'rx', 'tx', 'queueDrops', 'heapFreeBytes', 'heapMinFreeBytes', 'radioQueueDepth',
  'firstOledFrameMs', 'rxErrors', 'rxCrcErrors', 'rxRejected', 'txErrors', 'observerDrops', 'handoffDrops', 'customDiscarded', 'publicDiscarded',
  'customUnknown', 'publicUnknown', 'publicAcks', 'historyEvicted', 'lastRxMs', 'lastTxMs', 'psramTotalBytes', 'psramFreeBytes',
  'otaWritten', 'otaTotal', 'txAirMs', 'rxAirMs', 'txBudgetMs', 'txWindowMs', 'utcSeconds', 'ntpSyncMs', 'chipTempSampleMs', 'heapLargestBlock', 'lastRxErrorMs', 'savedRevision', 'appliedRevision'];
const flags = ['radio', 'repeater', 'txArmed', 'webUi', 'boostedGain', 'ownerSession'];
const knownErrors = {
  400: ['invalid'], 401: ['unauthorized'], 403: ['unauthorized'], 409: ['stale'],
  429: ['rate_limited'], 415: ['invalid'], 421: ['invalid'], 422: ['invalid'], 503: ['io', 'unavailable', 'busy'],
};

export class ApiError extends Error {
  constructor(code, status = null) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

function requireVersion(data) {
  if (!data || data.apiVersion !== apiVersion || !isBootId(data.bootId)) throw new ApiError('protocol');
}

function statusView(data) {
  requireVersion(data);
  const result = { bootId: data.bootId };
  for (const key of counters) result[key] = isRevision(data[key]) ? data[key] : null;
  for (const key of flags) result[key] = typeof data[key] === 'boolean' ? data[key] : null;
  for (const key of ['version', 'sha', 'wifi', 'wifiIp', 'mqtt', 'meshcoretel', 'custom', 'ntpPeer', 'nodeName', 'model', 'customName']) {
    result[key] = typeof data[key] === 'string' && data[key].length <= 128 ? data[key] : null;
  }
  result.oledState = ['on', 'off', 'not-detected', 'fault'].includes(data.oledState) ? data.oledState : 'unknown';
  result.calendarSource = ['ntp', 'owner', 'retained'].includes(data.calendarSource) ? data.calendarSource : 'unknown';
  result.accessMode = ['setup', 'open', 'password', 'unavailable'].includes(data.accessMode) ? data.accessMode : null;
  result.nodeLanguage = ['de', 'en', 'es', 'fr', 'ru'].includes(data.nodeLanguage) ? data.nodeLanguage : null;
  result.romResetReason = Number.isSafeInteger(data.romResetReason) && data.romResetReason >= 0 ? data.romResetReason : null;
  const crash = data.lastCrash;
  if (crash && typeof crash.task === 'string' && crash.task.length <= 32 && typeof crash.elf === 'string'
      && /^[a-fA-F0-9]{0,64}$/.test(crash.elf) && Number.isSafeInteger(crash.pc) && Number.isSafeInteger(crash.cause))
    result.lastCrash = { task: crash.task, pc: crash.pc, cause: crash.cause, elf: crash.elf };
  result.publicKey = typeof data.publicKey === 'string' && /^[a-f\d]{64}$/i.test(data.publicKey) ? data.publicKey : null;
  result.resetReason = Number.isSafeInteger(data.resetReason) && data.resetReason >= 0 ? data.resetReason : null;
  for (const key of ['wifiRssi', 'noiseDbm', 'utcOffsetMinutes', 'chipTempC', 'sf', 'cr', 'frontEnd', 'lastRxDriverCode', 'powerDbm', 'wifiProfile', 'temperatureWarn', 'temperatureHot', 'noiseWarn', 'noiseHot']) result[key] = Number.isSafeInteger(data[key]) ? data[key] : null;
  for (const key of ['frequencyMhz', 'bandwidthKhz']) result[key] = Number.isFinite(data[key]) ? data[key] : null;
  for (const key of ['publicBroker', 'customBroker']) {
    const broker = data[key];
    if (broker && ['TCP', 'TLS', 'WSS'].includes(broker.transport) && Number.isInteger(broker.directions)
      && broker.directions >= 0 && broker.directions <= 7 && typeof broker.error === 'string' && broker.error.length <= 32
      && Number.isSafeInteger(broker.code) && [broker.retryAtMs, broker.lastAckMs, broker.lastFailureMs].every(isRevision))
      result[key] = broker;
  }
  if (Array.isArray(data.events) && data.events.length <= 24) {
    result.events = data.events.filter(mark => mark && isRevision(mark.seq) && isRevision(mark.ms)
      && result.uptimeMs !== null && BigInt(mark.ms) <= BigInt(result.uptimeMs)
      && ['rx', 'tx'].includes(mark.dir) && typeof mark.hash === 'string' && /^(?:[a-f\d]{16})?$/i.test(mark.hash)
      && typeof mark.hop === 'string' && /^(?:[a-f\d]{2}){0,3}$/i.test(mark.hop)
      && Number.isInteger(mark.path) && mark.path >= 0 && mark.path <= 64 && typeof mark.forwarded === 'boolean');
  }
  return result;
}

function settingsView(data) {
  requireVersion(data);
  if (!isRevision(data.revision) || !publicFields.every(key => Object.hasOwn(data, key))
    || !['nodeName', 'ssid', 'brokerHost', 'region'].every(key => typeof data[key] === 'string' && data[key].length <= 127)
    || typeof data.repeater !== 'boolean' || !Number.isInteger(data.brokerPort) || data.brokerPort < 0 || data.brokerPort > 65535
    || typeof data.wifiSecretConfigured !== 'boolean' || typeof data.brokerAuthConfigured !== 'boolean'
    || !['unconfigured', 'pending', 'applied'].includes(data.applyState)
    || (data.lastWriteId !== null && !isWriteId(data.lastWriteId))) throw new ApiError('protocol');
  const keys = [...publicFields, 'nodeName', 'bootId', 'revision', 'wifiSecretConfigured', 'brokerAuthConfigured', 'applyState', 'lastWriteId'];
  const view = Object.fromEntries(keys.map(key => [key, data[key]]));
  if (data.wifiChangeState !== undefined) {
    if (!['testing', 'restored'].includes(data.wifiChangeState) || !isWriteId(data.wifiChangeId)) throw new ApiError('protocol');
    view.wifiChangeState = data.wifiChangeState;
    view.wifiChangeId = data.wifiChangeId;
  }
  if (data.operation !== undefined) {
    const op = data.operation;
    if (!op || !operationFields.every(key => Object.hasOwn(op, key))
      || typeof op.ntpServer !== 'string' || op.ntpServer.length > 63
      || !['txAllowed', 'meshcoretelEnabled', 'customEnabled', 'customMeshFormat', 'clockHome', 'displayAlwaysOn'].every(key => typeof op[key] === 'boolean')
      || !['frontEnd', 'utcOffsetMinutes', 'customTransport', 'customEvents', 'contrastStep'].every(key => Number.isSafeInteger(op[key]))) throw new ApiError('protocol');
    view.operation = Object.fromEntries(operationFields.map(key => [key, op[key]]));
  }
  if (data.profiles !== undefined) {
    const p = data.profiles;
    if (!p || !profileFields.every(key => Object.hasOwn(p, key)) || typeof p.gcNoiseEnabled !== 'boolean'
      || !['ssid2', 'ssid3', 'ntpFallback'].every(key => typeof p[key] === 'string' && p[key].length <= 63)
      || !profileFields.filter(key => !['ssid2', 'ssid3', 'ntpFallback', 'gcNoiseEnabled'].includes(key))
        .every(key => Number.isSafeInteger(p[key]))) throw new ApiError('protocol');
    view.profiles = Object.fromEntries(profileFields.map(key => [key, p[key]]));
  }
  if (data.thresholdDefaults) {
    const p = data.thresholdDefaults;
    const keys = profileFields.filter(k => /(?:Warn|Hot)$/.test(k));
    if (typeof p.gcNoiseEnabled !== 'boolean' || !keys.every(k => Number.isSafeInteger(p[k]))) throw new ApiError('protocol');
    view.thresholdDefaults = Object.fromEntries([...keys, 'gcNoiseEnabled'].map(k => [k, p[k]]));
  }
  if (data.destinations !== undefined) {
    const d = data.destinations, fields = destinationFields;
    if (!view.operation || !view.profiles || !d || !fields.every(k => Object.hasOwn(d, k)) || !['primaryRegion', 'secondaryRegion'].every(k => /^(?:[A-Z]{3})?$/.test(d[k]))
        || typeof d.customPath !== 'string' || d.customPath.length > 48 || ![0, 15, 30, 60].includes(d.webIdleMinutes)
        || !['primaryService', 'secondaryService', 'primaryEvents', 'secondaryEvents'].every(k => Number.isInteger(d[k]) && d[k] >= 0 && d[k] <= 8)
        || !Array.isArray(data.brokerPresets) || data.brokerPresets.length > 16
        || !data.brokerPresets.every(p => p && Number.isInteger(p.id) && p.id >= 0 && p.id <= 8 && p.id !== 1
          && typeof p.host === 'string' && /^[a-z0-9.-]{1,127}$/.test(p.host) && typeof p.path === 'string' && p.path.length < 49
          && Number.isInteger(p.events) && p.events >= 1 && p.events <= 7)) throw new ApiError('protocol');
    view.destinations = Object.fromEntries(fields.map(key => [key, d[key]]));
    if (d.preferences) {
      const prefs = d.preferences;
      if (typeof prefs.canadaBackup !== 'boolean' || !receiverKeys.every(key => {
        const p = prefs[key];
        return p && typeof p.region === 'string' && /^(?:[A-Z]{3})?$/.test(p.region) && Number.isInteger(p.events) && p.events >= 1 && p.events <= 7;
      })) throw new ApiError('protocol');
      view.destinations.preferences = prefs;
    }
    if (Object.hasOwn(d, 'customName')) {
      if (typeof d.customName !== 'string' || new TextEncoder().encode(d.customName).length > 48) throw new ApiError('protocol');
      view.destinations.customName = d.customName;
    }
    if (Object.hasOwn(d, 'customJwt')) {
      if (typeof d.customJwt !== 'boolean' || typeof d.customAudience !== 'string' || d.customAudience.length > 63) throw new ApiError('protocol');
      Object.assign(view.destinations, {customJwt: d.customJwt, customAudience: d.customAudience});
    }
    if (typeof data.mqttCaFingerprint === 'string' && /^(?:[a-f0-9]{64})?$/.test(data.mqttCaFingerprint))
      view.mqttCaFingerprint = data.mqttCaFingerprint;
    view.brokerPresets = data.brokerPresets;
  }
  return view;
}

function meshView(data, path) {
  if (!data || !isBootId(data.bootId) || !isRevision(data.revision)) throw new ApiError('protocol');
  const between = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
  if (path === 'terminal') {
    if (typeof data.reply !== 'string' || data.reply.length > 383) throw new ApiError('protocol');
  } else if (path === 'radio') {
    if (!between(data.frequencyHz, 150000000, 2500000000) || !between(data.bandwidthHz, 1, 500000)
      || !between(data.sf, 5, 12) || !between(data.cr, 5, 8) || !between(data.powerDbm, -9, 22)
      || !between(data.pathBytes, 1, 3) || !between(data.advertMinutes, 0, 510) || !between(data.floodHours, 0, 255))
      throw new ApiError('protocol');
  } else if (path === 'location') {
    if (!between(data.policy, 0, 2) || !between(data.latitudeE6, -90000000, 90000000)
      || !between(data.longitudeE6, -180000000, 180000000)) throw new ApiError('protocol');
  } else {
    const rows = data.regions;
    if (!Array.isArray(rows) || !rows.length || rows.length > 33 || rows[0]?.id !== 0 ||
      !rows.every(row => row && between(row.id, 0, 65535) && between(row.parent, 0, 65535)
        && typeof row.name === 'string' && row.name.length > 0 && row.name.length <= 30 && typeof row.flood === 'boolean')) {
      throw new ApiError('protocol');
    }
    const ids = new Set(rows.map(row => row.id));
    if (ids.size !== rows.length || !ids.has(data.home) || !ids.has(data.default) || !rows.every(row => ids.has(row.parent))) {
      throw new ApiError('protocol');
    }
  }
  return data;
}

export function createDeviceApi(fetchRequest = globalThis.fetch.bind(globalThis), timeoutMs = 12000) {
  async function request(path, token, payload, requestTimeoutMs = timeoutMs) {
    const headers = { Accept: 'application/json' };
    if (token) headers.Authorization = 'Bearer ' + token;
    if (payload) headers['Content-Type'] = 'application/json';
    const signal = new AbortController();
    const timeout = setTimeout(() => signal.abort(), requestTimeoutMs);
    try {
      const response = await fetchRequest(prefix + path, {
        method: payload ? 'POST' : 'GET', cache: 'no-store', credentials: 'same-origin',
        mode: 'same-origin', redirect: 'error', referrerPolicy: 'same-origin',
        headers, body: payload ? JSON.stringify(payload) : undefined, signal: signal.signal,
      });
      if (response.status === 404 || response.status === 405) throw new ApiError('protocol', response.status);
      if (/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) {
        const data = await response.json().catch(error => {
          if (signal.signal.aborted) throw error;
          return null;
        });
        if (response.ok && data) return data;
        if (knownErrors[response.status]?.includes(data?.error)) throw new ApiError(data.error, response.status);
      }
      throw new ApiError(response.ok ? 'protocol' : 'http', response.status);
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError(signal.signal.aborted ? 'timeout' : 'network');
    } finally {
      clearTimeout(timeout);
    }
  }
  return {
    status: async (requestTimeoutMs, token) => statusView(await request('/status', token, undefined, requestTimeoutMs)),
    confirmUpdateTime: async token => {
      const { challenge } = await request('/ota-time', token, { action: 'challenge' });
      if (typeof challenge !== 'string' || !/^[0-9a-f]{32}$/.test(challenge)) throw new ApiError('protocol');
      const utc = String(Math.floor(Date.now() / 1000));
      const result = await request('/ota-time', token, { action: 'confirm', challenge, utc });
      if (result.confirmed !== true) throw new ApiError('protocol');
    },
    access: async (token, payload) => {
      const derivesKey = payload?.action === 'set' || (payload?.action === 'login' && Boolean(payload.password));
      const result = await request('/access', token, payload, derivesKey ? 210000 : 90000);
      if (!['setup', 'open', 'password', 'unavailable'].includes(result.mode) ||
          (['login', 'set', 'disable'].includes(payload?.action) ? !/^[0-9a-f]{64}$/i.test(result.token) : result.token !== '')) throw new ApiError('protocol');
      return result;
    },
    mesh: async (path, token, change) => {
      if (!['regions', 'location', 'radio', 'terminal'].includes(path)) throw new ApiError('protocol');
      return meshView(await request('/' + path, token, change, 12000), path);
    },
    saveCustomCa: async (token, bootId, expected, pem) => {
      const result = await request('/mqtt-ca', token, {bootId, expected, pem}, 12000);
      if (!/^[a-f0-9]{64}$/.test(result.sha256)) throw new ApiError('protocol');
      return result.sha256;
    },
    settings: async token => settingsView(await request('/settings', token)),
    validate: async (token, payload) => {
      if ((await request('/settings/validate', token, payload)).valid !== true) throw new ApiError('protocol');
    },
    save: async (token, payload) => settingsView(await request('/settings', token, payload)),
  };
}
