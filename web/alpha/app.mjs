import { createDeviceApi } from './device-api.mjs';
import { initRadioCatalog } from './radio-catalog.mjs';
import { readRegionProposal } from './region-proposal.mjs';
import { confirmsSavedSettings, expectedSavedSettings, makeDraft, destinationFields, receiverOrder, receiverKey, selectReceiver, operationFields, profileFields, parseReceipt, publicFields, randomWriteId, rebaseDraft, receiptCode, sameBrokerEndpoint, settingsFingerprint } from './settings-model.mjs';
import { currentLanguage, initView, setNodeName, setText, setValue, t } from './view.mjs';

const pollMs = 5000;
const statusTimeoutMs = 8000;
const staleMs = 10000;

const wifiLabels = new Map(Object.entries({ disabled: 'off', scheduled: 'scheduled', connecting: 'connecting', connected: 'connected', waiting: 'wifiWaiting' }));
const mqttLabels = new Map(Object.entries({ disabled: 'off', waiting: 'mqttWaiting', connecting: 'connecting', connected: 'connected', backoff: 'retrying' }));
const applyLabels = { unconfigured: 'applyUnconfigured', pending: 'applyPending', applied: 'applyApplied' };
const errorLabels = { network: 'apiUnavailable', timeout: 'requestTimedOut', protocol: 'apiUnsupported',
  stale: 'conflict', unauthorized: 'sessionExpired', unavailable: 'recoveryRequired', invalid: 'invalidFields',
  busy: 'busy', io: 'uncertain' };

function messageFor(error) {
  if ([403, 421].includes(error.status)) return 'originError';
  return errorLabels[error.code] ?? 'requestFailed';
}

function knownCounter(id, value) {
  if (value == null) {
    setText(id, 'noData');
    return;
  }
  const parts = new Intl.NumberFormat(currentLanguage()).formatToParts(BigInt(value));
  const text = parts.map(part => part.value).join('');
  const counter = document.getElementById(id);
  if (counter.textContent === text) return;
  setValue(id, text);
  const content = [];
  for (const part of parts) {
    content.push(part.value);
    if (part.type === 'group') content.push(document.createElement('wbr'));
  }
  counter.replaceChildren(...content);
}

function duration(milliseconds) {
  const seconds = BigInt(milliseconds) / 1000n;
  const parts = [seconds / 3600n, seconds / 60n % 60n, seconds % 60n];
  return parts.map(part => String(part).padStart(2, '0')).join(':');
}

function radioAge(sample) {
  if (sample?.uptimeMs == null || sample.radioSampleMs == null) return null;
  return BigInt(sample.uptimeMs) - BigInt(sample.radioSampleMs);
}

export function startApp(api = createDeviceApi()) {
  initView();
  const byId = id => document.getElementById(id);
  const form = byId('settings');
  const pulseLines = byId('pulse-lines');
  const pulseEvents = [];
  const field = name => form.elements.namedItem(name);
  const fieldHints = [...form.querySelectorAll('[data-validity-for]')].map(hint => ({
    hint, controls: hint.dataset.validityFor.split(' ').map(field),
  }));
  let sample = null;
  let receivedAt = null;
  let statusError = '';
  let base = null;
  let shown = null;
  let token = '';
  let settingsState = 'locked';
  let transaction = null;
  let displayedTransaction = null;
  let verification = '';
  let followApply = false;
  let job = null;
  let userBusy = false;
let lastNodeName;
function observeName(name) {
  if (typeof name !== 'string') return;
  const input = field('nodeName');
  if (input.value === lastNodeName || lastNodeName === undefined) input.value = name;
  lastNodeName = name;
}
  let pollTimer;
  let ageTimer;

  const accessForm = byId('access');
  accessForm.append(byId('access-feedback'));
  const dialog = byId('access-dialog');
  let accessReturnPage = '', restartAfterLogin = '';
  function showProtection() {
    location.hash = 'settings-page';
    requestAnimationFrame(() => byId('web-password-new').focus());
  }
  function openAccess() {
      if (sample?.accessMode === 'setup') {
        accessReturnPage = location.hash && location.hash !== '#settings-page' ? location.hash : '';
        showProtection();
        return;
      }
      byId('usb-access').open = !sample || sample.accessMode === 'unavailable';
      dialog.showModal();
      byId(sample?.accessMode === 'password' ? 'web-password' : sample?.accessMode === 'open' ? 'web-login' : 'token').focus();
  }
  for (const button of document.querySelectorAll('[data-open-access]')) button.addEventListener('click', openAccess);
  byId('header-access').onclick = () => {
    if (sample?.accessMode === 'open') {
      if (token && settingsState === 'editing') showProtection();
      else {
        accessReturnPage = '#settings-page';
        byId('recover-access').click();
      }
    } else if (sample?.accessMode === 'setup') openAccess();
    else if (token && settingsState === 'editing') byId('web-logout').click();
    else openAccess();
  };
  byId('recover-access').onclick = () => {
    byId('usb-access').open = true;
    dialog.showModal();
    byId('token').focus();
  };
  function cancelAccess() { requestedSection = ''; restartAfterLogin = ''; accessReturnPage = ''; }
  byId('close-access').onclick = () => { cancelAccess(); dialog.close(); };
  dialog.addEventListener('cancel', cancelAccess);
  dialog.addEventListener('close', () => { byId('token').value = byId('web-password').value = ''; });
  for (const [fieldId, submitId] of [['token', 'load'], ['web-password', 'web-login']]) {
    byId(fieldId).addEventListener('keydown', event => {
      if (event.key === 'Enter') { event.preventDefault(); accessForm.requestSubmit(byId(submitId)); }
    });
  }
  let meshPath = '';
  let meshData = null;
  let meshReadPending = false;

  const nativeForm = byId('native-radio');
  const radioKeys = ['frequencyHz', 'bandwidthHz', 'sf', 'cr', 'powerDbm', 'advertMinutes', 'floodHours', 'pathBytes'];
  let savedRadio = null;
  const updateCatalogAccess = initRadioCatalog(nativeForm, () => Boolean(savedRadio && token && settingsState === 'editing' && !userBusy));
  let radioFormDirty = false;
  nativeForm.addEventListener('input', event => { radioFormDirty = true; event.target.setCustomValidity?.(''); });
  async function readNativeRadio() {
    try {
      const current = await api.mesh('radio', token);
      if (meshPath !== 'location') return;
      // A draft belongs to the revision that populated it, even after a refresh.
      if (radioFormDirty) {
        if (!savedRadio || current.bootId !== savedRadio.bootId || current.revision !== savedRadio.revision)
          stateText('radio-settings-feedback','conflict');
        return current;
      }
      savedRadio = current;
      for (const key of radioKeys)
        nativeForm.elements.namedItem(key).value = key === 'frequencyHz' ? current[key] / 1e6 : current[key];
      return current;
    } catch (error) {
      stateText('radio-settings-feedback', messageFor(error));
      savedRadio = null;
    }
  }

  nativeForm.addEventListener('submit', event => {
    event.preventDefault();
    if (!savedRadio || !token || settingsState !== 'editing') return;
    const source = savedRadio;
    const values = Object.fromEntries(radioKeys.map(key => [key, Number(nativeForm.elements.namedItem(key).value)]));
    values.frequencyHz = Math.round(values.frequencyHz * 1e6);
    for (const [key, min, max, step] of [['advertMinutes', 60, 240, 2], ['floodHours', 3, 168, 1]]) {
      const value = values[key];
      if (value !== source[key] && value !== 0 && (value < min || value > max || value % step !== 0)) {
        const input = nativeForm.elements.namedItem(key);
        input.setCustomValidity(t('intervalHelp'));
        input.reportValidity();
        return;
      }
    }
    void runUser(async () => {
      try {
        const receipt = await api.mesh('radio', token, { action: 'set', expectedBootId: source.bootId,
          expectedRevision: source.revision, ...values });
        const observed = await readNativeRadio();
        if (observed && observed.bootId === source.bootId && receipt.revision === observed.revision
            && radioKeys.every(key => values[key] === observed[key])) {
          savedRadio = observed;
          radioFormDirty = false;
          stateText('radio-settings-feedback', 'meshSaved');
        } else stateText('radio-settings-feedback', 'uncertain');
      } catch (error) {
        if (error.status === 401) { token = ''; disconnect('sessionExpired'); }
        stateText('radio-settings-feedback', messageFor(error));
      }
    });
  });

  const examples = ['ver', 'board', 'clock', 'get name', 'get radio', 'get tx', 'get radio.rxgain',
    'get repeat', 'get advert.interval', 'get flood.advert.interval', 'get path.hash.mode', 'gps diag',
    'gps once', 'gps off', ...[0, 1, 2].map(n => 'set path.hash.mode ' + n)];
  const publicReads = new Set(examples.slice(0,12));
  const cliInput = byId('terminal-command'), cliOutput = byId('terminal-output');
  const otaRead = new Set(['get ota.state', 'update status', 'update list', 'get update.channel', 'get update.policy', 'get update.interval']);
  function isOtaCommand(line) {
    return otaRead.has(line) || ['update check', 'update cancel', 'get update.source'].includes(line)
      || /^(set update\.(channel|policy|interval|source)) [^\s]+$/.test(line);
  }
  async function runTerminal(command) {
    const cursor = await api.mesh('terminal', token);
    if (otaWatch?.id && /^(update install|ota rollback)/.test(command) && pendingInstall()?.id !== otaWatch.id) throw new Error();
    if (!sample || cursor.bootId !== sample.bootId) throw new Error(t('conflict'));
    const answer = await api.mesh('terminal', token, { action: 'run', expectedBootId: cursor.bootId,
      expectedRevision: cursor.revision, requestId: randomWriteId().slice(0, 16), command });
    if (answer.bootId !== cursor.bootId) throw new Error(t('conflict'));
    return answer;
  }
  const catalogErrors = {
    'trusted time unavailable':'otaOwnerTime', 'set an HTTPS release catalog first':'otaSourceNeeded',
    'could not read signed catalog':'otaCatalogReadError',
    'catalog signature, version or expiry rejected':'otaUntrustedCatalog'
  };
  function catalogFailure(reply) {
    if (!Object.hasOwn(catalogErrors, reply) || pendingInstall() || (otaWatch && otaWatch.action !== 'check')) return false;
    otaWatch = null;
    setVersions();
    showOta(catalogErrors[reply], 'error');
    return true;
  }
  function otaText(reply) {
    const key = ({ idle: 'otaIdle', 'queued; use update status': 'otaQueued', ...catalogErrors,
      'checking catalog': 'otaChecking', 'no compatible releases': 'otaNoReleases',
      'another operation is active': 'otaBusy', 'use update check first': 'otaCheckFirst' })[reply];
    return key ? t(key) : reply;
  }
  const otaTimeButton = byId('ota-time');
  otaTimeButton.onclick = () => {
    if (!token || settingsState !== 'editing') { showOta('ownerForWrite', 'warn'); return; }
    const local = new Date().toLocaleString(document.documentElement.lang || undefined, { timeZoneName: 'short' });
    if (!window.confirm(t('otaConfirmTime', { time: local }))) return;
    void runUser(async () => {
      try {
        await api.confirmUpdateTime(token);
        showOta('otaTimeAccepted', 'ok');
      } catch (error) {
        showOta(error.status === 401 ? 'otaTimeAccess' : error.status === 409 ? 'otaTimeRetry' : messageFor(error), 'error');
      }
    }, otaTimeButton);
  };
  let otaWatch = null;
  let reconcile = true, returned;
  const versions = byId('ota-version');
  const pendingKey = 'nodus-pending-install';
  // This hint can only restrict confirmation. The board journal and slots remain authoritative.
  function pendingInstall() {
    try {
      const raw = localStorage.getItem(pendingKey);
      if (raw === null) return null;
      const p = JSON.parse(raw);
      if (p && /^[a-f0-9]{64}$/i.test(p.board) && /^[a-f0-9]{16}$/.test(p.boot) &&
          typeof p.id === 'string' && p.id && typeof p.from === 'string' && p.from &&
          (p.action === 'install' && /^[0-9][\w.+-]{1,30}$/.test(p.version) ||
           p.action === 'rollback' && p.version === '')) return p;
    } catch { return { board: 'unknown', unreadable: true }; }
    return { board: 'unknown' };
  }
  function setVersions(releases = [], old) {
    const latest = new Option(t('otaLatest'), '');
    latest.disabled = !releases.length;
    versions.replaceChildren(latest, ...releases.map(v => new Option(v, v)));
    if (releases.includes(old)) versions.value = old;
  }
  function selectedVersion() {
    return versions.value || Array.from(versions.options, o => o.value)
      .reduce((v, next) => next && (!v || newerRelease(v, next)) ? next : v, '');
  }
  function blocked() {
    return statusError || !sample?.publicKey || reconcile || pendingInstall();
  }
  // Serialize only writers from this origin. There is no global attempt ID on the board.
  async function submitUpdate(action, version) {
    const { board, boot } = otaWatch;
    const id = randomWriteId();
    let saved = false;
    try {
      await navigator.locks.request(pendingKey, { ifAvailable: true }, async lock => {
        if (!lock || blocked() || sample.bootId !== boot || sample.publicKey !== board) return unresolved();
        localStorage.setItem(pendingKey, JSON.stringify({ board, boot, id, action, version, from: sample.version }));
        if (pendingInstall()?.id !== id) throw new Error();
        saved = true;
        otaWatch.id = id;
        const { reply } = await runTerminal(version ? 'update install ' + version : 'ota rollback');
        if (reply !== 'queued; use update status') unresolved();
      });
    } catch {
      if (saved) return unresolved();
      otaWatch = null;
      showOta('otaStoreFail', 'error');
    }
  }
  setVersions();
  window.addEventListener('storage', e => {
    if (!e.key || e.key === pendingKey) { reconcile = true; renderSettings(); }
  });
  function unresolved() {
    if (!otaWatch) followOta('reconcile');
    pauseOta();
  }
  function showOta(key, tone = '', params) {
    const result = byId('ota-result');
    result.dataset.tone = tone;
    setText('ota-result', key, params);
    for (const id of ['check', 'install', 'rollback']) {
      const active = otaWatch?.action === id && !otaWatch.paused;
      byId('ota-' + id).setAttribute('aria-busy', String(active));
    }
  }
  function followOta(action, version = '') {
    otaWatch = { action, version, board: sample.publicKey, boot: sample.bootId, until: performance.now() + 600000, misses: 0 };
    if (action === 'check') setVersions();
    showOta(action === 'check' ? 'otaChecking' : 'otaPreparing', 'busy');
  }
  function pauseOta() {
    otaWatch.paused = true;
    byId('ota-status').closest('details').open = true;
    showOta('otaUnconfirmed', 'warn', { version: statusError ? t('noData') : sample?.version || t('noData') });
  }
  function otaReadFailed(error) {
    if (!otaWatch) { showOta(messageFor(error), 'error'); return; }
    if (++otaWatch.misses >= 6 || performance.now() >= otaWatch.until) pauseOta();
    else showOta('otaConnecting', 'warn');
  }
  // Match ota_catalog.cpp precedence for display only. The board chooses and verifies the target.
  function newerRelease(current, candidate) {
    const parts = version => version.split('+')[0].replace('-', '.').split('.');
    const a = parts(current), b = parts(candidate);
    for (let i = 0; i < Math.min(a.length, b.length); ++i) {
      if (a[i] === b[i]) continue;
      const numeric = /^\d+$/.test(a[i]);
      if (numeric !== /^\d+$/.test(b[i])) return numeric;
      if (numeric && a[i].length !== b[i].length) return b[i].length > a[i].length;
      return b[i] > a[i];
    }
    return b.length === 3 ? a.length > 3 : a.length > 3 && b.length > a.length;
  }
  async function refreshOta(manual = false) {
    if (statusError || !sample?.publicKey || !sample.version) { unresolved(); return; }
    if (manual) reconcile = false;
    const intent = pendingInstall();
    if (intent?.unreadable) { unresolved(); showOta('otaStoreRead', 'warn'); return; }
    if ((intent && intent.board !== sample.publicKey) || (otaWatch?.board && otaWatch.board !== sample.publicKey)) {
      unresolved(); return;
    }
    if (manual && otaWatch?.paused) {
      otaWatch.paused = false;
      otaWatch.misses = 0;
      otaWatch.until = performance.now() + 600000;
    }
    const { reply } = await runTerminal('update status');
    if (intent?.id !== pendingInstall()?.id || (otaWatch?.id && intent?.id !== otaWatch.id)) return unresolved();
    if (catalogFailure(reply)) return;
    const journal = reply.replace(/; notification (?:pending|unconfirmed|queued, no ACK|unavailable)$/, '');
    const installed = /^installed ([\w.+-]+)$/.exec(journal);
    const restored = /^restored ([\w.+-]+) \(rejected ([\w.+-]+)\)(?: (.+))?$/.exec(journal);
    const failed = /^failed ([\w.+-]+): (.+)$/.exec(journal);
    // Retain a confirmed return only for this exact boot, origin board and journal.
    const previous = !intent && returned?.boot === sample.bootId && returned.board === sample.publicKey &&
      returned.journal === journal ? returned.intent : intent;
    const manualReturn = /^previous application restored ([\w.+-]+)$/.exec(journal);
    const cancelled = /^cancelled ([\w.+-]+)$/.exec(journal);
    const target = installed?.[1] || restored?.[2] || failed?.[1] || cancelled?.[1];
    if ((target && intent && intent.version !== target) ||
        (restored && (!previous || restored[1] !== previous.from || restored[1] !== sample.version)) ||
        (manualReturn && (previous?.action !== 'rollback' || manualReturn[1] !== sample.version || previous.from === sample.version)) ||
        ((failed || cancelled) && target === sample.version)) return unresolved();
    const pending = /^(checking(?: |$)|downloading |queued;|awaiting first boot |local health verified )/.test(reply);
    if (pending) {
      if (!otaWatch) followOta(reply === 'checking catalog' ? 'check' : 'observing');
      otaWatch.misses = 0;
      const restarting = /^(awaiting|local health)/.test(reply);
      showOta(restarting ? 'otaBooting' : reply.startsWith('downloading') ? 'otaTransfer' :
        reply.startsWith('checking') ? 'otaChecking' : 'otaQueued', 'busy');
      return;
    }
    if (!target && !manualReturn && (intent ||
        (otaWatch && !['check','reconcile'].includes(otaWatch.action)) ||
        !['idle','settings saved','catalog verified','catalog check cancelled','no compatible releases'].includes(reply))) {
      unresolved(); return;
    }
    if (installed || restored || manualReturn) {
      const slot = (await runTerminal('get ota.state')).reply;
      if (!otaWatch) followOta('observing');
      const layout = /^running=(0x10000|0x650000) boot=\1 pending=([01]) root=pinned(?: psram=\d+ schema=\d+)?$/i.exec(slot);
      if (!layout || (installed && installed[1] !== sample.version) || intent?.boot === sample.bootId) {
        pauseOta(); return;
      }
      if (layout[2] === '1') {
        otaWatch.misses = 0;
        showOta('otaBooting', 'busy');
        return;
      }
    }
    if (reply === 'catalog verified' || (manual && !otaWatch && reply === 'idle')) {
      const list = (await runTerminal('update list')).reply;
      const releases = list.split(', ').filter(v => /^[0-9][\w.+-]{1,30}$/.test(v) && newerRelease(sample.version, v));
      setVersions(releases, otaWatch?.action === 'check' ? otaWatch.version : versions.value);
      if (reply === 'catalog verified') {
        otaWatch = null;
        if (releases.length) showOta('otaAvailable', 'ok', { version: releases.reduce((v, next) => newerRelease(v, next) ? next : v) });
        else showOta('otaCatalogVerified', 'warn');
        return;
      }
    }
    if (intent && !await navigator.locks.request(pendingKey, { ifAvailable: true }, lock => {
      if (!lock || pendingInstall()?.id !== intent.id) return false;
      localStorage.removeItem(pendingKey);
      return !pendingInstall();
    })) return unresolved();
    if (intent && (restored || manualReturn)) returned = { boot: sample.bootId, board: sample.publicKey, journal, intent };
    if (target || manualReturn) setVersions();
    otaWatch = null;
    if (installed) showOta('otaInstalled', 'ok', { version: installed[1] });
    else if (manualReturn) showOta('otaManual', 'warn', { version: sample.version });
    else if (restored) showOta('otaReturned', 'warn', { version: sample.version, reason: restored[3] || t('noData') });
    else if (failed) showOta('otaFailureVersion', 'error', { version: sample.version, reason: otaText(failed[2]) });
    else if (/^(cancelled|catalog check cancelled)/.test(reply)) showOta('otaCancelled', 'warn');
    else if (reply === 'idle') showOta('otaIdle');
    else if (reply === 'settings saved') showOta('otaSettingsSaved');
    else if (reply === 'no compatible releases') showOta('otaNoReleases', 'warn');
    else showOta('otaFailed', 'error', { reason: otaText(reply.replace(/^failed [^:]*: /, '')) });
  }
  async function trackOta() {
    if (userBusy || document.hidden) return;
    if (statusError) {
      reconcile = true;
      if (otaWatch && !otaWatch.paused) otaReadFailed();
      return;
    }
    const resume = reconcile && !byId('updates').hidden;
    if (!resume && (!otaWatch || otaWatch.paused)) return;
    if (resume) reconcile = false;
    if (!resume && performance.now() >= otaWatch.until) { pauseOta(); return; }
    // A transfer already has authoritative byte counts in the regular status response.
    if (Number(sample.otaTotal) > 0) {
      if (!otaWatch) followOta('observing');
      otaWatch.misses = 0;
      showOta('otaTransfer', 'busy');
      return;
    }
    try { await refreshOta(resume && Boolean(otaWatch?.paused)); }
    catch (error) {
      if (error.status === 401 || error.status === 403) {
        unresolved();
        showOta('ownerForWrite', 'warn');
      } else if (otaWatch) otaReadFailed(error);
      else unresolved();
    }
  }
  for (const [id, action] of [['check','update check'], ['install','update install'], ['status','update status'],
    ['cancel','update cancel'], ['rollback','ota rollback']]) {
    const button = byId('ota-' + id);
    button.onclick = () => {
      if (userBusy || (otaWatch && !['status', 'cancel'].includes(id))) return;
      if (id !== 'status' && (!token || settingsState !== 'editing')) { showOta('ownerForWrite', 'warn'); return; }
      const modifies = id === 'install' || id === 'rollback';
      if (modifies && (job || blocked())) return;
      const version = id === 'rollback' ? '' : selectedVersion();
      if (id === 'install' && (!version || !newerRelease(sample.version, version) ||
          !window.confirm(t('otaConfirm', { version })))) return;
      if (id === 'rollback' && !window.confirm(t('otaConfirmReturn'))) return;
      const start = ['check','install','rollback'].includes(id);
      if (start) followOta(id, version);
      void runUser(async () => {
        try {
          if (id === 'status') { await refreshOta(true); return; }
          if (modifies) return await submitUpdate(id, version);
          const { reply } = await runTerminal(action);
          if (reply === 'queued; use update status') return;
          if (id === 'check' && catalogFailure(reply)) return;
          if (start) otaWatch = null;
          if (reply === 'cancellation requested') {
            if (!otaWatch) followOta('cancel');
            showOta('otaCancelPending', 'busy');
          } else showOta('otaFailed', 'error', { reason: otaText(reply) });
        } catch (error) {
          if (start && error.status) otaWatch = null;
          otaReadFailed(error);
        }
      }, button);
    };
  }
  const cliHistory = [];
  let cliIndex = 0;
  byId('terminal-choices').replaceChildren(...[...examples, 'set tx ', 'set repeat on', 'set repeat off',
    'get agc.reset.interval', 'get radio.fem.rxgain', 'region', 'neighbors', 'advert.zerohop', 'advert'].map(line => new Option(line, line)));
  const readHelp = ['firmwareVersion', 'boardModel', 'localTime', 'nodeName', 'radioProfile', 'chipPower',
    'rxGain', 'repeaterOption', 'localInterval', 'floodInterval', 'ownPathBytes', 'gpsDiagnostics'];
  const commandHelp = [...readHelp, 'gpsAcquireOnce', 'gpsStop'];
  function renderCommandHelp() {
    byId('terminal-help').replaceChildren(...examples.map((command, i) => {
      const row = document.createElement('button');
      row.type = 'button';
      const code = document.createElement('code'), description = document.createElement('span'), permission = document.createElement('small');
      code.textContent = command;
      description.textContent = i < commandHelp.length ? t(commandHelp[i]) : t('setPathMode', { bytes: 1 + Number(command.at(-1)) });
      permission.textContent = t(i < readHelp.length ? 'cliRead' : 'cliWrite');
      row.append(code, description, permission);
      row.onclick = () => { cliInput.value = command; cliInput.focus(); };
      return row;
    }));
  }
  renderCommandHelp();
  function clearTerminal() {
    cliInput.value = cliOutput.textContent = '';
    cliHistory.length = cliIndex = 0;
  }
  function appendTerminal(command, reply) {
    const entry = document.createElement('span');
    entry.textContent = command ? '$ ' + command + '\n' + reply : reply;
    cliOutput.append(entry);
    if (cliOutput.childElementCount > 8) cliOutput.firstElementChild.remove();
    cliOutput.scrollTop = cliOutput.scrollHeight;
  }
  byId('terminal-clear').onclick = clearTerminal;
  cliInput.addEventListener('keydown', event => {
    if (!['ArrowUp', 'ArrowDown'].includes(event.key) || !cliHistory.length) return;
    event.preventDefault();
    cliIndex = Math.max(0, Math.min(cliHistory.length, cliIndex + (event.key === 'ArrowUp' ? -1 : 1)));
    cliInput.value = cliHistory[cliIndex] ?? '';
  });
  byId('terminal-form').addEventListener('submit', event => {
    event.preventDefault();
    if (cliInput.value.startsWith('set name ')) return changeName(cliInput.value.slice(9), true);
    const command = cliInput.value.trim();
    cliInput.value = '';
    if (!command) return;
    if (/^(update install|ota rollback|password|(?:[gs]et )?(?:prv\.key|guest\.password|ro\.password|bridge\.secret))\b/.test(command)) {
      appendTerminal('', t('cliUnsupported')); return;
    }
    const ota = isOtaCommand(command);
    const writes = !otaRead.has(command) && !publicReads.has(command);
    if (writes && (!token || settingsState !== 'editing')) { appendTerminal('', t('ownerForWrite')); return; }
    const echo = writes ? '' : command;
    void runUser(async () => {
      try {
        const cursor = await api.mesh('terminal', token);
        if (!sample || cursor.bootId !== sample.bootId) { appendTerminal(echo, t('conflict')); return; }
        const result = await api.mesh('terminal', token, { action: 'run', expectedBootId: cursor.bootId,
          expectedRevision: cursor.revision, ...(ota ? { requestId: randomWriteId().slice(0, 16) } : {}), command });
        if (result.bootId !== cursor.bootId || (writes && BigInt(result.revision) !== BigInt(cursor.revision) + 1n)) {
          appendTerminal(echo, t('uncertain')); return;
        }
        if (echo) cliHistory.push(echo);
        if (cliHistory.length > 8) cliHistory.shift();
        cliIndex = cliHistory.length;
        appendTerminal(echo, result.reply === 'queued' ? t('queuedAdvert') : result.reply);
        cliInput.value = '';
      } catch (error) {
        if (error.status === 401) { token = ''; disconnect('sessionExpired'); }
        appendTerminal(echo, t(messageFor(error)));
      }
    }, cliInput);
  });

  const card = byId('ad-text');
  let cardName = '';
  function clearCard() {
    card.value = cardName = '';
    byId('ad-preview').hidden = true;
    stateText('ad-result','');
  }
  byId('ad-mode').onchange = clearCard;
  function advert(send) {
    if (!token || settingsState !== 'editing' || userBusy || (send && !sample?.txArmed)) return;
    const mode = byId('ad-mode').value;
    const line = send ? byId('ad-range').value : 'card '+mode;
    if (!send) clearCard();
    const session = token;
    void runUser(async () => {
      try {
        const answer = await runTerminal(line);
        if (!token || session !== token) return;
        const text = answer.reply;
        if (send) {
          stateText('ad-result',text === 'queued' ? 'queuedAdvert' : 'uncertain');
          return;
        }
        if (!/^meshcore:\/\/1100(?:[0-9a-f]{2}){101,132}$/i.test(text)) throw Error();
        const gps = parseInt(text.slice(215,217),16) & 16;
        if (mode === 'private' && gps) throw Error();
        card.value = text;
        cardName = (sample.nodeName || 'MeshCore').replace(/[<>:"/\\|?*]/g,'_')+'.txt';
        stateText('ad-location', gps ? 'adHas' : 'adPrivate');
        byId('ad-preview').hidden = false;
        byId('ad-share').hidden = !navigator.share;
        stateText('ad-result',navigator.clipboard ? '' : 'adManual');
      } catch (e) {
        if (e.status === 401) { token = ''; disconnect('sessionExpired'); }
        stateText('ad-result',send && !e.status ? 'uncertain' : messageFor(e));
      }
    });
  }
  byId('ad-send').onclick = () => advert(true);
  byId('ad-make').onclick = () => advert(false);
  byId('ad-copy').onclick = async () => {
    try { await navigator.clipboard.writeText(card.value); stateText('ad-result','adCopied'); }
    catch { card.focus(); card.select(); stateText('ad-result','adManual'); }
  };
  byId('ad-file').onclick = () => {
    const link = document.createElement('a');
    link.download = cardName;
    link.href = 'data:text/plain;charset=utf-8,' + encodeURIComponent(card.value);
    link.click();
  };
  byId('ad-share').onclick = async () => {
    try { await navigator.share({text:card.value}); }
    catch (e) { if (e.name !== 'AbortError') stateText('ad-result','adManual'); }
  };

  let restartBoot = '', restartSentAt = 0;
  byId('restart-board').onclick = () => {
    if (!sample || restartBoot) return;
    if (!token || settingsState !== 'editing') { restartAfterLogin = sample.bootId; openAccess(); return; }
    if (!window.confirm(t('confirmRestart'))) return;
    void runUser(async () => {
      try {
        const cursor = await api.mesh('terminal', token);
        if (cursor.bootId !== sample.bootId) { stateText('restart-result', 'conflict'); return; }
        restartBoot = cursor.bootId;
        restartSentAt = performance.now();
        const receipt = await api.mesh('terminal', token, { action: 'restart', expectedBootId: cursor.bootId, expectedRevision: cursor.revision });
        stateText('restart-result', receipt.bootId === cursor.bootId && receipt.reply === 'OK restart scheduled' ? 'restartWaiting' : 'uncertain');
      } catch (error) {
        if (error.status) restartBoot = '';
        if (error.status === 401) { token = ''; disconnect('sessionExpired'); }
        stateText('restart-result', messageFor(error));
      }
    });
  };

  function placeMeshEditor(page) {
    meshPath = page === 'regions' ? 'regions' : page === 'radio' ? 'location' : '';
    meshData = null;
    savedRadio = null;
    radioFormDirty = false;
    meshReadPending = false;
    byId('mesh-map').hidden = byId('location-form').hidden = true;
    if (!meshPath) return;
    stateText(meshPath + '-feedback', '');
    if (meshPath) {
      if (userBusy) meshReadPending = true;
      else void runUser(() => readPageMesh(meshPath));
    }
  }

  function renderMeshData() {
    if (!meshData) return;
    if (meshPath === 'location') {
      byId('location-form').hidden = false;
      setText('location-policy', ['pointHidden', 'pointSensor', 'pointPrefs'][meshData.policy]);
      byId('mesh-lat').value = meshData.latitudeE6 / 1e6;
      byId('mesh-lon').value = meshData.longitudeE6 / 1e6;
      return;
    }
    byId('mesh-map').hidden = false;
    const editing = Boolean(token && settingsState === 'editing');
    for (const element of byId('mesh-map').querySelectorAll('form')) element.hidden = !editing;
    const table = byId('region-list');
    const names = new Map(meshData.regions.map(row => [row.id, row.name]));
    byId('region-summary').textContent = t('regionHome') + ' · ' + names.get(meshData.home) + ' / '
      + t('regionDefault') + ' · ' + (meshData.default ? names.get(meshData.default) : t('noScope'));
    table.replaceChildren();
    for (const row of meshData.regions) {
      const tr = table.insertRow();
      tr.insertCell().textContent = row.name;
      tr.insertCell().textContent = row.id ? names.get(row.parent) : '—';
      if (!editing) {
        tr.insertCell().textContent = t(row.flood ? 'floodOn' : 'floodOff');
        continue;
      }
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.textContent = t(row.flood ? 'floodOn' : 'floodOff');
      toggle.setAttribute('aria-label', row.name + ' · ' + t('forwarded'));
      toggle.setAttribute('aria-pressed', String(row.flood));
      toggle.onclick = () => writeMesh({ action: 'flood', id: row.id, flood: !row.flood });
      tr.insertCell().append(toggle);
      const actions = tr.insertCell();
      if (row.id && row.id !== meshData.home && row.id !== meshData.default && !meshData.regions.some(r => r.parent === row.id)) {
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.textContent = t('removeRegion');
        remove.onclick = () => { if (window.confirm(t('confirmRemove', { name: row.name }))) writeMesh({ action: 'remove', id: row.id }); };
        actions.append(remove);
      }
    }
    for (const id of ['parent', 'home', 'default']) {
      const select = byId('region-' + id);
      const value = id === 'parent' ? select.value : String(meshData[id]);
      select.replaceChildren(...meshData.regions.map(row => new Option(!row.id && id === 'default' ? t('noScope') : row.name, String(row.id))));
      select.value = names.has(Number(value)) && value !== '' ? value : '0';
    }
  }

  let proposal = [];
  const wizardChoice = byId('wizard-choice'), wizardUse = byId('wizard-use');
  function showProposal() {
    const row = proposal[wizardChoice.selectedIndex];
    const tree = meshData?.regions;
    const present = tree?.some(entry => entry.name === row?.code);
    const parent = tree?.find(entry => entry.name === row?.parent);
    wizardUse.disabled = userBusy || !token || !row || !parent || present || settingsState !== 'editing';
    if (row) byId('wizard-preview').textContent = [row.title, row.parent + ' → ' + row.code, row.status,
      row.flood != null && t(row.flood ? 'floodOn' : 'floodOff'),
      present ? t('wizardExisting') : !parent ? t('wizardParent') : ''].filter(Boolean).join(' · ');
    return parent;
  }
  byId('wizard-read').onclick = () => {
    try {
      proposal = readRegionProposal(byId('wizard-text').value);
      wizardChoice.replaceChildren(...proposal.map(row => new Option(row.code, row.code)));
      wizardChoice.disabled = false;
      showProposal();
    } catch {
      proposal = [];
      wizardChoice.replaceChildren();
      wizardChoice.disabled = wizardUse.disabled = true;
      stateText('wizard-preview', 'invalidFields');
    }
  };
  wizardChoice.onchange = showProposal;
  wizardUse.onclick = () => {
    const parent = showProposal(), row = proposal[wizardChoice.selectedIndex];
    if (wizardUse.disabled) return;
    byId('region-name').value = row.code;
    byId('region-parent').value = String(parent.id);
    byId('region-flood').checked = row.flood === true;
    byId('region-name').focus();
  };

  function reflectsMeshChange(view, change) {
    switch (change.action) {
      case 'set': return view.policy === 2 && view.latitudeE6 === change.latitudeE6 && view.longitudeE6 === change.longitudeE6;
      case 'hide': return view.policy === 0;
      case 'home': case 'default': return view[change.action] === change.id;
      case 'flood': return view.regions.find(row => row.id === change.id)?.flood === change.flood;
      case 'remove': return !view.regions.some(row => row.id === change.id);
      case 'add': return view.regions.some(row => row.name === change.name && row.parent === change.parent && row.flood === change.flood);
      default: return false;
    }
  }

  async function readPageMesh(path) {
    if (path === 'location') await readNativeRadio();
    if (meshPath === path && (path === 'regions' || token)) return readMesh(path);
  }

  async function readMesh(path) {
    if (!path || (path !== 'regions' && !token)) return;
    try {
      const data = await api.mesh(path, token);
      if (path !== meshPath) return;
      meshData = data;
      renderMeshData();
      stateText(path + '-feedback', '');
      return data;
    } catch (error) {
      if (meshPath !== path) return;
      meshData = null;
      byId(path === 'location' ? 'location-form' : 'mesh-map').hidden = true;
      if (error.status === 401) { token = ''; disconnect('sessionExpired'); }
      stateText(path + '-feedback', messageFor(error));
    }
  }

  function writeMesh(change) {
    if (!meshData || !meshPath || !token || settingsState !== 'editing') return;
    const path = meshPath, source = meshData;
    void runUser(async () => {
      let receipt, failure;
      try {
        receipt = await api.mesh(path, token, { ...change, expectedBootId: source.bootId, expectedRevision: source.revision });
      } catch (error) {
        failure = error;
      }
      if (meshPath !== path) return;
      const uncertain = failure && ['unavailable', 'busy', 'io', 'network', 'timeout'].includes(failure.code);
      const observed = await readMesh(path);
      if (meshPath !== path || !token) return;
      let feedback = uncertain || !observed ? 'uncertain' : failure ? messageFor(failure) : 'conflict';
      if (observed?.bootId === source.bootId && reflectsMeshChange(observed, change)) {
        const confirmed = receipt ? receipt.bootId === observed.bootId && receipt.revision === observed.revision
          : uncertain && observed.revision !== source.revision;
        if (confirmed) {
          feedback = 'meshSaved';
          if (change.action === 'add') byId('region-name').value = '';
        }
      }
      stateText(path + '-feedback', feedback);
    });
  }

  byId('region-add').addEventListener('submit', event => {
    event.preventDefault();
    writeMesh({ action: 'add', name: byId('region-name').value, parent: Number(byId('region-parent').value), flood: byId('region-flood').checked });
  });
  for (const action of ['home', 'default']) byId('region-' + action + '-form').addEventListener('submit', event => {
    event.preventDefault();
    writeMesh({ action, id: Number(byId('region-' + action).value) });
  });
  byId('location-form').addEventListener('submit', event => {
    event.preventDefault();
    const action = event.submitter?.value;
    if (action === 'hide') writeMesh({ action });
    if (action === 'set') writeMesh({ action, latitudeE6: Math.round(byId('mesh-lat').valueAsNumber * 1e6),
      longitudeE6: Math.round(byId('mesh-lon').valueAsNumber * 1e6) });
  });
  for (const path of ['regions', 'location']) byId(path + '-reload').onclick = () => {
    if (path === 'regions' || token) void runUser(() => readMesh(path));
  };

  const editor = byId('settings-editor');
  function placeEditor(page) {
    if (page !== 'settings' && page !== 'connections') return;
    const network = page === 'connections';
    const host = byId(network ? 'network-editor-host' : 'general-editor-host');
    if (editor.parentNode !== host) host.append(editor);
    editor.dataset.area = network ? 'network' : 'general';
  }
  document.addEventListener('nodus-page', event => { placeEditor(event.detail); placeMeshEditor(event.detail); });
  const initialPage = document.querySelector('nav [aria-current="page"]').dataset.page;

  function stateText(id, label) {
    byId(id).dataset.state = label;
    if (label) setText(id, label);
    else setValue(id, '');
  }

  function showValue(id, value) {
    if (value == null || value === '') setText(id, 'noData');
    else setValue(id, value);
  }

  function booleanText(id, value, yes, no) {
    setText(id, value === true ? yes : value === false ? no : 'noData');
  }

  const ranges = [10, 30, 60, 300, 900, 3600, 21600, 86400];
  let autoSeconds = 30;
  let gap = false, restarted = false;
  let historyChanged = true, historyOffset;
  const noiseSamples = [];
  const temperatureSamples = [];
  const windowPicker = byId('pulse-window');

  function shortAge(ms) {
    if (ms == null || !Number.isFinite(ms) || ms < 0) return t('noData');
    const [unit, scale] = ms < 60000 ? ['second', 1000] : ms < 3600000 ? ['minute', 60000] : ['hour', 3600000];
    return new Intl.NumberFormat(currentLanguage(), { style: 'unit', unit, unitDisplay: 'short',
      maximumFractionDigits: scale === 1000 && ms < 10000 ? 1 : 0 }).format(ms / scale);
  }

  function recordPulse(latest) {
    if (!sample || sample.bootId !== latest.bootId) {
      pulseEvents.length = noiseSamples.length = temperatureSamples.length = 0;
      pulseLines.replaceChildren();
      gap = false;
      restarted = Boolean(sample);
      autoSeconds = 30;
      historyChanged = true;
    }
    const marks = latest.events ?? [];
    if (sample?.bootId === latest.bootId && sample.historyEvicted != null && latest.historyEvicted != null && sample.events) {
      const previouslySeen = BigInt(sample.historyEvicted) + BigInt(sample.events.length);
      if (BigInt(latest.historyEvicted) > previouslySeen) gap = true;
    }
    for (const mark of marks) {
      if (pulseEvents.length && BigInt(mark.seq) <= BigInt(pulseEvents.at(-1).mark.seq)) continue;
      const line = document.createElement('span');
      line.className = 'pulse-line';
      line.dataset.direction = mark.dir;
      pulseEvents.push({ mark, line });
      pulseLines.append(line);
      if (pulseEvents.length > 256) pulseEvents.shift().line.remove();
      historyChanged = true;
    }
    const fem = latest.frontEnd, bw = latest.bandwidthKhz, gain = latest.boostedGain;
    const radioSource = [fem, bw, gain].join('/');
    recordMeasurement(noiseSamples, latest.noiseDbm, latest.radioSampleMs, latest.uptimeMs, 3 * pollMs,
      radioSource, latest.noiseWarn, latest.noiseHot);
    recordMeasurement(temperatureSamples, latest.chipTempC, latest.chipTempSampleMs, latest.uptimeMs, 30000,
      'chip', latest.temperatureWarn, latest.temperatureHot);
    drawMeasurements();
  }

  function recordMeasurement(history, value, stamp, uptime, maxGap, profile, warn, hot) {
    if (uptime == null) return;
    const now = Number(uptime);
    const valid = value != null && stamp != null && Number(stamp) <= now && now - Number(stamp) <= maxGap;
    const at = valid ? Number(stamp) : now;
    if (!Number.isSafeInteger(at) || history.length && at <= history.at(-1).at) return;
    history.push({ at, value: valid ? value : null, profile, warn, hot });
    if (history.length > 60) history.shift();
  }

  function sensorLevel(id, value, warn, hot) {
    if (value == null || !Number.isFinite(warn) || !Number.isFinite(hot) || warn >= hot) return 'unknown';
    if (id === 'noise') return value <= warn ? 'good' : value <= hot ? 'warn' : 'high';
    return value < warn ? 'good' : value < hot ? 'warn' : 'high';
  }

  function drawMeasurement(id, samples, maxGap) {
    // Limit only the viewport after a long pause. Keep the original timestamps and history.
    let start = 0, missingData = false;
    for (let i = 0; i < samples.length; ++i) {
      const elapsed = i ? samples[i].at - samples[i - 1].at : 0;
      if (elapsed > maxGap * 4) start = i;
      if (elapsed > maxGap || samples[i].value == null) missingData = true;
    }
    const history = samples.slice(start);
    const notice = byId(id + '-gap');
    notice.hidden = !missingData;
    const button = byId(id + '-zoom'), plot = byId(id + '-plot');
    if (missingData) button.setAttribute('aria-describedby', notice.id);
    else button.removeAttribute('aria-describedby');
    const axis = button.querySelector('.sensor-axis').children, times = button.querySelector('.sensor-time').children;
    const lines = plot.querySelector('.sensor-lines'), gaps = plot.querySelector('.sensor-gaps');
    const marker = plot.querySelector('circle'), last = history.at(-1);
    const values = history.map(point => point.value).filter(value => value != null);
    lines.replaceChildren();
    gaps.removeAttribute('d');
    marker.setAttribute('visibility', 'hidden');
    if (!values.length) {
      for (const tick of axis) tick.textContent = '—';
      times[0].textContent = times[1].textContent = '';
      return;
    }
    const format = new Intl.NumberFormat(currentLanguage(), { maximumFractionDigits: 1 });
    const unit = Math.max(1, Math.ceil((Math.max(...values) - Math.min(...values)) / 4));
    let low = Math.floor(Math.min(...values) / unit) * unit, high = Math.ceil(Math.max(...values) / unit) * unit;
    if (low === high) { low -= unit; high += unit; }
    [high, (low + high) / 2, low].forEach((value, i) => { axis[i].textContent = format.format(value); });
    const span = Math.max(maxGap, last.at - history[0].at + (start ? maxGap : 0));
    times[0].textContent = '−' + shortAge(span);
    times[1].textContent = shortAge(0);
    const x = at => (1 + 318 * (1 - (last.at - at) / span)).toFixed(2);
    const y = value => (99 - 98 * (value - low) / (high - low)).toFixed(2);
    const paths = { good: [], warn: [], high: [], unknown: [] }, missing = [];
    if (start) missing.push('M1 99H' + x(history[0].at));
    for (let i = 1; i < history.length; ++i) {
      const a = history[i - 1], b = history[i];
      if (a.value == null || b.value == null || b.at - a.at > maxGap || a.profile !== b.profile) {
        missing.push('M' + x(a.at) + ' 99H' + x(b.at));
        continue;
      }
      const delta = b.value - a.value;
      const cuts = [0, 1];
      if (delta && a.warn != null && a.hot != null) for (const bound of [a.warn, a.hot]) {
        const part = (bound - a.value) / delta;
        if (part > 0 && part < 1) cuts.push(part);
      }
      cuts.sort((p, q) => p - q);
      const point = t => x(a.at + (b.at - a.at) * t) + ' ' + y(a.value + delta * t);
      for (let j = 1; j < cuts.length; ++j) {
        const start = cuts[j - 1], end = cuts[j];
        const level = sensorLevel(id, a.value + delta * (start + end) / 2, a.warn, a.hot);
        paths[level].push('M' + point(start) + 'L' + point(end));
      }
    }
    for (const [level, segments] of Object.entries(paths)) if (segments.length) {
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('class', 'sensor-line');
      path.dataset.level = level;
      path.setAttribute('d', segments.join(' '));
      lines.append(path);
    }
    gaps.setAttribute('d', missing.join(' '));
    if (last.value != null) {
      marker.setAttribute('cx', x(last.at)); marker.setAttribute('cy', y(last.value));
      marker.dataset.level = sensorLevel(id, last.value, last.warn, last.hot);
      marker.setAttribute('visibility', 'visible');
    }
  }

  function drawMeasurements() {
    drawMeasurement('noise', noiseSamples, 3 * pollMs);
    drawMeasurement('temperature', temperatureSamples, 30000);
  }

  function renderPulse(now, freshness) {
    const current = sample?.uptimeMs == null ? null : Number(sample.uptimeMs) + Math.max(0, now - receivedAt);
    const recent = pulseEvents.slice(-8);
    if (current !== null && recent.length) {
      const span = Math.max(0, (current - Number(recent[0].mark.ms)) / 1000);
      if (span > autoSeconds || span < autoSeconds * 0.3) autoSeconds = ranges.find(size => size >= span * 1.15) ?? ranges.at(-1);
    }
    const seconds = Number(windowPicker.value) || autoSeconds;
    let visible = 0;
    for (const [index, tick] of [...byId('pulse-plot').querySelectorAll('li')].entries()) {
      tick.textContent = index ? '−' + shortAge(seconds * 250 * index) : t('pulseNow');
    }
    for (const { line, mark } of pulseEvents) {
      const age = current === null ? Infinity : current - Number(mark.ms);
      line.hidden = age < 0 || age > seconds * 1000;
      if (!line.hidden) {
        ++visible;
        line.style.setProperty('--age', (age / (seconds * 10)).toFixed(3) + '%');
      }
    }
    byId('pulse-empty').hidden = visible !== 0;
    if (!visible) setText('pulse-empty', freshness === 'radioFresh' && sample?.radio && sample?.events ? 'pulseQuiet' : 'pulseUnavailable');
    for (const [id, key] of [['age-rx', 'lastRxMs'], ['age-tx', 'lastTxMs']]) {
      const stamp = Number(sample?.[key]);
      showValue(id, current !== null && stamp > 0 ? shortAge(current - stamp) : null);
    }
    const depth = pulseEvents.length && current !== null ? shortAge(current - Number(pulseEvents[0].mark.ms)) : '—';
    const caption = t('depth', { count: pulseEvents.length, age: depth }) +
      (gap ? ' · ' + t('gap') : '') + (restarted ? ' · ' + t('newBootHistory') : '');
    setValue('pulse-depth', caption);
    setValue('history-depth', caption);
    const offset = sample?.utcOffsetMinutes;
    if (historyChanged || historyOffset !== offset) {
      historyOffset = offset;
      const body = byId('history-rows');
      body.replaceChildren(...pulseEvents.slice().reverse().map(({ mark }) => {
        const row = document.createElement('tr');
        const time = row.insertCell();
        time.title = t('packetTime') + ' · ' + mark.ms;
        if (typeof mark.utcSeconds === 'string' && /^\d{1,10}$/.test(mark.utcSeconds)) {
          const wall = (Number(mark.utcSeconds) + (offset ?? 0) * 60) * 1000;
          time.textContent = new Intl.DateTimeFormat(currentLanguage(), { dateStyle: 'short', timeStyle: 'medium', timeZone: 'UTC' }).format(wall);
          const minutes = Math.abs(offset ?? 0);
          time.title += ' · UTC' + (offset < 0 ? '−' : '+') + String(Math.floor(minutes / 60)).padStart(2, '0') +
            ':' + String(minutes % 60).padStart(2, '0');
        } else {
          time.dataset.at = mark.ms;
          time.textContent = t('ago', { age: shortAge(current - Number(mark.ms)) });
        }
        const types = ['REQ', 'RESPONSE', 'TXT', 'ACK', 'ADVERT', 'GRP TXT', 'GRP DATA', 'ANON REQ', 'PATH', 'TRACE', 'MULTIPART', 'CONTROL'];
        const type = Number.isInteger(mark.type) ? (types[mark.type] ?? (mark.type === 15 ? 'RAW CUSTOM' : String(mark.type))) : '—';
        const signal = mark.dir === 'rx' ? [Number.isFinite(mark.rssi) ? mark.rssi + ' dBm' : '', Number.isFinite(mark.snr) ? mark.snr + ' dB' : ''].filter(Boolean).join(' / ') : '';
        for (const value of [mark.dir.toUpperCase(), type, signal || '—', mark.hash || '—', mark.hop || '—', mark.forwarded ? '✓' : '—'])
          row.insertCell().textContent = value;
        return row;
      }));
      byId('history-empty').hidden = pulseEvents.length > 0;
      historyChanged = false;
    }
    if (current !== null && !byId('history').hidden) {
      for (const cell of byId('history-rows').querySelectorAll('[data-at]')) cell.textContent = t('ago', { age: shortAge(current - Number(cell.dataset.at)) });
    }
  }

  const receivers = ['primary', 'secondary'];
  let preferences;
  const slotFlags = ['meshcoretelEnabled', 'customEnabled'];
  function receiverId(id) { return id === 5 && preferences?.canadaBackup ? 6 : id; }
  function receiverTitle(id) { return id === 5 ? 'MeshCore Canada / Beacon' : serviceName(id); }
  function serviceSite(id) {
    switch (id) {
      case 0: return 'https://meshcoretel.ru/' + (currentLanguage() === 'ru' ? 'ru' : 'en');
      case 2: case 3: return 'https://analyzer.letsmesh.net/';
      case 4: return 'https://meshcore-analyzer.eu/';
      case 5: return 'https://meshcore.ca/config/guide/';
      case 7: return 'https://wiki.meshmapper.net/mqtt-firmware/';
      case 8: return 'https://blog.waev.app/blog/how-waev-reads-your-mesh/';
    }
  }

  function renderReceiverEditors() {
    const list = byId('receiver-edit-list');
    const expanded = new Set([...list.querySelectorAll('details[open]')].map(row => row.dataset.profile));
    list.replaceChildren();
    byId('receiver-limit').hidden = true;
    if (!preferences) return;
    for (const id of receiverOrder) {
      const key = receiverKey(id), pref = preferences[key], item = document.createElement('details');
      const heading = document.createElement('summary');
      item.dataset.profile = key;
      item.open = expanded.has(key);
      heading.textContent = receiverTitle(id);
      item.addEventListener('toggle', () => {
        if (id === 1 && preferences && !networkSection) byId('custom-endpoint').hidden = !item.open;
      });
      item.append(heading);
      function addControl(text, control) {
        const label = document.createElement('label');
        label.className = control.type === 'checkbox' ? 'check-label' : 'field';
        const title = document.createElement('span');
        title.textContent = t(text);
        if (control.type === 'checkbox') label.append(control, title); else label.append(title, control);
        item.append(label);
      }
      const enable = document.createElement('input');
      enable.type = 'checkbox';
      enable.checked = receivers.some((s, i) => field(slotFlags[i]).checked && receiverKey(Number(field(s + 'Service').value)) === key);
      addControl('sendToReceiver', enable);
      const region = document.createElement('input');
      region.name = key + 'Preference';
      region.maxLength = 3;
      region.placeholder = field('region').value;
      region.value = pref.region;
      addControl('region', region);
      region.autocapitalize = 'characters';
      const note = document.createElement('p');
      note.className = 'hint';
      note.textContent = t('regionUse');
      const site = serviceSite(id);
      if (site) {
        const link = document.createElement('a');
        link.href = site;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = t('serviceHelp') + ' · ' + receiverTitle(id);
        note.append(' ', link);
      }
      item.append(note);
      const events = field('primaryEvents').cloneNode(true);
      events.removeAttribute('name');
      const allowed = base.brokerPresets.find(p => p.id === receiverId(id))?.events ?? (id === 1 && analyzerSelected() ? 3 : 7);
      for (const opt of [...events.options]) { opt.disabled = false; if ((Number(opt.value) & allowed) !== Number(opt.value)) opt.remove(); }
      events.value = String(pref.events);
      if (!events.value && (pref.events & allowed)) events.value = String(pref.events & allowed);
      if (!events.value) {
        const prompt = new Option(t('selectDirection'), '', true, true);
        prompt.disabled = true;
        events.prepend(prompt);
      }
      addControl('events', events);
      const limits = document.createElement('p');
      limits.className = 'hint';
      limits.textContent = t(allowed === 1 ? 'onlyReceived' : id === 5 ? 'ownAdvertOnly'
        : allowed & 4 ? 'optionalRaw' : 'includedRaw');
      item.append(limits);
      if (id !== 1) {
        const endpoint = document.createElement('p');
        endpoint.className = 'hint';
        const preset = base.brokerPresets.find(p => p.id === receiverId(id));
        endpoint.textContent = id === 0 ? t('publicPolicy') : [preset?.host, 'WSS', t('identityAuth')].filter(Boolean).join(' · ');
        const method = document.createElement('strong');
        method.textContent = t('howConnect');
        item.append(method, endpoint);
      }
      function sync(changeActivation = false) {
        pref.region = region.value.toUpperCase();
        if (events.value) pref.events = Number(events.value);
        if (enable.checked || changeActivation) {
          const values = editorValues();
          if (!selectReceiver(values.destinations, values.operation, receiverId(id), enable.checked)) {
            enable.checked = false;
            byId('receiver-limit').hidden = false;
            return;
          }
          for (const [i, slot] of receivers.entries()) {
            field(slotFlags[i]).checked = values.operation[slotFlags[i]];
            for (const suffix of ['Service','Region','Events']) field(slot + suffix).value = String(values.destinations[slot + suffix]);
          }
        }
        byId('receiver-limit').hidden = true;
        showDestinations();
        if (enable.checked && !events.value) events.focus();
      }
      enable.onchange = () => sync(true);
      region.oninput = () => { region.value = region.value.toUpperCase(); sync(); };
      events.onchange = () => sync();
      if (id === 5) {
        const backup = document.createElement('input');
        backup.type = 'checkbox'; backup.checked = preferences.canadaBackup;
        addControl('backupEndpoint', backup);
        backup.onchange = () => { preferences.canadaBackup = backup.checked; sync(); };
      }
      list.append(item);
    }
  }
  function serviceName(id) {
    return ['MeshCoreTel', sample?.customName || t('custom'), 'Let’sMesh EU', 'Let’sMesh US', 'MeshCore Analyzer EU',
      'MeshCore Canada / Beacon · ' + t('mainEndpoint'), 'MeshCore Canada / Beacon · ' + t('backupEndpoint'), 'MeshMapper', 'Waev'][id];
  }

  let networkSection = '', requestedSection = '';
  function focusNetworkSection(section) {
    if (!token || settingsState !== 'editing') {
      requestedSection = section;
      openAccess();
      return;
    }
    networkSection = section;
    showDestinations();
    const target = byId('edit-' + section) ?? byId('receiver-edit-list').querySelector('[data-profile="' + section + '"]')
      ?? (section === 'custom' ? byId('custom-endpoint') : byId('fields'));
    if (target.tagName === 'DETAILS') target.open = true;
    target.tabIndex = -1;
    target.focus({preventScroll: true});
    target.scrollIntoView({block: 'start'});
  }
  function displayNetworkSection() {
    // All values stay in the same form. Expand everything on first provisioning and on old APIs.
    const single = preferences && base.revision !== '0' && networkSection;
    const shared = ['wifi', 'time', 'region'];
    const profiles = !single || !shared.includes(networkSection);
    for (const id of shared) byId('edit-' + id).hidden = Boolean(single && id !== networkSection);
    byId('receiver-preferences').hidden = !preferences || !profiles;
    for (const row of byId('receiver-edit-list').children) {
      row.hidden = Boolean(single && row.dataset.profile !== networkSection);
      if (single && !row.hidden) row.open = true;
    }
    if (single && networkSection !== 'custom') byId('custom-endpoint').hidden = true;
  }
  byId('connections').addEventListener('click', event => {
    const button = event.target.closest('[data-edit-network]');
    if (button) focusNetworkSection(button.dataset.editNetwork);
  });
  byId('to-services').onclick = () => {
    const target = byId('service-' + networkSection) ?? byId('share-title');
    if (target.tagName !== 'BUTTON') target.tabIndex = -1;
    target.focus({preventScroll: true});
    byId('receiver-directory').scrollIntoView({block: 'start'});
  };
  byId('add-service').onclick = () => {
    const target = byId('available-services').querySelector('button');
    if (target) { target.focus({preventScroll: true}); byId('available-title').scrollIntoView({block: 'start'}); }
  };

  function updateDirectory(services, phases, delivery, stale) {
    const active = byId('active-services'), available = byId('available-services');
    let count = 0, inactive = 0;
    for (const id of receiverOrder) {
      const key = receiverKey(id);
      const slot = services.findIndex((s, i) => receiverKey(s) === key && phases[i] && phases[i] !== 'disabled');
      const enabled = slot >= 0;
      const list = enabled ? active : available;
      const broker = enabled ? (slot ? sample.customBroker : sample.publicBroker) : null;
      let row = byId('service-' + key);
      if (!row) {
        row = document.createElement('button');
        row.type = 'button';
        row.id = 'service-' + key;
        row.dataset.editNetwork = key;
        row.className = 'receiver-row';
        row.append(document.createElement('strong'), document.createElement('span'),
          document.createElement('small'), document.createElement('span'));
      }
      const position = enabled ? count : inactive++;
      const next = list.children[position];
      if (row !== next) list.insertBefore(row, next ?? null);
      const [name, state, details, action] = row.children;
      name.textContent = receiverTitle(id);
      const phase = !sample || stale ? 'noData' : enabled ? mqttLabels.get(phases[slot]) ?? 'noData' : 'off';
      state.textContent = t(phase);
      state.dataset.state = phase;
      action.hidden = !enabled;
      details.hidden = !enabled;
      if (!enabled) {
        details.textContent = '';
        action.textContent = '';
        continue;
      }
      ++count;
      const endpoint = id === 1 && base?.brokerHost && token ? base.brokerHost + ':' + base.brokerPort : '';
      const format = broker?.analyzer == null ? '' : broker.analyzer ? 'MeshCore Analyzer' : 'Nodus JSON';
      details.textContent = [id === 1 && sample.customName ? t('custom') : '', endpoint, format,
        delivery(broker, phases[slot], '\n')].filter(Boolean).join(' · ');
      action.textContent = t('editReceiver');
    }
    byId('receiver-count').textContent = sample && !stale ? count + ' / 2' : '— / 2';
    byId('ack-info').hidden = !count;
    byId('add-service').hidden = count === 2;
  }

  function renderConnections(elapsed, statusStale) {
    const activeServices = [sample?.publicBroker?.service ?? 0, sample?.customBroker?.service ?? 1];
    const phases = [sample?.meshcoretel, sample?.custom ?? sample?.mqtt];
    for (const [i, slot] of receivers.entries()) {
      for (const label of document.querySelectorAll('[data-receiver-label="' + slot + '"]')) {
        label.textContent = serviceName(activeServices[i]) ?? t('receiver');
        if (label.closest('#diagnostics')) label.closest('dt').parentElement.hidden = phases[i] === 'disabled';
      }
    }
    const synced = sample?.utcSeconds && sample.ntpPeer && Number(sample.ntpSyncMs) > 0;
    const age = synced ? shortAge(Number(sample.uptimeMs) + elapsed - Number(sample.ntpSyncMs)) : '';
    const local = sample?.utcSeconds ? new Date(Number(sample.utcSeconds) * 1000 + elapsed + (sample.utcOffsetMinutes ?? 0) * 60000) : null;
    showValue('connection-time', local && new Intl.DateTimeFormat(currentLanguage(), { dateStyle: 'medium', timeStyle: 'medium',
      timeZone: 'UTC' }).format(local));
    const calendar = { ntp: 'NTP', owner: t('clockOwner'), retained: t('clockRetained') };
    showValue('clock-source', sample?.utcSeconds ? calendar[sample.calendarSource] : null);
    const now = Number(sample?.uptimeMs) + elapsed;
    function delivery(broker, phase, separator = ' · ') {
      if (!broker || phase === 'disabled') return '';
      const dir = ['RX', 'TX', 'RAW'].filter((_, bit) => broker.directions & (1 << bit)).join(' + ');
      const route = [broker.transport === 'WSS' ? 'WSS' : 'MQTT/' + broker.transport, dir, broker.region];
      const fields = [];
      const ago = ms => t('ago', { age: shortAge(Math.max(0, now - Number(ms))) });
      if (broker.lastPacketAckMs != null) {
        fields.push(t('packetAck') + ' PUBACK ' + (Number(broker.lastPacketAckMs) ? ago(broker.lastPacketAckMs) : '—'));
        if (Number(broker.lastStatusAckMs)) fields.push(t('statusAck') + ' PUBACK ' + ago(broker.lastStatusAckMs));
      } else if (Number(broker.lastAckMs)) fields.push('PUBACK · ' + ago(broker.lastAckMs));
      if (broker.error !== 'none') fields.push(t('lastError') + ' · ' + broker.error + (broker.code ? ' (' + broker.code + ')' : ''));
      if (Number(broker.retryAtMs) > now) fields.push(t('nextTry', { age: shortAge(Number(broker.retryAtMs) - now) }));
      return [route.filter(Boolean).join(' · '), fields.join(' · ')].filter(Boolean).join(separator);
    }
    const wifiDetails = [];
    if (sample?.wifi === 'connected') {
      if (sample.wifiRssi != null) wifiDetails.push(sample.wifiRssi + ' dBm');
      if (!statusStale && sample.wifiIp) wifiDetails.push('IPv4 ' + sample.wifiIp);
    }
    updateDirectory(activeServices, phases, delivery, statusStale);
    const states = {
      wifi: [wifiLabels.get(sample?.wifi), wifiDetails.join(' · ')],
      ntp: [synced ? 'synchronized' : sample?.wifi === 'disabled' ? 'off' : sample ? 'ntpWaiting' : null,
        synced ? sample.ntpPeer + ' · ' + t('syncAge') + ' ' + age : ''],
      meshcoretel: [mqttLabels.get(sample?.meshcoretel), delivery(sample?.publicBroker, sample?.meshcoretel)],
      mqtt: [mqttLabels.get(sample?.custom ?? sample?.mqtt), delivery(sample?.customBroker, sample?.custom)],
    };
    for (const row of document.querySelectorAll('[data-connection]')) {
      const key = row.dataset.connection;
      const [state, detail] = states[key];
      if (key === 'mqtt' || key === 'meshcoretel')
        row.hidden = !row.closest('#overview') || state === 'off' || !state;
      const id = row.querySelector('dd[id]').id;
      stateText(id, state || 'noData');
      const details = row.querySelector('[data-detail]');
      details.textContent = detail;
      if (key === 'wifi' && state === 'connected' && Number.isFinite(sample?.wifiRssi)) {
        const meter = document.createElement('span');
        meter.className = 'wifi-bars';
        meter.setAttribute('aria-hidden', 'true');
        const levels = [-85, -75, -65, -55].filter(edge => sample.wifiRssi >= edge).length;
        meter.style.setProperty('--level', (levels * 25) + '%');
        details.prepend(meter);
      }
      const symbol = ['connected', 'synchronized'].includes(state) ? 'ok' : state === 'retrying' ? 'error'
        : !state || state === 'off' ? 'idle' : 'waiting';
      row.dataset.tone = symbol;
      row.querySelector('.connection-mark path').setAttribute('d', {
        ok: 'M7.5 12l3 3 6-7', error: 'M9 9l6 6m0-6-6 6', idle: 'M8 12h8', waiting: 'M12 6v6l3 2',
      }[symbol]);
    }
  }

  function renderHealth(freshness, wifi, mqtt, sensorWarnings) {
    const problems = [];
    if (statusError || freshness === 'staleStatus') problems.push(['healthUnavailable', statusError || 'staleStatus', 'warn', 'diagnostics']);
    else if (!sample) problems.push(['healthWaiting', 'waitingData', 'idle', 'diagnostics']);
    else {
      if (sample.radio === false) problems.push(['radioNotReady', 'healthRadioDetail', 'error', 'radio']);
      if (freshness === 'staleRadio') problems.push(['healthPartial', 'staleRadio', 'warn', 'diagnostics']);
      if (sample.radio == null || !wifi || !mqtt) problems.push(['healthPartial', 'healthMissing', 'idle', 'diagnostics']);
      if (wifi && !['connected', 'off'].includes(wifi)) problems.push(['healthWifi', wifi, 'warn', 'connections']);
      if (sample.events && wifi === 'connected' && (!sample.utcSeconds || !sample.ntpPeer)) problems.push(['ntpWaiting', 'ntpSource', 'warn', 'connections']);
      for (const state of [mqttLabels.get(sample.meshcoretel), mqttLabels.get(sample.custom ?? sample.mqtt)]) {
        if (state && !['connected', 'off'].includes(state)) problems.push(['healthMqtt', state, 'warn', 'connections']);
      }
      problems.push(...sensorWarnings);
    }
    const ranks = { error: 0, warn: 1, idle: 2 };
    problems.sort((left, right) => ranks[left[2]] - ranks[right[2]]);
    const [title, detail, tone] = problems[0] ?? ['healthOk', 'healthClear', 'ok'];
    byId('overview-health').dataset.tone = tone;
    setText('health-title', title);
    byId('overview-health').classList.toggle('no-reply', title === 'healthUnavailable');
    setText('health-detail', detail);
    const more = byId('health-extra');
    setValue('health-count', problems.length > 1 ? '+' + (problems.length - 1) : '');
    const content = problems.map(([issue, reason, , page]) => {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.href = '#' + page;
      link.textContent = t(issue) + ' · ' + t(reason);
      item.append(link);
      return item;
    });
    const list = more.querySelector('ul');
    if (list.textContent !== content.map(item => item.textContent).join('')) list.replaceChildren(...content);
  }

  function showHeap(id, value) {
    byId(id).dataset.state = value == null ? 'noData' : 'measured';
    if (value == null) {
      setText(id, 'noData');
    } else {
      const size = new Intl.NumberFormat(currentLanguage(), { maximumFractionDigits: 1 }).format(Number(value) / 1024);
      setText(id, 'memoryKiB', { size });
    }
  }

  function renderDetails() {
    const version = (sample?.version ?? '').split('+mc.');
    showValue('status-version', version[1] ? 'Nodus ' + version[0] + ' · MeshCore ' + version[1] : version[0]);
    showValue('update-version', version[0]);
    showValue('update-base', version[1]);
    showValue('diag-sha', sample?.sha);
    showValue('status-pubkey', sample?.publicKey);
    byId('copy-public-key').disabled = !sample?.publicKey;
    const network = sample?.wifiProfile;
    const networks = [base?.ssid, base?.profiles?.ssid2, base?.profiles?.ssid3];
    showValue('active-wifi', sample?.wifi === 'connected' && network > 0 ? networks[network - 1] || String(network) : null);
    showValue('update-sha', sample?.sha);
    showHeap('diag-largest', sample?.heapLargestBlock);
    showValue('diag-rx-code', sample?.lastRxDriverCode == null ? null : (sample.lastRxDriverCode === -7 ? t('crcMismatch') + ' (−7)' : 'RadioLib ' + sample.lastRxDriverCode) + ' · ' + shortAge(Number(sample.uptimeMs) - Number(sample.lastRxErrorMs)));
    const fem = { 1: 'GC1109', 2: 'KCT8103L' }[sample?.frontEnd];
    showValue('radio-model', sample?.model);
    showValue('radio-fem', fem || t('unknown'));
    const savedFem = base?.operation?.frontEnd;
    const matchesFem = Boolean(fem && (!savedFem || sample.frontEnd === savedFem));
    field('txAllowed').disabled = !field('txAllowed').checked && !matchesFem;
    if (savedFem && fem && !matchesFem) showValue('radio-fem', fem + ' · ' + t('femMismatch'));
    const noiseBounds = sample?.noiseWarn == null || sample.noiseHot == null ? t('unclassified') :
      '≤ ' + sample.noiseWarn + ' / ≤ ' + sample.noiseHot + ' dBm';
    const temperature = sample?.temperatureWarn == null || sample.temperatureHot == null ? t('unclassified')
      : '< ' + sample.temperatureWarn + ' / < ' + sample.temperatureHot + ' °C';
    byId('sensor-profile').textContent = [fem, sample?.bandwidthKhz != null && 'BW ' + sample.bandwidthKhz + ' kHz',
      sample?.boostedGain != null && t(sample.boostedGain ? 'gainBoosted' : 'gainNormal'), t('radioNoise') + ' · ' + noiseBounds,
      t('temperature') + ' · ' + temperature].filter(Boolean).join(' · ');
    const profile = sample?.frequencyMhz;
    showValue('radio-profile', profile == null ? null : Number(profile.toFixed(3)) + ' MHz · ' + sample.bandwidthKhz + ' kHz · SF ' + sample.sf + ' · 4/' + sample.cr);
    showValue('radio-power', sample?.powerDbm == null ? null : sample.powerDbm + ' dBm');
    booleanText('radio-gain', sample?.boostedGain, 'gainBoosted', 'gainNormal');
    for (const key of ['rxCrcErrors', 'rxRejected', 'txErrors', 'observerDrops', 'handoffDrops', 'historyEvicted', 'customDiscarded',
      'publicDiscarded', 'customUnknown', 'publicUnknown', 'publicAcks']) knownCounter('diag-' + key, sample?.[key]);
    knownCounter('diag-rxInternal', sample?.rxCrcErrors != null && sample?.rxErrors != null ? String(BigInt(sample.rxErrors) - BigInt(sample.rxCrcErrors)) : null);
    booleanText('radio-live', sample?.radio, 'radioReady', 'radioNotReady');
    booleanText('radio-tx', sample?.txArmed, 'txArmed', 'txOff');
    booleanText('radio-fwd', sample?.repeater, 'enabledFwd', 'off');
    knownCounter('radio-rx', sample?.rx);
    knownCounter('radio-count-tx', sample?.tx);
    const total = statusError ? 0 : Number(sample?.otaTotal);
    byId('ota-progress-row').hidden = !(total > 0);
    if (total > 0) {
      const written = Math.min(total, Number(sample.otaWritten));
      byId('ota-progress').value = written / total;
      const percent = Math.floor(100 * written / total);
      byId('ota-percent').textContent = new Intl.NumberFormat(currentLanguage(), { style: 'percent' }).format(percent / 100);
    }
    const panel = sample?.oledState ?? 'unknown';
    byId('diag-oled-row').hidden = !sample || panel === 'not-detected';
    if (sample && panel !== 'not-detected') stateText('diag-oled', {
      on: 'oledPresent', off: 'oledSleeping', fault: 'oledFailure', unknown: 'noData'
    }[panel]);
    for (const [id, key, unit] of [['radio-air-tx', 'txAirMs', 'second'], ['radio-air-rx', 'rxAirMs', 'second'],
      ['radio-budget', 'txBudgetMs', 'second'], ['radio-budget-window', 'txWindowMs', 'minute']]) {
      const ms = sample?.[key];
      showValue(id, ms == null ? null : new Intl.NumberFormat(currentLanguage(), {
        style: 'unit', unit, maximumFractionDigits: 3
      }).format(Number(ms) / (unit === 'minute' ? 60000 : 1000)));
    }
    const noise = sample?.noiseDbm == null ? null : sample.noiseDbm + ' dBm';
    showValue('radio-noise', noise);
    showValue('noise-value', noise);
    showValue('chip-temp', sample?.chipTempC == null ? null : sample.chipTempC + ' °C');
    showHeap('status-psram', Number(sample?.psramTotalBytes) > 0 ? sample.psramFreeBytes : null);
  }

  function renderStatus() {
    observeName(sample?.nodeName);
  const name = sample?.nodeName ?? (shown?.bootId === sample?.bootId ? shown?.nodeName : null);
    setNodeName(name || (sample?.publicKey && sample.publicKey.slice(0, 8)));
    showValue('status-name', name);
    renderDetails();
    showValue('status-boot-id', sample?.bootId);
    const code = sample?.resetReason;
    const cause = ['rstOther', 'rstPower', 'rstExternal', 'rstSoftware', 'rstPanic', 'INT WDT', 'TASK WDT', 'WDT', 'rstWake', 'rstBrownout', 'SDIO'][code];
    // ESP32-S3 raw ROM values and esp_reset_reason_t use different number spaces.
    const rom = sample?.romResetReason;
    const raw = {1: 'rstPower', 3: 'rstSoftware', 5: 'rstWake', 7: 'MWDT0 Core', 8: 'MWDT1 Core', 9: 'RTC WDT Core',
      10: 'INTRUSION_RESET', 11: 'MWDT0 CPU', 12: 'SW CPU', 13: 'RTC WDT CPU', 15: 'rstBrownout',
      16: 'RTC WDT System', 17: 'MWDT1 CPU', 18: 'Super WDT', 19: 'RTC_CLK_GLITCH', 20: 'eFuse CRC',
      21: 'USB UART', 22: 'USB JTAG', 23: 'POWER_GLITCH'}[rom];
    const label = key => key.startsWith('rst') ? t(key) : key;
    const causes = [];
    if (code != null) causes.push((code === 0 && raw ? 'IDF' : label(cause || 'rstOther')) + ' (' + code + ')');
    if (Number.isInteger(rom)) causes.push(label(raw || 'rstOther') + ' · ROM 0x' + rom.toString(16).toUpperCase());
    showValue('status-reset-reason', causes.join(' · ') || null);
    booleanText('status-radio', sample?.radio, 'radioReady', 'radioNotReady');
    booleanText('status-role', sample?.radio === true ? sample.repeater : null, 'roleRepeater', 'roleObserver');
    booleanText('status-tx-armed', sample?.txArmed, 'txArmed', 'txOff');
    knownCounter('status-rx', sample?.rx);
    knownCounter('status-tx', sample?.tx);

    showValue('status-uptime', sample?.uptimeMs == null ? null : duration(sample.uptimeMs));
    knownCounter('status-queue', sample?.radioQueueDepth);
    showHeap('status-heap-free', sample?.heapFreeBytes);
    showHeap('status-heap-min', sample?.heapMinFreeBytes);
    setText('status-errors', statusError || (sample ? 'noApiError' : 'noData'));
    const wifi = wifiLabels.get(sample?.wifi);
    const mqtt = mqttLabels.get(sample?.mqtt);

    clearTimeout(ageTimer);
    const now = performance.now();
    const elapsed = receivedAt === null ? null : now - receivedAt;
    const statusStale = elapsed !== null && (Boolean(statusError) || elapsed >= staleMs);
    renderConnections(elapsed ?? 0, statusStale);
    const age = radioAge(sample);
    let freshness = 'waitingData';
    if (statusError === 'apiUnsupported') freshness = 'apiUnsupported';
    else if (statusStale) freshness = 'staleStatus';
    else if (age != null && age >= 0n) freshness = age > 2000n ? 'staleRadio' : 'radioFresh';
    else if (sample) freshness = 'noData';
    const sensorWarnings = [];
    for (const [id, stamp, limit] of [['noise', sample?.radioSampleMs, 3 * pollMs], ['temperature', sample?.chipTempSampleMs, 30000]]) {
      const measured = id === 'noise' ? sample?.noiseDbm : sample?.chipTempC;
      const missing = measured == null || stamp == null || elapsed == null || statusStale ||
        Number(stamp) > Number(sample?.uptimeMs) || Number(sample?.uptimeMs) + elapsed - Number(stamp) > limit;
      byId(id + '-plot').classList.toggle('sensor-stale', missing);
      if (!missing) {
        const level = sensorLevel(id, measured, sample[id + 'Warn'], sample[id + 'Hot']);
        if (level === 'warn' || level === 'high') sensorWarnings.push([
          id === 'noise' ? 'radioNoise' : 'temperature', level === 'high' ? 'aboveHot' : 'aboveWarn',
          level === 'high' ? 'error' : 'warn', 'overview',
        ]);
      }
    }
    renderHealth(freshness, wifi, mqtt, sensorWarnings);
    renderPulse(now, freshness);
    stateText('status-freshness', freshness);
    const seen = byId('status-seen');
    if (seen) {
      if (elapsed == null) setText('status-seen', 'noData');
      else setText('status-seen', 'freshnessAge', { seconds: Math.floor(elapsed / 1000) });
    }
    if (elapsed !== null && !document.hidden && elapsed < staleMs) ageTimer = setTimeout(renderStatus, Math.min(1000, staleMs - elapsed + 1));
    const connectivity = byId('settings-connectivity');
    if (connectivity) {
      if (!sample || statusError || elapsed >= staleMs) setText('settings-connectivity', statusError || 'noData');
      else setValue('settings-connectivity', [
        'Wi-Fi · ' + t(wifi ?? 'noData'),
        ...[sample.publicBroker, sample.customBroker].flatMap((broker, index) => (index ? sample.custom ?? sample.mqtt : sample.meshcoretel) === 'disabled' ? [] :
          (serviceName(broker?.service ?? index) ?? t('receiver')) + ' · ' +
          t(mqttLabels.get(index ? sample.custom ?? sample.mqtt : sample.meshcoretel) ?? 'noData')),
      ].join('   /   '));
    }
  }

  function editorValues() {
    const values = Object.fromEntries(publicFields.map(name => [name, name === 'repeater' ? field(name).checked
      : name === 'brokerPort' ? field(name).valueAsNumber || 0 : field(name).value]));
    if (base?.operation) values.operation = Object.fromEntries(operationFields.map(name => {
      const control = field(name);
      const value = name === 'customMeshFormat'
        ? field('customJwt').value === '1' && base.destinations?.customJwt ? base.operation.customMeshFormat : control.value === '1' :
        control.type === 'checkbox' ? control.checked : name === 'ntpServer' ? control.value : Number(control.value);
      return [name, value];
    }));
    if (base?.profiles) values.profiles = Object.fromEntries(profileFields.map(name => {
      const control = field(name);
      return [name, control.type === 'checkbox' ? control.checked : control.type === 'number' ? control.valueAsNumber : control.value];
    }));
    if (base?.destinations) {
      values.destinations = Object.fromEntries(destinationFields.map(name => {
        const input = field(name);
        return [name, input.tagName === 'SELECT' ? Number(input.value) : input.value];
      }));
      if (Object.hasOwn(base.destinations, 'customName')) values.destinations.customName = field('customName').value.trim();
      if (preferences) values.destinations.preferences = structuredClone(preferences);
      if (typeof base.destinations.customJwt === 'boolean') {
        values.destinations.customJwt = field('customJwt').value === '1';
        values.destinations.customAudience = field('customAudience').value;
      }
    }
    return values;
  }

  function setServiceOptions(slot, config, selected) {
    const select = field(slot + 'Service');
    select.replaceChildren();
    function add(parent, id, label) {
      if (id === 1 || config.brokerPresets.some(p => p.id === id)) parent.append(new Option(label ?? serviceName(id), String(id)));
    }
    function group(name, pairs) {
      const group = document.createElement('optgroup');
      group.label = name;
      for (const [id, label] of pairs) add(group, id, label);
      if (group.children.length) select.append(group);
    }
    group('Let’sMesh', [[2, 'EU'], [3, 'US']]);
    add(select, 4);
    group('MeshCore Canada / Beacon', [[5, t('mainEndpoint')], [6, t('backupEndpoint')]]);
    for (const id of [0, 7, 8, 1]) add(select, id, id === 1 ? t('custom') : undefined);
    select.value = String(selected);
  }

  function analyzerSelected() {
    return field('customMeshFormat').value === '1' || field('customJwt').value === '1';
  }
  function showDestinations() {
    if (!base) return;
    const multi = Boolean(base.destinations);
    for (const node of form.querySelectorAll('.destination-fields')) node.hidden = !multi;
    const transport = Number(field('customTransport').value);
    byId('custom-path').hidden = !multi || transport !== 2;
    byId('legacy-events').hidden = multi;
    let hasCustom = false;
    for (const [i, slot] of receivers.entries()) {
      const id = multi ? Number(field(slot + 'Service').value) : i;
      const preset = base.brokerPresets?.find(entry => entry.id === id);
      const custom = id === 1;
      hasCustom ||= custom;
      const plain = id === 0 || (custom && transport === 1);
      const proto = plain ? 'mqtt' : custom && transport === 0 ? 'mqtts' : 'wss';
      byId(slot + '-title').textContent = serviceName(id) ?? t('service');
      const host = custom ? field('brokerHost').value : preset?.host ?? (id === 0 ? 'mqtt.meshcoretel.ru' : '');
      const port = custom ? field('brokerPort').value : id === 0 ? '1883' : '443';
      const path = proto === 'wss' ? custom ? field('customPath').value : preset?.path : '';
      byId(slot + '-endpoint').textContent = [serviceName(id), host && proto + '://' + host + (port ? ':' + port : '') + (path || ''),
        !custom && !plain && t('identityAuth')].filter(Boolean).join(' · ');
      byId(slot + '-plain').hidden = !plain;
      field(slot + 'Region').placeholder = field('region').value;
      if (!multi) continue;
      const events = field(slot + 'Events'), allowed = preset?.events ?? 7;
      for (const option of events.options) option.disabled = (Number(option.value) & allowed) !== Number(option.value);
      if (events.selectedOptions[0]?.disabled) events.value = String((Number(events.value) & allowed) || (allowed & -allowed));
    }
    byId('receiver-preferences').hidden = !preferences;
    for (const group of form.querySelectorAll('[data-destination]')) group.hidden = !base.operation || Boolean(preferences);
    byId('custom-endpoint').hidden = preferences && base.revision !== '0'
      ? !networkSection && !byId('receiver-edit-list').querySelector('[data-profile="custom"][open]') : !hasCustom && !preferences;
    byId('custom-name').hidden = !Object.hasOwn(base.destinations ?? {}, 'customName');
    for (const input of byId('receiver-edit-list').querySelectorAll('input[maxlength]')) input.placeholder = field('region').value;
    displayNetworkSection();
    const supportsJwt = typeof base.destinations?.customJwt === 'boolean';
    const jwt = supportsJwt && field('customJwt').value === '1';
    byId('custom-auth-choice').hidden = !supportsJwt;
    byId('custom-audience').hidden = !jwt;
    byId('static-login').hidden = jwt && !base.brokerAuthConfigured;
    field('customMeshFormat').disabled = jwt;
    const needsDirection = analyzerSelected() && preferences?.custom.events === 4;
    setText('format-help', needsDirection ? 'selectDirection' : analyzerSelected() ? 'analyzerHelp' : 'nativeHelp');
    setText('transport-help', transport === 1 ? 'plainMqtt' : 'secureHelp');
    byId('transport-help').dataset.tone = transport === 1 ? 'warn' : '';
    setText('login-help', jwt ? 'jwtHelp' : 'loginHelp');
    byId('custom-ca').hidden = !Object.hasOwn(base, 'mqttCaFingerprint') || transport === 1;
    byId('ca-fingerprint').textContent = base.mqttCaFingerprint ? 'SHA-256 · ' + base.mqttCaFingerprint : '—';
  }

  const wifiName = n => n === 1 ? 'ssid' : 'ssid' + n;
  const wifiPassword = n => n === 1 ? 'wifiPassphrase' : 'pass' + n;
  function swapWifi(a, b) {
    for (const key of [wifiName, wifiPassword]) {
      const first = field(key(a)), second = field(key(b));
      [first.value, second.value] = [second.value, first.value];
    }
    updateSecretControls();
  }
  for (const button of form.querySelectorAll('[data-wifi-up]')) button.onclick = () => {
    const n = Number(button.dataset.wifiUp);
    if (field(wifiName(n)).value) swapWifi(n, n - 1);
  };
  for (const button of form.querySelectorAll('[data-wifi-remove]')) button.onclick = () => {
    const n = Number(button.dataset.wifiRemove);
    field(wifiName(n)).value = field(wifiPassword(n)).value = '';
    if (n === 2) swapWifi(2, 3);
    updateSecretControls();
  };

  function clearSecrets() {
    for (const name of ['wifiPassphrase', 'pass2', 'pass3', 'brokerUser', 'brokerPassword']) field(name).value = '';
    field('brokerMode').value = 'keep';
    updateSecretControls();
  }

  function updateSecretControls() {
    const mode = field('brokerMode');
    const replacement = mode.value === 'replace';
    byId('broker-auth').hidden = !replacement;
    if (!replacement) {
      field('brokerUser').value = '';
      field('brokerPassword').value = '';
    }
    setText('wifi-secret-hint', base && [base.wifiSecretConfigured ? base.ssid : '', base.profiles?.ssid2, base.profiles?.ssid3].filter(Boolean).includes(field('ssid').value) ? 'wifiKeeps' : 'wifiNeedsSecret');
    const port = field('brokerPort').valueAsNumber || 0;
    const changeNeedsAction = base && mode.value === 'keep' && !sameBrokerEndpoint(base, field('brokerHost').value, port,
      base.operation ? Number(field('customTransport').value) : undefined, field('customPath').value);
    stateText('broker-mode-hint', changeNeedsAction ? 'brokerEndpointChanged' : '');
    if (!changeNeedsAction) mode.removeAttribute('aria-invalid');
    for (const { hint, controls } of fieldHints) {
      const invalid = controls.some(control => control.getAttribute('aria-invalid') === 'true');
      hint.classList.toggle('is-invalid', invalid);
      if (hint.hasAttribute('data-error-only')) hint.hidden = !invalid;
    }
  }

  function renderSettings() {
    stateText('settings-state', settingsState);
    for (const button of document.querySelectorAll('[data-open-access]')) {
      button.hidden = settingsState === 'editing';
      button.textContent = t(sample?.accessMode === 'setup' ? 'setupOwner' : 'editAccess');
    }
    updateCatalogAccess(sample, savedRadio);
    const mode = sample?.accessMode;
    const label = { setup: 'accessSetup', password: 'accessPassword', open: 'accessOpen' }[mode] ?? 'accessFault';
    setText('web-access-state', label);
    setText('login-mode', label);
    byId('login-row').hidden = !['password', 'open'].includes(mode);
    byId('login-label').hidden = mode !== 'password';
    byId('web-logout').hidden = !token;
    byId('web-password-form').hidden = mode !== 'setup' && settingsState !== 'editing';
    byId('node-language-choice').hidden = mode !== 'setup';
    byId('region-policy').hidden = settingsState !== 'editing';
    byId('web-open-mode').hidden = mode === 'open';
    byId('diagnostic-download').disabled = !sample;
    showProposal();
    byId('ad-controls').disabled = userBusy || !token || settingsState !== 'editing';
    byId('ad-send').disabled = !sample?.txArmed;
    byId('native-radio-fields').disabled = userBusy || !savedRadio || settingsState !== 'editing';
    byId('terminal-fields').disabled = userBusy || !sample;
    for (const control of document.querySelectorAll('#updates button, #ota-version')) {
      control.disabled = userBusy || Boolean(otaWatch && !['ota-status', 'ota-cancel'].includes(control.id)) ||
        (['ota-install','ota-rollback'].includes(control.id) && Boolean(blocked())) ||
        (control.id === 'ota-install' && (!selectedVersion() || !newerRelease(sample.version, selectedVersion())));
    }
    byId('restart-board').disabled = userBusy || !sample || Boolean(restartBoot);
    const authenticated = Boolean(token && settingsState === 'editing');
  byId('save-node-name').disabled = userBusy || !authenticated;
    const headerState = mode === 'setup' ? 'accessUnconfigured' : mode === 'open' ? 'accessNoPassword' :
      authenticated ? 'accessOwner' : mode === 'password' ? 'accessViewer' : 'noData';
    setText('header-access-state', headerState);
    const action = mode === 'open' || mode === 'setup' ? 'setupOwner' : authenticated ? 'endSession' : 'startSession';
    setText('header-access-action', action);
    byId('header-access').disabled = userBusy || !sample || mode === 'unavailable';
    const hasPanel = ['on', 'off'].includes(sample?.oledState);
    const panel = byId('oled-settings');
    panel.hidden = panel.disabled = !hasPanel;
    byId('threshold-restore').hidden = !base?.thresholdDefaults;
    const kct = byId('threshold-kct'), gc = byId('threshold-gc');
    kct.hidden = kct.disabled = sample?.frontEnd !== 2;
    gc.hidden = gc.disabled = sample?.frontEnd !== 1;
    byId('regions-reload').hidden = false;
    byId('location-reload').hidden = !token;
    for (const button of document.querySelectorAll('#mesh-map button, #location-form button')) button.disabled = userBusy || settingsState !== 'editing';
    const revision = shown?.revision ?? sample?.savedRevision;
    const applied = shown?.applyState === 'applied' ? shown.revision : sample?.appliedRevision;
    showValue('saved-revision', revision);
    showValue('applied-revision', applied);
    const apply = shown?.applyState ?? (revision == null ? null : revision === '0' ? 'unconfigured' : revision === applied ? 'applied' : 'pending');
    stateText('apply-state', apply ? applyLabels[apply] : 'noData');
    stateText('verification', verification);
    form.hidden = !base;
    byId('fields').disabled = settingsState !== 'editing' || userBusy || verification === 'wifiTesting';
    byId('save').disabled = byId('validate').disabled = byId('fields').disabled;
    for (const button of document.querySelectorAll('#load, #web-login, #web-password-form button, #web-logout')) {
      button.disabled = userBusy;
    }
    byId('reload').hidden = !base || !token;
    byId('reload').disabled = userBusy;
    byId('retry-check').hidden = !token || !transaction
      || !['uncertain', 'receiptUnknown', 'receiptCheckUnavailable'].includes(verification);
    byId('retry-check').disabled = userBusy;
    byId('verification-panel').hidden = !verification;
    byId('receipt-tools').hidden = !base && !transaction;
    const receiptInput = byId('receipt-code');
    if (receiptInput && transaction !== displayedTransaction) {
      receiptInput.value = transaction ? receiptCode(transaction) : '';
      displayedTransaction = transaction;
    }
    updateSecretControls();
    renderStatus();
  }

  function feedback(label, target = 'settings-feedback') {
    byId(target).dataset.tone = label && !['fieldsValid', 'saved'].includes(label) ? 'warn' : '';
    stateText(target, label);
  }

  function accessFeedback(label) {
    feedback(label, 'access-feedback');
  }

  function clearInvalidFields() {
    for (const control of form.querySelectorAll('[aria-invalid]')) control.removeAttribute('aria-invalid');
  }

  function acceptSettings(config, rebase) {
  if (!rebase && !base) lastNodeName = undefined;
  observeName(config.nodeName);
    const values = rebase && base ? rebaseDraft(base, editorValues(), config) : config;
    for (const name of publicFields) {
      if (name === 'repeater') field(name).checked = values[name];
      else field(name).value = name === 'brokerPort' && values[name] === 0 ? '' : values[name];
    }
    for (const group of form.querySelectorAll('.operation-fields')) group.hidden = !config.operation;
    for (const group of form.querySelectorAll('.profile-fields')) group.hidden = !config.profiles;
    if (values.profiles) for (const name of profileFields) {
      const control = field(name);
      if (control.type === 'checkbox') control.checked = values.profiles[name];
      else control.value = values.profiles[name];
    }
    if (values.operation) for (const name of operationFields) {
      const control = field(name);
      if (control.type === 'checkbox') control.checked = values.operation[name];
      else if (name === 'customMeshFormat') control.value = values.operation[name] || values.destinations?.customJwt ? '1' : '0';
      else control.value = values.operation[name];
    }
    clearInvalidFields();
    if (values.destinations) {
      for (const slot of receivers) setServiceOptions(slot, config, values.destinations[slot + 'Service']);
      for (const name of destinationFields) field(name).value = String(values.destinations[name]);
    }
    preferences = values.destinations?.preferences ? structuredClone(values.destinations.preferences) : null;
    field('customName').value = values.destinations?.customName ?? '';
    field('customJwt').value = values.destinations?.customJwt ? '1' : '0';
    field('customAudience').value = values.destinations?.customAudience ?? '';
    shown = base = config;
    renderReceiverEditors();
    showDestinations();
    settingsState = 'editing';
    followApply = config.applyState === 'pending';
    clearSecrets();
  }

  function disconnect(reason) {
    networkSection = requestedSection = '';
    settingsState = reason;
    clearTerminal();
    clearCard();
    meshData = null;
    byId('mesh-map').hidden = byId('location-form').hidden = true;
    followApply = false;
    clearSecrets();
  }

  function handleError(error, context, report = context === 'read' ? accessFeedback : feedback) {
    const label = messageFor(error);
    if (error.status === 401) {
      token = '';
      disconnect('sessionExpired');
    } else if (error.code === 'stale') disconnect('readOnly');
    else if (error.code === 'unavailable') disconnect('recoveryRequired');
    else if (context === 'save' || (context === 'read' && settingsState !== 'locked')) disconnect('readOnly');
    report(label);
  }

  async function confirmFromRead(config) {
    if (!transaction) return false;
    if (config.bootId === transaction.bootId && config.wifiChangeId === transaction.writeId && config.revision === transaction.expectedRevision) {
      verification = config.wifiChangeState === 'testing' ? 'wifiTesting' : 'wifiRestored';
      return false;
    }
    const saved = await confirmsSavedSettings(transaction, config);
    const applied = config.applyState === 'applied';
    verification = saved ? (applied ? 'receiptConfirmed' : 'applyPending') : 'receiptUnknown';
    return saved;
  }

  async function acceptSave(config) {
    if (!await confirmFromRead(config)) return false;
    acceptSettings(config, true);
    feedback('saved');
    return true;
  }

  async function checkSaveConflict() {
    let config;
    try {
      config = await api.settings(token);
    } catch (error) {
      verification = 'receiptCheckUnavailable';
      handleError(error, 'read', feedback);
      return;
    }
    if (await acceptSave(config)) return;
    transaction = null;
    verification = '';
    disconnect('readOnly');
    feedback('conflict');
  }

  async function readSettings(rebase = true) {
    try {
      const config = await api.settings(token);
      await confirmFromRead(config);
      acceptSettings(config, rebase);
      feedback('');
      accessFeedback('');
    } catch (error) {
      handleError(error, 'read');
    }
  }

  async function refreshStatus() {
    try {
      const requestedToken = token;
      const latest = await api.status(statusTimeoutMs, requestedToken);
      if (requestedToken && token === requestedToken && latest.ownerSession === false) {
        endEditing();
        accessFeedback('sessionExpired');
      }
      if (restartBoot && latest.bootId && latest.bootId !== restartBoot) {
        restartBoot = '';
        stateText('restart-result', 'restartConfirmed');
      } else if (restartBoot && latest.bootId === restartBoot && performance.now() - restartSentAt >= 45000) {
        restartBoot = '';
        stateText('restart-result', 'sameBootAfterRestart');
      }
      if (shown && latest.bootId !== shown.bootId) shown = null;
      if (base && latest.bootId !== base.bootId && token) {
        token = '';
        disconnect('sessionExpired');
        accessFeedback('sessionExpired');
      }
      const now = performance.now();
      recordPulse(latest);
      sample = latest;
      updateCatalogAccess(sample, savedRadio);
      receivedAt = now;
      statusError = '';
      if (token && settingsState !== 'recoveryRequired' && (['uncertain', 'wifiTesting'].includes(verification) || followApply)
        && !document.hidden && !userBusy) {
        const config = await api.settings(token).catch(error => {
          if (!['busy', 'timeout', 'network'].includes(error.code)) handleError(error, 'read');
          return null;
        });
        if (config) {
          const wasUncertain = ['uncertain', 'wifiTesting'].includes(verification);
          const saved = await confirmFromRead(config);
          if (verification === 'wifiRestored') {
            settingsState = 'editing';
            followApply = false;
            feedback('wifiRestored');
          } else if (wasUncertain && saved) {
            acceptSettings(config, false);
            feedback('saved');
          } else if (!base || config.revision !== base.revision || config.bootId !== base.bootId) {
            shown = config;
            disconnect('readOnly');
            accessFeedback('conflict');
          } else {
            shown = config;
            followApply = config.applyState === 'pending';
          }
          if (wasUncertain && verification !== 'uncertain' && settingsState === 'readOnly') {
            feedback('');
            accessFeedback('');
          }
        }
      }
    } catch (error) {
      statusError = messageFor(error);
    }
    await trackOta();
    renderSettings();
  }

  function schedule() {
    clearTimeout(pollTimer);
    if (!document.hidden && !userBusy) {
      const checking = otaWatch?.action === 'check' && !otaWatch.paused && !otaWatch.misses;
      pollTimer = setTimeout(poll, checking ? 2500 : pollMs);
    }
  }

  async function poll() {
    if (document.hidden || userBusy || job) return;
    job = refreshStatus();
    try { await job; }
    finally { job = null; schedule(); }
  }

  async function runUser(action, restoreFocus) {
    if (userBusy) return;
    userBusy = true;
    clearTimeout(pollTimer);
    renderSettings();
    try {
      if (job) await job;
      await action();
      while (meshReadPending && meshPath) {
        meshReadPending = false;
        await readPageMesh(meshPath);
      }
    } finally {
      userBusy = false;
      renderSettings();
      if (requestedSection && token && settingsState === 'editing' && !byId('connections').hidden) {
        const requested = requestedSection;
        requestedSection = '';
        focusNetworkSection(requested);
      }
      if (restartAfterLogin && token && settingsState === 'editing') {
        const same = sample?.bootId === restartAfterLogin;
        restartAfterLogin = '';
        dialog.close();
        if (same) queueMicrotask(() => byId('restart-board').click());
      }
      if (restoreFocus && !restoreFocus.disabled && document.activeElement === document.body) {
        restoreFocus.focus({ preventScroll: true });
      }
      if (restoreFocus && !restoreFocus.id.startsWith('ota-') && document.activeElement === restoreFocus) {
        const bounds = restoreFocus.getBoundingClientRect();
        if (bounds.top < 8 || bounds.bottom > window.innerHeight - 8) restoreFocus.scrollIntoView({ block: 'nearest' });
      }
      schedule();
    }
  }

  byId('access').addEventListener('submit', event => {
    event.preventDefault();
    if (userBusy) return;
    const usb = event.submitter?.id === 'load' || (event.submitter == null && byId('usb-access').open);
    const input = byId(usb ? 'token' : 'web-password');
    if (usb && !/^[0-9a-f]{64}$/i.test(input.value)) {
      accessFeedback('invalidToken');
      input.focus();
      return;
    }
    const entered = input.value;
    input.value = '';
    if (location.protocol !== 'https:') { accessFeedback('originError'); return; }
    void runUser(async () => {
      try {
        if (!usb && sample?.accessMode === 'password' && entered) stateText('access-feedback', 'passwordWorking');
        token = usb ? entered : (await api.access('', { action: 'login', password: sample?.accessMode === 'open' ? '' : entered })).token;
      } catch (error) {
        accessFeedback(error.status === 401 ? 'loginFailed' : error.status === 429 ? 'loginWait' : messageFor(error));
        return;
      }
      await readSettings();
      if (settingsState === 'editing') {
        dialog.close();
        reconcile = true;
        if (accessReturnPage === '#settings-page') { showProtection(); accessReturnPage = ''; }
        else if (accessReturnPage) { location.hash = accessReturnPage; accessReturnPage = ''; }
        if (meshPath) await readPageMesh(meshPath);
      }
    });
  });

  function endEditing() {
    token = '';
    base = shown = null;
    byId('web-password-new').value = byId('web-password-repeat').value = '';
    disconnect('locked');
  }
  async function changeAccess(payload) {
    const saveLanguage = sample?.accessMode === 'setup' && byId('save-node-language').checked;
    if (payload.action === 'set') stateText('web-policy-feedback', 'passwordWorking');
    try {
      const result = await api.access(token, payload);
      if (sample) sample.accessMode = result.mode;
      if (payload.action === 'logout') { endEditing(); stateText('web-policy-feedback', ''); return; }
      token = result.token;
      await readSettings();
      if (meshPath) await readPageMesh(meshPath);
      let feedbackKey = 'passwordUpdated';
      if (saveLanguage) {
        try {
          await api.access(token, { action: 'language', language: currentLanguage() });
          if (sample) sample.nodeLanguage = currentLanguage();
        } catch { feedbackKey = 'languageSaveFailed'; }
      }
      stateText('web-policy-feedback', feedbackKey);
      if (accessReturnPage && settingsState === 'editing' && feedbackKey === 'passwordUpdated') {
        location.hash = accessReturnPage;
        accessReturnPage = '';
      }
    } catch (error) {
      if (error.status == null || error.status >= 500 || error.status === 200) {
        endEditing();
        stateText('web-policy-feedback', 'accessResultUnknown');
        await refreshStatus();
      } else {
        if (error.status === 401 || payload.action === 'logout') endEditing();
        stateText('web-policy-feedback', messageFor(error));
      }
    }
  }
  byId('web-password-form').onsubmit = event => {
    event.preventDefault();
    if (userBusy) return;
    const field = byId('web-password-new'), confirm = byId('web-password-repeat');
    const size = new TextEncoder().encode(field.value).length;
    if (!size || size > 128 || field.value !== confirm.value) { stateText('web-policy-feedback', 'passwordMismatch'); return; }
    const password = field.value;
    field.value = confirm.value = '';
    void runUser(() => changeAccess({ action: 'set', password }));
  };
  byId('web-open-mode').onclick = () => {
    if (window.confirm(t('confirmOpen'))) void runUser(() => changeAccess({ action: 'disable', confirm: true }));
  };
  byId('web-logout').onclick = () => { void runUser(() => changeAccess({ action: 'logout' })); };
  byId('copy-public-key').onclick = async () => {
    if (!sample?.publicKey) return;
    try { await navigator.clipboard.writeText(sample.publicKey); }
    catch {
      const range = document.createRange();
      range.selectNodeContents(byId('status-pubkey'));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
  };
  byId('diagnostic-download').onclick = () => {
    if (!sample) return;
    const fields = ['version', 'sha', 'model', 'frontEnd', 'oledState', 'calendarSource', 'uptimeMs', 'resetReason', 'romResetReason', 'lastCrash', 'firstOledFrameMs',
      'heapFreeBytes', 'heapMinFreeBytes', 'heapLargestBlock', 'radio', 'txArmed', 'repeater', 'rx', 'tx', 'rxErrors', 'txErrors',
      'rxCrcErrors', 'rxRejected', 'lastRxDriverCode', 'frequencyMhz', 'bandwidthKhz', 'sf', 'cr', 'noiseDbm', 'chipTempC', 'wifi', 'ntpSyncMs',
      'mqtt', 'meshcoretel', 'custom', 'publicAcks', 'publicDiscarded', 'queueDrops', 'savedRevision', 'appliedRevision'];
    const report = { schema: 1, savedAt: new Date().toISOString(), sampleAgeMs: Math.round(performance.now() - receivedAt),
      ...Object.fromEntries(fields.map(key => [key, sample[key] ?? null])) };
    for (const key of ['publicBroker', 'customBroker']) {
      const broker = sample[key];
      if (broker) report[key] = Object.fromEntries(['transport', 'stage', 'lastFailureStage', 'error', 'code', 'lastFailureMs', 'lastAckMs'].map(field => [field, broker[field] ?? null]));
    }
    const blob = new Blob([JSON.stringify(report, null, 2) + '\n'], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'diagnostics-' + report.savedAt.slice(0, 10) + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };

  byId('reload').addEventListener('click', () => { if (token) void runUser(readSettings); });
  byId('retry-check').addEventListener('click', () => {
    if (token) void runUser(verification === 'receiptCheckUnavailable' ? checkSaveConflict : readSettings);
  });
  byId('refresh-status').addEventListener('click', () => { void runUser(refreshStatus); });
  byId('import-receipt')?.addEventListener('click', () => {
    if (!token) { accessFeedback('locked'); return; }
    const imported = parseReceipt(byId('receipt-code').value.trim());
    if (!imported) { accessFeedback('invalidReceipt'); return; }
    void runUser(async () => {
      transaction = imported;
      verification = 'uncertain';
      await readSettings();
    });
  });

  // Use a single native command. A lost response must never replay it.
function changeName(value, terminal) {
  const command = 'set name ' + value;
  const message = key => {
    const text = key === 'checkNodeName' ? t('uncertain') + ' · get name' : t(key);
    if (terminal) appendTerminal(command, text);
    else setValue('node-name-result', text);
  };
  if (!token || settingsState !== 'editing') return message('ownerForWrite');
  if (new TextEncoder().encode(value).length > 31 || /[\0\r\n]/.test(value)) return message('nameHint');
  const bootId = sample?.bootId;
  void runUser(async () => {
    let sent = false;
    try {
      if (!token || settingsState !== 'editing') return message('ownerForWrite');
      const cursor = await api.mesh('terminal', token);
      if (!bootId || cursor.bootId !== bootId) return message('conflict');
      const run = (line, revision) => api.mesh('terminal', token, {
        action: 'run', expectedBootId: bootId, expectedRevision: revision, command: line
      });
      sent = true;
      const saved = await run(command, cursor.revision);
      if (saved.bootId !== bootId || saved.reply !== 'OK' ||
          BigInt(saved.revision) !== BigInt(cursor.revision) + 1n) return message('checkNodeName');
      const check = await run('get name', saved.revision);
      if (check.bootId !== bootId || check.revision !== saved.revision ||
          check.reply !== '> ' + value) return message('checkNodeName');
      if (!terminal && field('nodeName').value === value) lastNodeName = value;
      observeName(value);
      setNodeName(value || sample?.publicKey?.slice(0, 8));
      if (terminal) cliInput.value = '';
      message('nameSaved');
    } catch (error) {
      if (error.status === 401) { token = ''; disconnect('sessionExpired'); }
      message(sent && ![400,401,409,422].includes(error.status) ? 'checkNodeName' : messageFor(error));
    }
  }, terminal ? cliInput : byId('save-node-name'));
}
byId('save-node-name').onclick = () => changeName(field('nodeName').value, false);
field('nodeName').onkeydown = event => {
  if (event.key === 'Enter' && !event.isComposing) { event.preventDefault(); byId('save-node-name').click(); }
};
form.addEventListener('input', event => {
  if (event.target.name === 'nodeName') { setValue('node-name-result', ''); return; }
    event.target.removeAttribute('aria-invalid');
    if (event.target.name === 'txAllowed' && !base?.operation?.frontEnd) {
      const current = sample && sample.bootId === base?.bootId && !statusError && performance.now() - receivedAt <= staleMs;
      const detected = current && [1, 2].includes(sample.frontEnd) && sample.radio ? sample.frontEnd : 0;
      field('frontEnd').value = event.target.checked ? detected : 0;
      if (!detected) event.target.checked = false;
    }
    if (['customJwt', 'customMeshFormat'].includes(event.target.name)) {
      if (field('customJwt').value === '1') {
        field('customTransport').value = '2';
        field('customMeshFormat').value = '1';
      }
      if (analyzerSelected() && (preferences?.custom.events & 3)) {
        preferences.custom.events &= 3;
        for (const slot of receivers) if (field(slot + 'Service').value === '1') field(slot + 'Events').value = String(preferences.custom.events);
      }
      renderReceiverEditors();
      showDestinations();
    }
    if (base && (destinationFields.includes(event.target.name) || ['customTransport', 'brokerHost', 'brokerPort', 'region'].includes(event.target.name))) showDestinations();
    feedback('');
    updateSecretControls();
  });

  byId('threshold-restore').onclick = () => {
    if (!base?.thresholdDefaults || settingsState !== 'editing') return;
    for (const [name, value] of Object.entries(base.thresholdDefaults)) {
      const control = field(name);
      if (control.closest('fieldset[hidden]')) continue;
      if (control.type === 'checkbox') control.checked = value;
      else control.value = value;
      control.dispatchEvent(new Event('input', {bubbles: true}));
    }
  };
  byId('ca-save').onclick = () => {
    if (!token || !base || settingsState !== 'editing') return;
    void runUser(async () => {
      try {
        const pem = byId('ca-pem').value.trim() + '\n';
        const digest = await api.saveCustomCa(token, base.bootId, base.mqttCaFingerprint, pem);
        base.mqttCaFingerprint = digest;
        byId('ca-pem').value = '';
        showDestinations();
        setText('ca-result', 'saved');
      } catch (e) { setText('ca-result', messageFor(e)); }
    });
  };
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (settingsState !== 'editing' || !token || userBusy) return;
    const validate = event.submitter?.value === 'validate';
    const save = event.submitter?.value === 'apply';
    if (!save && !validate) return;
    const source = base;
    const authorization = token;
    const settingsValues = editorValues();
    const activeArea = editor.dataset.area;
    // Before the first revision the board needs one complete configuration from both pages.
    const onPage = name => {
      const control = field(name);
      if (control.closest('#oled-settings[hidden], #threshold-gc[hidden], #threshold-kct[hidden]')) return false;
      return source.revision === '0' || control.closest('[data-edit-area]')?.dataset.editArea === activeArea;
    };
    for (const name of publicFields) if (!onPage(name)) settingsValues[name] = source[name];
    if (settingsValues.operation) {
      for (const name of operationFields) if (!onPage(name)) settingsValues.operation[name] = source.operation[name];
    }
    if (settingsValues.destinations) for (const name of destinationFields) {
      if (!onPage(name)) settingsValues.destinations[name] = source.destinations[name];
    }
    if (settingsValues.destinations && !onPage('customPath')) {
      for (const key of ['preferences', 'customJwt', 'customAudience', 'customName'])
        if (Object.hasOwn(source.destinations, key)) settingsValues.destinations[key] = source.destinations[key];
    }
    if (settingsValues.profiles) {
      for (const name of profileFields) if (!onPage(name)) settingsValues.profiles[name] = source.profiles[name];
      for (const name of ['pass2', 'pass3']) settingsValues[name] = onPage(name) ? field(name).value : '';
    }
    for (const name of ['wifiPassphrase', 'brokerMode', 'brokerUser', 'brokerPassword']) {
      settingsValues[name] = onPage(name) ? field(name).value : name === 'brokerMode' ? 'keep' : '';
    }
    clearInvalidFields();
    feedback('');
    accessFeedback('');
    const { errors, payload } = makeDraft(source, settingsValues, randomWriteId());
    if (errors) {
      for (const name of errors) field(name).setAttribute('aria-invalid', 'true');
      updateSecretControls();
      feedback('invalidFields');
      const invalid = field(errors[0]);
      if (networkSection) {
        networkSection = '';
        showDestinations();
        const section = invalid.closest('details') ?? (invalid.closest('#custom-endpoint') && byId('receiver-edit-list').querySelector('[data-profile="custom"]'));
        if (section) { section.open = true; showDestinations(); }
      }
      const target = invalid.closest('[data-edit-area]')?.dataset.editArea;
      if (target && target !== activeArea) {
        location.hash = target === 'network' ? '#connections' : '#settings-page';
        window.addEventListener('hashchange', () => invalid.focus(), { once: true });
      } else invalid.focus();
      return;
    }
    const restoreFocus = document.activeElement === event.submitter ? event.submitter : null;
    void runUser(async () => {
      if (token !== authorization || base !== source || settingsState !== 'editing') return;
      if (!save) {
        try { await api.validate(token, payload); feedback('fieldsValid'); }
        catch (error) { handleError(error, 'validate'); }
        return;
      }
      const fingerprint = await settingsFingerprint(expectedSavedSettings(source, payload));
      transaction = { bootId: base.bootId, expectedRevision: payload.expectedRevision, writeId: payload.writeId, fingerprint };
      verification = 'uncertain';
      followApply = false;
      renderSettings();
      try {
        const config = await api.save(token, payload);
        if (!await acceptSave(config)) {
          if (verification === 'wifiTesting') { feedback('wifiTesting'); return; }
          disconnect('readOnly');
          feedback('uncertain');
        }
      } catch (error) {
        if (error.status === 409 && error.code === 'stale') {
          await checkSaveConflict();
          return;
        }
        if ([400, 401, 403, 409, 415, 421, 422].includes(error.status) && !['protocol', 'http'].includes(error.code)) {
          transaction = null;
          verification = '';
        }
        if (verification === 'uncertain' && !['unavailable', 'busy'].includes(error.code)) {
          disconnect('readOnly');
          feedback('uncertain');
        } else handleError(error, error.code === 'invalid' ? 'validate' : 'save');
      }
    }, restoreFocus);
  });

  document.addEventListener('visibilitychange', () => {
    clearTimeout(pollTimer);
    renderStatus();
    if (!document.hidden) void poll();
  });
  function reconcileUpdates() {
    reconcile = true;
    void poll();
  }
  document.addEventListener('nodus-page', event => { if (event.detail === 'updates') reconcileUpdates(); });
  window.addEventListener('online', reconcileUpdates);
  function labelRanges() {
    for (const seconds of ranges) {
      let option = windowPicker.querySelector('option[value="' + seconds + '"]');
      if (!option) { option = new Option('', String(seconds)); windowPicker.add(option); }
      option.textContent = shortAge(seconds * 1000);
    }
  }
  windowPicker.addEventListener('change', renderStatus);
  byId('pulse-zoom').addEventListener('click', event => {
    const button = event.currentTarget;
    const expanded = button.getAttribute('aria-expanded') !== 'true';
    button.setAttribute('aria-expanded', String(expanded));
    byId('pulse-plot').classList.toggle('expanded', expanded);
    setText('pulse-zoom', expanded ? 'collapse' : 'expand');
  });
  for (const button of document.querySelectorAll('.sensor-zoom')) {
    button.addEventListener('click', () => {
      const expanded = button.getAttribute('aria-expanded') !== 'true';
      button.setAttribute('aria-expanded', String(expanded));
      const action = button.querySelector('.sensor-action');
      action.dataset.i18n = expanded ? 'collapse' : 'expand';
      action.textContent = t(action.dataset.i18n);
    });
  }
  for (const key of ['noise', 'temperature']) {
    const control = byId('show-' + key);
    const series = byId(key + '-zoom').closest('.sensor-series');
    try { control.checked = (localStorage.getItem('nodus.' + key) ?? localStorage.getItem('nodus.measurements')) !== 'hidden'; } catch { /* Optional preference. */ }
    function displaySeries() {
      series.hidden = !control.checked;
      byId('measurements').hidden = !byId('show-noise').checked && !byId('show-temperature').checked;
    }
    displaySeries();
    control.addEventListener('change', () => {
      displaySeries();
      try { localStorage.setItem('nodus.' + key, control.checked ? 'visible' : 'hidden'); } catch { /* Optional preference. */ }
    });
  }
  labelRanges();
  document.addEventListener('nodus-language', () => {
    renderCommandHelp();
    if (base?.destinations) for (const slot of receivers) setServiceOptions(slot, base, Number(field(slot + 'Service').value));
    renderReceiverEditors(); showDestinations(); historyChanged = true; labelRanges(); drawMeasurements(); renderStatus(); renderMeshData(); });
  renderSettings();
  placeEditor(initialPage);
  placeMeshEditor(initialPage);
  void poll();
}

startApp();
