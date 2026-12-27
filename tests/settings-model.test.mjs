import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

const source = resolve('web/alpha');
const load = name => import(pathToFileURL(resolve(source, name)));
const { confirmsReceipt, isRevision, makeDraft, parseReceipt, rebaseDraft, receiptCode, receiverOrder, receiverKey, selectReceiver } = await load('settings-model.mjs');
const { createDeviceApi } = await load('device-api.mjs');

const bootId = 'test-boot';
const writeId = '0'.repeat(31) + '1';
const base = {
  bootId, revision: '18446744073709551614', nodeName: 'Test', repeater: false,
  ssid: 'Test network', brokerHost: 'broker.test', brokerPort: 8883, region: 'ABC',
  wifiSecretConfigured: true, brokerAuthConfigured: true, lastWriteId: null, applyState: 'applied',
};
const values = { ...base, wifiPassphrase: '', brokerMode: 'keep', brokerUser: '', brokerPassword: '' };

test('passes the full decimal revision string and confirms a receipt only from this boot and write', () => {
  const { payload } = makeDraft(base, values, writeId);
  assert.equal(payload.expectedRevision, base.revision);
  assert.equal(Object.keys(payload).length, 13);
  for (const bad of [1, '', '01', '+7', '1e9', '18446744073709551616']) assert.equal(isRevision(bad), false);
  const attempt = { bootId, expectedRevision: payload.expectedRevision, writeId };
  assert.deepEqual(parseReceipt(receiptCode(attempt)), attempt);
  assert.equal(parseReceipt('ND1.obviously.invalid'), null);
  const seen = { bootId, revision: '18446744073709551615', lastWriteId: writeId };
  assert.equal(confirmsReceipt(attempt, seen), true);
  assert.equal(confirmsReceipt(attempt, { ...seen, revision: base.revision }), false);
  assert.equal(confirmsReceipt({ ...attempt, expectedRevision: '18446744073709551613' }, seen), false);
  assert.equal(confirmsReceipt(attempt, { ...seen, bootId: 'another-boot' }), false);
  assert.equal(confirmsReceipt(attempt, { ...seen, lastWriteId: null }), false);
});

test('applies WPA2 limits and permits an empty Wi-Fi field only for the saved network', () => {
  assert.equal(makeDraft(base, values, writeId).payload.wifiSecretAction, 'keep');
  assert.deepEqual(makeDraft(base, { ...values, ssid: 'other' }, writeId).errors, ['wifiPassphrase']);
  for (const size of [7, 64]) assert.deepEqual(makeDraft(base, { ...values, wifiPassphrase: 'q'.repeat(size) }, writeId).errors, ['wifiPassphrase']);
  for (const size of [8, 63]) assert.equal(makeDraft(base, { ...values, wifiPassphrase: 'q'.repeat(size) }, writeId).payload.wifiSecretAction, 'replace');
  assert.deepEqual(makeDraft(base, { ...values, wifiPassphrase: 'ю'.repeat(8) }, writeId).errors, ['wifiPassphrase']);
});

test('broker keep is endpoint-bound, replacement requires both values, and explicit clear sends empty fields', () => {
  assert.deepEqual(makeDraft(base, { ...values, brokerPort: 8884 }, writeId).errors, ['brokerMode']);
  const replacement = { ...values, brokerMode: 'replace', brokerUser: 's'.repeat(64), brokerPassword: 'x'.repeat(64) };
  assert.equal(makeDraft(base, replacement, writeId).payload.brokerSecretAction, 'replace');
  assert.deepEqual(makeDraft(base, { ...replacement, brokerPassword: '' }, writeId).errors, ['brokerPassword']);
  const { payload } = makeDraft(base, { ...replacement, brokerMode: 'clear' }, writeId);
  assert.equal(payload.brokerSecretAction, 'clear');
  assert.equal(payload.brokerUser, '');
  assert.equal(payload.brokerPassword, '');
});

test('keeps secrets and stale node names out of a rebased settings form', () => {
  const draft = rebaseDraft(base, { ...values, nodeName: 'Draft', brokerPassword: 'fixture' },
    { ...base, region: 'XYZ', repeater: true, nodeName: 'Server' });
  const current = { ...base, nodeName: 'Server' };
  const { payload } = makeDraft(current, { ...values, ...draft, nodeName: 'Draft' }, writeId);
  assert.equal(payload.nodeName, current.nodeName);
  assert.deepEqual(draft, { repeater: true, ssid: base.ssid,
    brokerHost: base.brokerHost, brokerPort: base.brokerPort, region: 'XYZ' });
});

test('adapter keeps only public GET fields and keeps genuine zero distinct from missing data', async () => {
  const api = createDeviceApi(async path => Response.json(path.endsWith('/status')
    ? { apiVersion: 1, bootId, rx: '0' }
    : { apiVersion: 1, ...base, wifiPassphrase: 'fixture', brokerPassword: 'fixture', brokerUser: 'fixture' }));
  const status = await api.status();
  assert.equal(status.rx, '0');
  assert.equal(status.tx, null);
  assert.deepEqual(await api.settings('test-token'), base);
});

test('adapter reports timeout and HTTP failure with fixed codes', async () => {
  const timed = createDeviceApi((_path, { signal }) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(new Error('fixture')), { once: true });
  }), 5);
  await assert.rejects(timed.status(), { code: 'timeout' });
  const conflict = createDeviceApi(async () => Response.json({ error: 'stale', details: 'fixture' }, { status: 409 }));
  await assert.rejects(conflict.settings('test-token'), { code: 'stale', status: 409, message: 'stale' });
});

test('enabling a third receiver leaves both clients in place and disabled profiles retain their preferences', () => {
  const preferences = Object.fromEntries(receiverOrder.map(id => [receiverKey(id), { region: '', events: 1 }]));
  preferences.custom = { region: 'HUB', events: 3 };
  const routes = { primaryService: 0, secondaryService: 2, primaryRegion: 'AAA', secondaryRegion: 'BBB',
    primaryEvents: 1, secondaryEvents: 7, preferences };
  const flags = { meshcoretelEnabled: true, customEnabled: true };
  const original = structuredClone(routes);
  assert.equal(selectReceiver(routes, flags, 1, true), false);
  assert.deepEqual(routes, original);
  assert.deepEqual(flags, { meshcoretelEnabled: true, customEnabled: true });
  assert.equal(selectReceiver(routes, flags, 2, false), true);
  assert.deepEqual(routes.preferences, original.preferences);
  assert.equal(selectReceiver(routes, flags, 1, true), true);
  assert.equal(routes.primaryRegion, 'AAA');
  assert.equal(routes.secondaryRegion, 'HUB');
  assert.equal(routes.secondaryEvents, 3);
  assert.deepEqual(routes.preferences, original.preferences);
});
