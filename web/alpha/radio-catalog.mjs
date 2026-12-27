import { currentLanguage, t } from './view.mjs';

const localUrl = 'https://raw.githubusercontent.com/VoxMesh/meshcore-local-networks/main/catalog.json';
const officialUrl = 'https://api.meshcore.nz/api/v1/config';
const limit = 128 * 1024;
const widths = [7800, 10400, 15600, 20800, 31250, 41700, 62500, 125000, 250000, 500000];
const between = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
const label = v => typeof v === 'string' && v.length > 0 && v.length <= 180 && !/[\x00-\x1f\x7f]/.test(v);
function required(condition) {
  if (!condition) throw new Error('Unsupported radio catalogue');
}

function profile(country, city, name, frequencyHz, bandwidthHz, sf, cr, pathBytes, source) {
  required([country, name, source].every(label) && (!city || label(city))
    && between(frequencyHz, 100000000, 2500000000) && between(bandwidthHz, 1000, 1000000)
    && between(sf, 5, 12) && between(cr, 5, 8) && (pathBytes == null || between(pathBytes, 1, 3)));
  return { country, city, name, frequencyHz, bandwidthHz, sf, cr, pathBytes, source };
}

// A small snapshot works on first visit without internet. Source data supplies only modulation and optional path width.
const base = [
  profile('EU/UK', '', 'EU/UK (Narrow)', 869618000, 62500, 8, 8, null, 'MeshCore'),
  profile('US', '', 'USA', 910525000, 62500, 7, 5, null, 'MeshCore'),
  profile('CA', '', 'Canada', 910525000, 62500, 7, 5, 3, 'MeshCore'),
  profile('AU', '', 'Australia', 915800000, 250000, 10, 5, 2, 'MeshCore'),
  profile('NZ', '', 'New Zealand (Narrow)', 917375000, 62500, 7, 5, 2, 'MeshCore'),
  profile('RU', 'Москва и Московская область', 'Основной профиль', 868731000, 62500, 7, 7, 2, 'VoxMesh'),
  profile('RU', 'Москва и Московская область', 'Альтернативный профиль', 868731000, 62500, 8, 8, null, 'VoxMesh'),
  profile('RU', 'Казань', 'Местный профиль', 868731000, 62500, 8, 6, 2, 'VoxMesh'),
  profile('DE', 'Berlin', 'Berlin Chaos Mesh', 869618000, 62500, 8, 8, null, 'potatomesh.net'),
];

export function localProfiles(data) {
  required(data?.schema_version === 2 && /^\d{4}-\d{2}-\d{2}$/.test(data.updated)
    && Number.isFinite(Date.parse(data.updated)) && new Date(data.updated).toISOString().slice(0, 10) === data.updated
    && Array.isArray(data.locations) && data.locations.length > 0 && data.locations.length <= 500);
  const rows = [], ids = new Set();
  for (const place of data.locations) {
    required(/^[A-Z]{2}$/.test(place.country) && label(place.name)
      && Array.isArray(place.networks) && place.networks.length > 0 && place.networks.length <= 64);
    for (const network of place.networks) {
      required(label(network.id) && !ids.has(network.id) && network.radio && rows.length < 2000);
      ids.add(network.id);
      const r = network.radio;
      rows.push(profile(place.country, place.name, network.name, r.frequency_hz, r.bandwidth_hz, r.sf, r.cr,
        network.path_hash_bytes, 'VoxMesh'));
    }
  }
  return rows;
}

export function officialProfiles(data) {
  const entries = data?.config?.suggested_radio_settings?.entries;
  required(Array.isArray(entries) && entries.length > 0 && entries.length <= 256);
  const codes = { 'Australia': 'AU', 'Brazil': 'BR', 'Canada': 'CA', 'Costa Rica': 'CR', 'Czech Republic': 'CZ',
    'Germany': 'DE', 'Hungary': 'HU', 'Netherlands': 'NL', 'New Zealand': 'NZ', 'Portugal': 'PT', 'Slovakia': 'SK',
    'Switzerland': 'CH', 'Thailand': 'TH', 'USA': 'US', 'Vietnam': 'VN' };
  return entries.map(item => {
    required(label(item.title));
    const key = Object.keys(codes).find(name => item.title === name || item.title.startsWith(name + ' ') || item.title.startsWith(name + ':'));
    const country = key ? codes[key] : item.title.startsWith('EU') ? 'EU/UK' : item.title;
    for (const field of ['frequency', 'bandwidth', 'spreading_factor', 'coding_rate'])
      required(/^[0-9]{1,4}(?:\.[0-9]{1,6})?$/.test(String(item[field])));
    return profile(country, '', item.title, Math.round(Number(item.frequency) * 1e6), Math.round(Number(item.bandwidth) * 1e3),
      Number(item.spreading_factor), Number(item.coding_rate), item.network_settings?.path_hash_size, 'MeshCore');
  });
}

async function download(url) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 9000);
  try {
    const response = await fetch(url, { credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
      cache: 'no-store', signal: abort.signal });
    required(response.ok && response.body && (!response.headers.has('content-length') || Number(response.headers.get('content-length')) <= limit));
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.length;
      if (size > limit) { await reader.cancel(); throw new Error('Catalogue too large'); }
      chunks.push(part.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const part of chunks) { bytes.set(part, offset); offset += part.length; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } finally { clearTimeout(timer); }
}

const day = 86400000;
const moscow = 'Москва и Московская область';
const catalogues = [
  { name: 'VoxMesh', url: localUrl, issues: 'https://github.com/VoxMesh/meshcore-local-networks/issues', parse: localProfiles, embeddedDate: '2026-11-18' },
  { name: 'MeshCore', url: officialUrl, issues: 'https://github.com/meshcore-dev/MeshCore/issues', parse: officialProfiles },
];

function versionText(value) {
  return value ? new Intl.DateTimeFormat(currentLanguage(), { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(value + 'T00:00:00Z')) : t('catalogUndated');
}

function issueUrl(catalogue, country, selected, version) {
  const url = new URL(catalogue.issues + '/new');
  const fields = [t('country') + ' · ' + country];
  if (selected) {
    if (selected.city) fields.push(t('city') + ' · ' + selected.city);
    fields.push(t('preset') + ' · ' + selected.name,
      selected.frequencyHz / 1e6 + ' MHz · ' + selected.bandwidthHz / 1000 + ' kHz · SF ' + selected.sf + ' · 4/' + selected.cr);
    if (selected.pathBytes != null) fields.push(t('ownPathBytes') + ' · ' + selected.pathBytes);
  }
  if (version) fields.push(t('catalogVersion') + ' · ' + versionText(version));
  url.searchParams.set('title', [country, selected?.city, selected?.name].filter(Boolean).join(' · '));
  url.searchParams.set('body', fields.join('\n') + '\n\n');
  return url.href;
}

export function initRadioCatalog(form, canEdit) {
  const el = id => document.getElementById('catalog-' + id);
  const countries = el('country'), cities = el('city'), entries = el('profile');
  const details = countries.closest('details');
  const key = i => 'nodus-radio-catalog-v2-' + i;
  const lastAttemptKey = 'nodus-catalog-last-check';
  const state = catalogues.map((_, i) => ({ rows: null, version: catalogues[i].embeddedDate, checked: 0, source: 'catalogBuiltIn', failed: false }));
  function restore(i) {
    try {
      const raw = localStorage.getItem(key(i));
      if (!raw || raw.length > limit + 4096) return;
      const item = JSON.parse(raw);
      required(item.url === catalogues[i].url);
      const rows = catalogues[i].parse(item.data);
      const checked = Number.isSafeInteger(item.checked) && item.checked > 0 && item.checked <= 8640000000000000 ? item.checked : 0;
      Object.assign(state[i], { rows, version: i === 0 ? item.data.updated : null, checked, source: 'catalogCached' });
    } catch { /* The embedded snapshot is available if this source's cache cannot be read. */ }
  }
  catalogues.forEach((_, i) => restore(i));
  let choices = [], applied = null, appliedKey = '', browsing = false, busy = false, timer;
  function rowsOf(i) {
    return state[i].rows ?? base.filter(p => p.source === catalogues[i].name);
  }
  function options(select, values, show, preferred) {
    select.replaceChildren(...values.map(v => new Option(show(v), v)));
    if (values.includes(preferred)) select.value = preferred;
  }
  function render() {
    const names = new Intl.DisplayNames(currentLanguage(), { type: 'region' });
    const countryName = code => /^[A-Z]{2}$/.test(code) ? names.of(code) : code;
    const sorter = (a, b) => a.localeCompare(b, currentLanguage());
    const rows = [...rowsOf(0), ...rowsOf(1), ...base.filter(p => p.source === 'potatomesh.net')].filter(p =>
      between(p.frequencyHz, 863000000, 928000000) && p.frequencyHz % 100 === 0 && widths.includes(p.bandwidthHz));
    const matches = applied ? rows.filter(p => p.frequencyHz === applied.frequencyHz && p.bandwidthHz === applied.bandwidthHz
      && p.sf === applied.sf && p.cr === applied.cr && (applied.pathBytes == null || p.pathBytes == null || p.pathBytes === applied.pathBytes)) : [];
    const previous = choices[entries.selectedIndex];
    const match = matches.find(p => previous && p.country === previous.country && p.city === previous.city && p.name === previous.name) ?? matches[0];
    const suggested = browsing ? null : match;
    options(countries, [...new Set(rows.map(p => p.country))].sort((a, b) => sorter(countryName(a), countryName(b))),
      countryName, suggested?.country ?? (countries.value || 'RU'));
    const regional = rows.filter(p => p.country === countries.value);
    const cityValues = [...new Set(regional.map(p => p.city))].sort(sorter);
    options(cities, cityValues, city => city || '—', suggested?.city ?? (cityValues.includes(cities.value) && cities.options.length ? cities.value : countries.value === 'RU' ? moscow : ''));
    el('city-field').hidden = !cityValues.some(Boolean);
    choices = regional.filter(p => p.city === cities.value);
    options(entries, choices.map(p => p.name), name => name, suggested?.name ?? entries.value);
    const selected = choices[entries.selectedIndex];
    const currentMatch = selected && matches.includes(selected);
    const comparison = el('comparison');
    comparison.hidden = !selected;
    const formatNumber = new Intl.NumberFormat(currentLanguage(), { maximumFractionDigits: 4 });
    comparison.tBodies[0].replaceChildren(...[
      ['MHz', 'frequencyHz', 1000000], ['kHz', 'bandwidthHz', 1000], ['SF', 'sf', 1], ['CR', 'cr', 1],
    ].map(([label, key, scale]) => {
      const row = document.createElement('tr');
      const heading = document.createElement('th'); heading.scope = 'row'; heading.textContent = label;
      row.append(heading);
      for (const value of [applied, selected]) {
        const cell = row.insertCell();
        cell.textContent = value?.[key] == null ? '—' : key === 'cr' ? '4/' + value[key] : formatNumber.format(value[key] / scale);
      }
      return row;
    }));
    const provider = selected && catalogues.findIndex(c => c.name === selected.source);
    el('preview').textContent = selected ? [currentMatch && t(matches.length > 1 ? 'catalogMatches' : 'catalogApplied'),
      selected.frequencyHz / 1e6 + ' MHz', selected.bandwidthHz / 1000 + ' kHz', 'SF ' + selected.sf, '4/' + selected.cr,
      selected.pathBytes && t('ownPathBytes') + ' · ' + selected.pathBytes, selected.source,
      t(provider >= 0 ? state[provider].source : 'catalogBuiltIn')].filter(Boolean).join(' · ') : '';
    el('pick').disabled = !selected || !canEdit();
    el('fetch').disabled = busy;
    const format = new Intl.DateTimeFormat(currentLanguage(), { dateStyle: 'medium', timeStyle: 'short' });
    const links = [];
    el('status').replaceChildren(...catalogues.map((c, i) => {
      const item = state[i], block = document.createElement('div'), head = document.createElement('strong');
      head.textContent = c.name + ' · ' + t(item.source);
      const version = document.createElement('div'), checked = document.createElement('div');
      version.textContent = t('catalogVersion') + ' · ' + versionText(item.version);
      checked.textContent = t('catalogChecked') + ' · ' + (item.checked ? format.format(item.checked) : '—');
      block.append(head);
      if (item.version) block.append(version);
      block.append(checked);
      if (busy || item.failed) {
        const note = document.createElement('div');
        note.className = 'catalog-notice';
        note.textContent = t(busy ? 'catalogChecking' : 'catalogFailed');
        block.append(note);
      }
      if (rowsOf(i).some(p => p.country === countries.value)) {
        const link = el('feedback').content.firstElementChild.cloneNode(true);
        link.querySelector('span').textContent = t('catalogIssue');
        link.setAttribute('aria-label', t('catalogIssue') + ' · ' + c.name);
        link.href = issueUrl(c, countries.value, selected?.source === c.name ? selected : null, item.version);
        links.push(link);
      }
      return block;
    }));
    el('links').replaceChildren(...links);
  }

  for (const select of [countries, cities, entries]) select.onchange = () => {
    browsing = true;
    if (select === countries) {
      cities.replaceChildren();
      entries.replaceChildren();
    }
    render();
  };
  el('pick').onclick = () => {
    const selected = choices[entries.selectedIndex];
    if (!selected || !canEdit()) return;
    for (const field of ['frequencyHz', 'bandwidthHz', 'sf', 'cr', 'pathBytes']) {
      if (selected[field] != null) form.elements.namedItem(field).value = field === 'frequencyHz' ? selected[field] / 1e6 : selected[field];
    }
    form.dispatchEvent(new Event('input'));
    form.querySelector('button[type="submit"]').focus();
  };
  async function check(manual) {
    if (busy || (!manual && (!details.open || document.hidden))) return;
    const now = Date.now();
    try {
      const last = Number(localStorage.getItem(lastAttemptKey));
      if (!manual && last > 0 && last <= now && now - last < day) {
        clearTimeout(timer);
        timer = setTimeout(() => refresh(false), day - (now - last) + 1);
        return;
      }
      localStorage.setItem(lastAttemptKey, String(now));
    } catch { if (!manual) return; }
    busy = true;
    render();
    try {
      await Promise.all(catalogues.map(async (c, i) => {
        try {
          const raw = await download(c.url);
          const data = i === 1 ? { config: { suggested_radio_settings: { entries: raw?.config?.suggested_radio_settings?.entries } } } : raw;
          const rows = c.parse(data);
          const checked = Date.now();
          Object.assign(state[i], { rows, version: i === 0 ? data.updated : null, checked, source: 'catalogOnline', failed: false });
          try { localStorage.setItem(key(i), JSON.stringify({ url: c.url, data, checked })); } catch { /* Session data still works. */ }
        } catch {
          state[i].failed = true;
          if (state[i].rows) state[i].source = 'catalogCached';
        }
      }));
    } finally {
      busy = false;
      clearTimeout(timer);
      timer = setTimeout(() => refresh(false), day);
      render();
    }
  }
  function refresh(manual) {
    if (busy) return;
    return navigator.locks ? navigator.locks.request(lastAttemptKey, () => check(manual)) : check(manual);
  }
  el('fetch').onclick = () => refresh(true);
  details.addEventListener('toggle', () => { if (details.open) void refresh(false); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) void refresh(false); });
  window.addEventListener('storage', e => {
    const i = catalogues.findIndex((_, index) => e.key === key(index));
    if (i !== -1) { restore(i); render(); }
  });
  document.addEventListener('nodus-language', render);
  render();
  return (status, saved) => {
    const live = status?.frequencyMhz == null ? null : {
      frequencyHz: Math.round(status.frequencyMhz * 1e4) * 100, bandwidthHz: Math.round(status.bandwidthKhz * 1000),
      sf: status.sf, cr: status.cr, pathBytes: saved?.pathBytes ?? null,
    };
    const next = JSON.stringify(live);
    if (next !== appliedKey) { appliedKey = next; applied = live; render(); }
    else el('pick').disabled = !choices.length || !canEdit();
  };
}
