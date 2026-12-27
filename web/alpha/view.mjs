import { strings } from './strings.mjs';

const languages = ['ru', 'en', 'de', 'es', 'fr'];
const localized = new Map();
const browserLanguage = () => (navigator.languages || [navigator.language]).map(value => value.toLowerCase().split('-')[0]).find(value => languages.includes(value)) || 'en';
let language = browserLanguage();
let nodeName = location.hostname;
let page = 'overview';

export function currentLanguage() {
  return language;
}

export function t(key, params = {}) {
  const values = Object.hasOwn(strings, key) ? strings[key] : strings.unknown;
  return values[languages.indexOf(language)].replace(/\{(\w+)\}/g, (placeholder, name) =>
    Object.hasOwn(params, name) ? String(params[name]) : placeholder);
}

export function setText(id, key, params) {
  const element = document.getElementById(id);
  localized.set(element, { key, params });
  const text = t(key, params);
  if (element.textContent !== text) element.textContent = text;
}

export function setValue(id, value) {
  const element = document.getElementById(id);
  localized.delete(element);
  element.removeAttribute('data-i18n');
  const text = value == null ? '' : String(value);
  if (element.textContent !== text) element.textContent = text;
}

function updateTitle() {
  document.title = `${nodeName} · ${t(page)} · Nodus`;
}

export function setNodeName(value) {
  nodeName = value || location.hostname;
  setValue('header-name', nodeName);
  updateTitle();
}

function showPage(next, focus) {
  page = next;
  const target = next === 'settings' ? 'settings-page' : next;
  for (const section of document.querySelectorAll('main > section')) section.hidden = section.id !== target;
  for (const link of document.querySelectorAll('[data-page]')) {
    if (link.dataset.page === next) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  updateTitle();
  document.dispatchEvent(new CustomEvent('nodus-page', { detail: next }));
  if (focus) {
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
    document.getElementById(`${next}-title`).focus({ preventScroll: true });
  }
}

function hashPage() {
  if (!location.hash) return 'overview';
  return [...document.querySelectorAll('nav [data-page]')].find(link => link.hash === location.hash)?.dataset.page ?? page;
}

function setLanguage(next) {
  if (!languages.includes(next)) return;
  language = next;
  document.documentElement.lang = next;
  for (const element of document.querySelectorAll('[data-i18n]')) {
    if (!localized.has(element)) element.textContent = t(element.dataset.i18n);
  }
  for (const element of document.querySelectorAll('[data-i18n-label]')) {
    element.setAttribute('aria-label', t(element.dataset.i18nLabel));
  }
  for (const [element, { key, params }] of localized) {
    const text = t(key, params);
    if (element.textContent !== text) element.textContent = text;
  }
  updateTitle();
  document.dispatchEvent(new Event('nodus-language'));
}

export function initView() {
  const theme = document.getElementById('theme');
  const system = matchMedia('(prefers-color-scheme: dark)');
  try { theme.value = localStorage.getItem('nodus.theme') || 'system'; } catch { /* Optional preference. */ }
  if (!theme.value) theme.value = 'system';
  function displayTheme() {
    document.documentElement.dataset.theme = theme.value === 'system' ? (system.matches ? 'dark' : 'light') : theme.value;
  }
  theme.addEventListener('change', () => {
    displayTheme();
    try { localStorage.setItem('nodus.theme', theme.value); } catch { /* Optional preference. */ }
  });
  system.addEventListener('change', displayTheme);
  displayTheme();
  const selector = document.getElementById('language');
  try { selector.value = localStorage.getItem('nodus.language') || 'auto'; } catch { /* Optional preference. */ }
  if (!selector.value) selector.value = 'auto';
  const displayLanguage = () => setLanguage(selector.value === 'auto' ? browserLanguage() : selector.value);
  selector.addEventListener('change', () => {
    try {
      if (selector.value === 'auto') localStorage.removeItem('nodus.language');
      else localStorage.setItem('nodus.language', selector.value);
    } catch { /* Optional preference. */ }
    displayLanguage();
  });
  window.addEventListener('languagechange', () => { if (selector.value === 'auto') displayLanguage(); });
  displayLanguage();
  const compact = matchMedia('(max-width: 850px)');
  const preferences = document.getElementById('preferences');
  const sidebar = document.querySelector('.sidebar');
  const brand = document.querySelector('.brand');
  const toolbar = document.querySelector('.toolbar');
  const navigation = document.getElementById('nav-toggle');
  const health = document.getElementById('health-extra');
  const closeMenu = () => navigation.setAttribute('aria-expanded', 'false');
  function layout() {
    const top = compact.matches ? sidebar.offsetHeight : 0;
    document.documentElement.style.setProperty('--nav-height', top + 'px');
    document.documentElement.style.setProperty('--bar-height', top + toolbar.offsetHeight + 'px');
  }
  function movePreferences() {
    closeMenu();
    if (compact.matches) {
      sidebar.before(brand);
      sidebar.insertBefore(preferences, navigation);
    } else {
      sidebar.prepend(brand);
      document.querySelector('.toolbar-controls').append(preferences);
    }
    layout();
  }
  const headerSize = new ResizeObserver(layout);
  headerSize.observe(toolbar);
  headerSize.observe(sidebar);
  compact.addEventListener('change', movePreferences);
  movePreferences();
  navigation.addEventListener('click', () => {
    health.open = false;
    navigation.setAttribute('aria-expanded', String(navigation.getAttribute('aria-expanded') !== 'true'));
  });
  document.addEventListener('click', event => {
    if (!navigation.contains(event.target)) closeMenu();
    if (!health.contains(event.target)) health.open = false;
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    if (navigation.getAttribute('aria-expanded') === 'true') { closeMenu(); navigation.focus(); }
    if (health.open) { health.open = false; health.querySelector('summary').focus(); }
  });
  showPage(hashPage(), false);
  window.addEventListener('hashchange', () => {
    if (location.hash !== '#content') {
      navigation.setAttribute('aria-expanded', 'false');
      showPage(hashPage(), true);
    }
  });
  for (const link of document.querySelectorAll('[data-page]')) {
    link.addEventListener('click', event => {
      if (location.hash !== link.hash || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      showPage(link.dataset.page, true);
    });
  }
}
