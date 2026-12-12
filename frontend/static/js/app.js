(() => {
  'use strict';

  // Browser preferences saved before the rename to CMDdy ("cc_" keys) move to "cmddy_" keys once.
  try {
    Object.keys(window.localStorage).filter((k) => k.startsWith('cc_')).forEach((k) => {
      const nk = 'cmddy_' + k.slice(3);
      if (window.localStorage.getItem(nk) === null) window.localStorage.setItem(nk, window.localStorage.getItem(k));
      window.localStorage.removeItem(k);
    });
  } catch { /* storage unavailable */ }

  // ========== Languages ==========
  // The interface is written in English. Other languages translate the visible text by
  // exact match: a dictionary (/static/i18n/<code>.json, English → translation) is applied
  // to text nodes and to placeholder/title/aria-label attributes as the page changes. Text
  // without an entry stays in English, and code, logs and user data are never touched.
  const LANGUAGES = [
    ['en', 'English'], ['fr', 'Français'], ['de', 'Deutsch'], ['it', 'Italiano'], ['es', 'Español'],
    ['nl', 'Nederlands'], ['pl', 'Polski'], ['ru', 'Русский'], ['zh', '中文（简体）'], ['ja', '日本語'],
    ['ko', '한국어'], ['hi', 'हिन्दी'],
  ];
  const i18n = { lang: 'en', dict: null, observer: null, busy: false };
  function pickLanguage() {
    const saved = window.localStorage.getItem('cmddy_lang');
    if (saved && LANGUAGES.some(([c]) => c === saved)) return saved;
    for (const l of (navigator.languages || [navigator.language || 'en'])) {
      const c = String(l).toLowerCase().split('-')[0];
      if (LANGUAGES.some(([k]) => k === c)) return c;
    }
    return 'en';
  }
  const I18N_SKIP = 'script,style,code,pre,textarea,.no-i18n,.log-line,.code-input,.caddyfile-view';
  const I18N_ATTRS = ['placeholder', 'title', 'aria-label'];
  // Lookups ignore letter case, so a label re-cased to Proper Case keeps its translation.
  function trLookup(k) {
    const d = i18n.dict;
    if (d[k] !== undefined) return d[k];
    if (!i18n.lower || i18n.lower.src !== d) {
      i18n.lower = { src: d, map: new Map(Object.keys(d).map((x) => [x.toLowerCase(), d[x]])) };
    }
    return i18n.lower.map.get(k.toLowerCase());
  }
  function trText(s) {
    if (!i18n.dict) return s;
    const k = s.trim();
    if (!k) return s;
    const v = trLookup(k);
    return v === undefined ? s : s.replace(k, v);
  }
  // t() translates a string built in code (toasts, dialogs) when it has an entry.
  function t(s) { const v = i18n.dict ? trLookup(s) : undefined; return v === undefined ? s : v; }
  window.cmddyT = t;
  function translateNode(root) {
    if (!i18n.dict || !root) return;
    if (root.nodeType === 3) {
      const p = root.parentElement;
      if (p && !p.closest(I18N_SKIP)) {
        const n = trText(root.nodeValue);
        if (n !== root.nodeValue) root.nodeValue = n;
      }
      return;
    }
    if (root.nodeType !== 1 || root.closest(I18N_SKIP)) return;
    const els = [root, ...root.querySelectorAll('[placeholder],[title],[aria-label]')];
    for (const el of els) {
      for (const a of I18N_ATTRS) {
        const v = el.getAttribute(a);
        if (v) { const n = trText(v); if (n !== v) el.setAttribute(a, n); }
      }
    }
    const walker = document.createTreeWalker(root, window.NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => (n.parentElement && n.parentElement.closest(I18N_SKIP) ? window.NodeFilter.FILTER_REJECT : window.NodeFilter.FILTER_ACCEPT),
    });
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const n of nodes) {
      const v = trText(n.nodeValue);
      if (v !== n.nodeValue) n.nodeValue = v;
    }
  }
  async function setLanguage(code, persist) {
    if (!LANGUAGES.some(([c]) => c === code)) code = 'en';
    if (persist) window.localStorage.setItem('cmddy_lang', code);
    const changed = code !== i18n.lang;
    i18n.lang = code;
    document.documentElement.lang = code;
    if (code === 'en') {
      i18n.dict = null;
      if (changed && persist) window.location.reload();
      return;
    }
    try {
      const res = await fetch(`/static/i18n/${code}.json`, { cache: 'no-cache' });
      i18n.dict = res.ok ? await res.json() : null;
    } catch { i18n.dict = null; }
    if (changed && persist && i18n.observer) { window.location.reload(); return; }
    translateNode(document.body);
    if (!i18n.observer) {
      i18n.observer = new window.MutationObserver((muts) => {
        if (i18n.busy || !i18n.dict) return;
        i18n.busy = true;
        try {
          for (const m of muts) {
            if (m.type === 'characterData') translateNode(m.target);
            else if (m.type === 'attributes') translateNode(m.target);
            else m.addedNodes.forEach(translateNode);
          }
        } finally { i18n.busy = false; }
      });
      i18n.observer.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: I18N_ATTRS });
    }
  }
  function languageSelectHtml(id) {
    return `<select id="${id}" class="lang-select no-i18n" aria-label="Language">${LANGUAGES.map(([c, l]) => `<option value="${c}"${c === i18n.lang ? ' selected' : ''}>${l}</option>`).join('')}</select>`;
  }
  // save: also store the choice in the signed-in user's profile (My account).
  function bindLanguageSelect(id, save) {
    const el = document.getElementById(id);
    if (!el) return;
    el.onchange = async () => {
      if (save) { try { await API.put('/api/me/language', { language: el.value }); if (state.user) state.user.language = el.value; } catch (e) { Toast.show(e.message, 'error'); } }
      setLanguage(el.value, true);
    };
  }

  // ========== State ==========
  const state = {
    user: null,
    caps: { geoip: false, l4: false, l4_matchers: [] },
    currentRoute: 'dashboard',
    pageTimer: null,
    statusTimer: null,
    logEventSource: null,
    logAutoScroll: true,
    logStreaming: true,
    hideAccessLogs: localStorage.getItem('cmddy_hide_access') !== '0',
    refreshMs: 5000, // the user's Auto-Refresh choice, from their dashboard configuration
    dashCfg: { widgets: [], settings: {} }, // GET /api/me/dashboard (kept per user in the database)
    auditOffset: 0,
    auditLimit: 30,
    perfHistory: [],
    lastStatus: null,
    dragging: false,
    selectedHosts: new Set(),
    siteFeatFilter: new Set(),
    siteHealthFilter: '',
    siteHosts: [],
    subRoute: '',
  };

  // ========== Utilities ==========
  function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
    return (n / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
  }

  function formatNum(n) {
    return Math.round(Number(n) || 0).toLocaleString();
  }

  function formatMs(ms) {
    const n = Number(ms) || 0;
    if (n <= 0) return '–';
    if (n < 1) return n.toFixed(2) + ' ms';
    if (n < 1000) return n.toFixed(n < 10 ? 1 : 0) + ' ms';
    return (n / 1000).toFixed(2) + ' s';
  }

  function formatTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString();
  }

  function relTime(iso) {
    if (!iso) return 'never';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    const s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s < 5) return 'just now';
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  }

  const isAdmin = () => state.user && state.user.role === 'admin';
  // Which permission feature each page belongs to.
  const ROUTE_FEATURE = {
    dashboard: 'dashboard', sites: 'hosts', templates: 'hosts', access: 'access', threats: 'threats', tls: 'tls', certs: 'certs',
    settings: 'settings', cmddy: 'settings', dns: 'settings', monitoring: 'settings', build: 'build', logs: 'logs', requests: 'requests',
  };
  // featLevel returns none, view or edit for a feature, from the server's effective permissions.
  const featLevel = (f) => {
    if (!state.user) return 'none';
    if (state.user.role === 'admin') return 'edit';
    const eff = state.user.effective || {};
    return (eff.features && eff.features[f]) || (state.user.role === 'editor' ? 'edit' : 'view');
  };
  // canEditFeature: viewers only edit a feature when it was granted to them (or a group) explicitly;
  // hosts and caddy default to "edit" for viewers only so that tag permissions can decide.
  const canEditFeature = (f) => {
    if (!state.user) return false;
    if (state.user.role === 'admin') return true;
    if (featLevel(f) !== 'edit') return false;
    if (state.user.role === 'editor') return true;
    const ex = (state.user.effective || {}).explicit || {};
    return Boolean(ex[f]);
  };
  const hasFlag = (f) => Boolean(state.user && (state.user.effective || {}).flags && state.user.effective.flags[f]);
  // Global configuration (TLS, settings, auth providers, plugins) on the current page.
  // The dashboard's start/stop controls belong to the "caddy" feature.
  const canEditGlobal = () => {
    const route = state.currentRoute || 'dashboard';
    const f = route === 'dashboard' ? 'caddy' : (ROUTE_FEATURE[route] || 'settings');
    return canEditFeature(f);
  };
  // Unblocking bans: Threat Blocking edit, or the "unblock only" permission.
  const canUnban = () => canEditFeature('threats') || hasFlag('unban');
  // Editing users of inline basic auth groups: Access Control edit, or the special permission.
  const canInlineBA = () => canEditFeature('access') || hasFlag('basic_auth_inline');
  // Host section limits from tag permissions (empty edit_sections = the whole host).
  const hostFull = (h) => Boolean(h.can_edit) && !(h.edit_sections || []).length;
  const hostSec = (h, sec) => Boolean(h.can_edit) && (!(h.edit_sections || []).length || h.edit_sections.includes(sec));
  // Hosts can be edited by editors or by users with an "edit" permission on some tag.
  const canEditAnyHost = () => state.user && Boolean(state.user.can_edit_any) && featLevel('hosts') === 'edit';

  function opt(value, label, current) {
    return `<option value="${esc(value)}" ${String(current ?? '') === String(value) ? 'selected' : ''}>${esc(label)}</option>`;
  }

  function checked(b) { return b ? 'checked' : ''; }

  function idOrNull(v) {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  // ========== Toast ==========
  const Toast = {
    show(message, type = 'info', ms = 4500) {
      const container = document.getElementById('toast-container');
      const el = document.createElement('div');
      el.className = `toast toast-${type}`;
      el.textContent = message;
      container.appendChild(el);
      setTimeout(() => el.remove(), ms);
    },
  };

  // Labels in form groups point at their field, so clicking a label focuses it and screen
  // readers announce it (applied to every page and dialog as it is drawn).
  let labelSeq = 0;
  function linkLabels(root) {
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll('.form-group > label:not([for])').forEach((lab) => {
      const field = lab.parentElement.querySelector(':scope > input:not([type="checkbox"]):not([type="radio"]):not([type="hidden"]), :scope > select, :scope > textarea, :scope > .dur-field input');
      if (!field) return;
      if (!field.id) field.id = `fld-${++labelSeq}`;
      lab.htmlFor = field.id;
    });
  }
  new window.MutationObserver((muts) => {
    muts.forEach((m) => m.addedNodes.forEach((n) => { if (n.nodeType === 1) { linkLabels(n); enhanceUI(n); } }));
  }).observe(document.documentElement, { childList: true, subtree: true });

  // ========== Shared UI primitives (see STYLEGUIDE.md) ==========
  // Small vanilla helpers every page uses for the same look and behaviour. They read
  // only theme tokens, so they follow the active colour theme.

  // Proper Case for headers and labels: every word capitalised except short connecting
  // words, with technical acronyms and brand names kept as they are written.
  const PC_SMALL = new Set(['a', 'an', 'the', 'and', 'but', 'or', 'nor', 'for', 'so', 'yet', 'as', 'at', 'by', 'in', 'of', 'on', 'to', 'up', 'via', 'per', 'vs', 'from', 'with', 'into', 'over', 'than']);
  const PC_KEEP = ['SSH', 'TLS', 'SSL', 'API', 'IP', 'IPs', 'IPv4', 'IPv6', 'TTL', 'DDNS', 'URL', 'URLs', 'URI', 'DNS', 'DNS-01', 'HTTP', 'HTTPS', 'TCP', 'UDP', 'L4', 'WAF', 'JSON', 'YAML', 'PEM', 'CIDR', 'SNI', 'ALPN', 'ACME', 'CA', 'OIDC', 'SAML', 'SSO', 'TOTP', 'LAN', 'ID', 'IdP', 'UI', 'CPU', 'CRS', 'XML', 'HTML', 'HSTS', 'PROXY', 'GeoIP', 'GeoLite2', 'MaxMind', 'SQLite', 'Caddyfile', 'CMDdy', 'CrowdSec', 'Coraza', 'SecLang', 'xcaddy', 'fail2ban', 'caddy-security', 'caddy-l4', 'OpenSSH', 'plink.exe', 'WebSocket', 'Let\'s', 'Go', 'ms', '5xx', '4xx', '2FA', 'HTTP(S)', 'forward_auth', 'nginx'];
  const PC_MAP = new Map(PC_KEEP.map((w) => [w.toLowerCase(), w]));
  const PC_HYPHEN = PC_KEEP.filter((w) => w.includes('-'));
  function toProperCase(s) {
    // Hyphenated names (caddy-security, DNS-01) are protected before words are split.
    let str = String(s);
    PC_HYPHEN.forEach((w, i) => { str = str.split(new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')).join(`\u0001${i}\u0001`); });
    const words = str.split(/(\s+|\/|-(?=[a-z]))/);
    let idx = 0;
    let prev = '';
    const real = words.filter((w) => /\w/.test(w)).length;
    return words.map((w) => {
      if (!/\w/.test(w)) { prev = w; return w; }
      idx += 1;
      const afterHyphen = prev === '-';
      prev = w;
      const m = w.match(/^([("'“]*)(.*?)([)"'”.,:;?!]*)$/);
      const [, pre, core, post] = m;
      const keep = PC_MAP.get(core.toLowerCase());
      if (keep) return pre + keep + post;
      if (/[A-Z].*[A-Z]|\d|[{}<>_.&;]/.test(core)) return w;
      if (!afterHyphen && idx > 1 && idx < real && PC_SMALL.has(core.toLowerCase())) return pre + core.toLowerCase() + post;
      return pre + core.charAt(0).toUpperCase() + core.slice(1) + post;
    }).join('').replace(/\u0001(\d+)\u0001/g, (m, i) => PC_HYPHEN[Number(i)]);
  }
  window.cmddyProperCase = toProperCase;

  // ⓘ next to a label: opens a themed popover on hover and on click/tap.
  function infoHtml(text) {
    if (!text) return '';
    return ` <button type="button" class="info-btn" data-info="${esc(text)}" aria-label="More information" aria-expanded="false">&#9432;</button>`;
  }
  // Boxed section inside a card (the "Backend health checks" pattern).
  function sectionHtml({ title, info, badge, body, cls = '' }) {
    return `<fieldset class="fieldset ${cls}"><legend>${esc(title)}${badge ? ` ${badge}` : ''}${infoHtml(info)}</legend>${body}</fieldset>`;
  }
  // Card that folds into a title bar (the Live Caddy Logs pattern); its open state is remembered.
  function foldCardHtml({ id, title, sub = '', badge = '', open = false, body, actions = '' }) {
    return `<details class="card card-fold log-fold" id="${esc(id)}" data-fold-default="${open ? '1' : '0'}"${open ? ' open' : ''}><summary><h3>${esc(title)}${badge ? ` ${badge}` : ''}</h3>${sub ? `<span class="muted small">${esc(sub)}</span>` : ''}${actions ? `<span class="fold-actions">${actions}</span>` : ''}</summary>
      <div class="log-fold-body">${body}</div></details>`;
  }
  function copyHtml(value, label = 'Copy') {
    return `<button type="button" class="copy-btn" data-copy="${esc(value)}" title="${esc(label)}" aria-label="${esc(label)}">&#10697;</button>`;
  }
  // Local time on screen, full local and ISO date-time on hover.
  function timeHtml(ts, text) {
    if (!ts) return '<span class="muted">–</span>';
    const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
    if (Number.isNaN(d.getTime())) return esc(String(ts));
    return `<time datetime="${d.toISOString()}" title="${esc(`${d.toLocaleString()} · ${d.toISOString()}`)}">${esc(text || d.toLocaleString())}</time>`;
  }
  // Up to `max` inline badges, then a "+ N More" badge that lists everything.
  // In-place refresh: el.morphHTML = html updates el to match html, touching only the
  // text, attributes and nodes that changed. Dashboard refreshes use it so numbers and
  // charts change without rebuilding the widget (no flicker, lost scroll or open menus).
  // Classes that enhanceTables adds, and a <details> element's open state, are kept.
  const MORPH_KEEP_CLS = ['col-actions', 'has-actions', 'mono'];
  function morphAttrs(o, n) {
    for (const { name } of [...o.attributes]) {
      if (!n.hasAttribute(name) && !(name === 'open' && o.tagName === 'DETAILS') && name !== 'class') o.removeAttribute(name);
    }
    for (const { name, value } of [...n.attributes]) {
      if (name === 'open' && o.tagName === 'DETAILS') continue;
      if (name !== 'class' && o.getAttribute(name) !== value) o.setAttribute(name, value);
    }
    const keep = MORPH_KEEP_CLS.filter((c) => o.classList.contains(c));
    const cls = [...n.classList, ...keep.filter((c) => !n.classList.contains(c))].join(' ');
    if ((o.getAttribute('class') || '') !== cls) { if (cls) o.setAttribute('class', cls); else o.removeAttribute('class'); }
  }
  function morphChildren(cur, next) {
    // A row filter box that enhanceTables put before a table is not part of the markup: keep it.
    const a = [...cur.childNodes].filter((n) => !(n.nodeType === 1 && n.classList.contains('table-toolbar')));
    const b = [...next.childNodes];
    b.forEach((n, i) => {
      const o = a[i];
      if (!o) { cur.appendChild(n); return; }
      if (o.nodeType !== n.nodeType || o.nodeName !== n.nodeName || (o.nodeType === 1 && o.id !== n.id)) { cur.replaceChild(n, o); return; }
      if (o.nodeType !== 1) { if (o.nodeValue !== n.nodeValue) o.nodeValue = n.nodeValue; return; }
      morphAttrs(o, n);
      morphChildren(o, n.tagName === 'TEMPLATE' ? n.content : n);
    });
    for (let i = a.length - 1; i >= b.length; i--) a[i].remove();
  }
  function morphHtml(el, html) {
    if (!el) return;
    const tpl = document.createElement('template');
    tpl.innerHTML = html;
    morphChildren(el, tpl.content);
  }
  Object.defineProperty(window.HTMLElement.prototype, 'morphHTML', {
    configurable: true,
    set(html) { morphHtml(this, String(html)); },
    get() { return this.innerHTML; },
  });
  function badgeList(items, { max = 4, cls = 'badge-tag', empty = '<span class="muted">–</span>' } = {}) {
    const list = (items || []).filter((x) => x !== null && x !== undefined && x !== '').map(String);
    if (!list.length) return empty;
    const shown = list.slice(0, max).map((x) => `<span class="badge ${cls}">${esc(x)}</span>`).join(' ');
    const rest = list.length - max;
    return `<span class="badge-list">${shown}${rest > 0 ? ` <button type="button" class="badge badge-more" data-more="${esc(JSON.stringify(list))}">+ ${rest} More</button>` : ''}</span>`;
  }
  function skeletonHtml(kind = 'table', rows = 4) {
    const line = (w) => `<span class="sk-line" style="width:${w}%"></span>`;
    if (kind === 'form') return `<div class="skeleton" aria-busy="true" aria-label="Loading">${Array.from({ length: rows }, () => `<div class="sk-field">${line(30)}<span class="sk-box"></span></div>`).join('')}</div>`;
    if (kind === 'card') return `<div class="skeleton" aria-busy="true" aria-label="Loading">${line(40)}${line(90)}${line(75)}</div>`;
    return `<div class="skeleton" aria-busy="true" aria-label="Loading">${Array.from({ length: rows }, (_, i) => `<div class="sk-row">${line(90 - (i % 3) * 12)}</div>`).join('')}</div>`;
  }
  function emptyHtml(text, cta = '') {
    return `<div class="empty-state"><p>${esc(text)}</p>${cta}</div>`;
  }
  // Shared pager for long tables (logs, bans, audit history...). onPage(n) is 0-based.
  function pagerHtml(id, page, pages, total) {
    if (pages <= 1) return '';
    return `<nav class="pager" id="${esc(id)}" aria-label="Pages"><button type="button" class="btn btn-secondary btn-sm" data-pg="${page - 1}" ${page <= 0 ? 'disabled' : ''} aria-label="Previous page">&#8249;</button>
      <span class="muted small">Page ${page + 1} of ${pages}${total !== undefined ? ` · ${formatNum(total)} total` : ''}</span>
      <button type="button" class="btn btn-secondary btn-sm" data-pg="${page + 1}" ${page >= pages - 1 ? 'disabled' : ''} aria-label="Next page">&#8250;</button></nav>`;
  }
  function bindPager(root, id, onPage) {
    const nav = root.querySelector(`#${id}`);
    if (nav) nav.querySelectorAll('[data-pg]').forEach((b) => { b.onclick = () => onPage(Number(b.dataset.pg)); });
  }

  // One shared popover for ⓘ buttons and "+ N More" badges.
  let popEl = null;
  let popFor = null;
  let popPinned = false;
  function popover() {
    if (!popEl) {
      popEl = document.createElement('div');
      popEl.className = 'ui-pop hidden';
      popEl.setAttribute('role', 'tooltip');
      popEl.id = 'ui-pop';
      document.body.appendChild(popEl);
    }
    return popEl;
  }
  function placePop(btn) {
    const p = popover();
    const r = btn.getBoundingClientRect();
    p.style.left = '0px';
    p.style.top = '0px';
    const w = p.offsetWidth;
    const h = p.offsetHeight;
    const left = Math.max(8, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - 8));
    const below = r.bottom + 6 + h <= window.innerHeight - 8;
    p.style.left = `${left}px`;
    p.style.top = `${below ? r.bottom + 6 : Math.max(8, r.top - h - 6)}px`;
  }
  function showPop(btn, html, pinned) {
    const p = popover();
    if (popFor && popFor !== btn) popFor.setAttribute('aria-expanded', 'false');
    p.innerHTML = html;
    p.classList.remove('hidden');
    popFor = btn;
    popPinned = pinned;
    btn.setAttribute('aria-expanded', 'true');
    btn.setAttribute('aria-describedby', 'ui-pop');
    placePop(btn);
  }
  function hidePop() {
    if (!popEl) return;
    popEl.classList.add('hidden');
    if (popFor) popFor.setAttribute('aria-expanded', 'false');
    popFor = null;
    popPinned = false;
  }
  function popContent(btn) {
    if (btn.dataset.info !== undefined) return `<div class="ui-pop-text">${esc(t(btn.dataset.info))}</div>`;
    let list = [];
    try { list = JSON.parse(btn.dataset.more || '[]'); } catch { /* bad data */ }
    return `<ul class="ui-pop-list${btn.dataset.mono !== undefined ? ' mono' : ''}">${list.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
  }

  // Searchable select: the native <select> stays the value holder (so every reader keeps
  // working); a text box filters its options in a themed list. Applied to select[data-search].
  function enhanceSelect(sel) {
    if (sel.dataset.ssBound) return;
    sel.dataset.ssBound = '1';
    const wrap = document.createElement('span');
    wrap.className = 'ss-wrap';
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    sel.classList.add('ss-native');
    sel.tabIndex = -1;
    sel.setAttribute('aria-hidden', 'true');
    const box = document.createElement('input');
    box.type = 'text';
    box.className = 'ss-input';
    box.setAttribute('role', 'combobox');
    box.setAttribute('aria-autocomplete', 'list');
    box.setAttribute('aria-expanded', 'false');
    box.autocomplete = 'off';
    box.spellcheck = false;
    if (sel.id) { box.id = `${sel.id}-search`; const lab = document.querySelector(`label[for="${sel.id}"]`); if (lab) lab.htmlFor = box.id; }
    wrap.appendChild(box);
    const list = document.createElement('ul');
    list.className = 'ss-list hidden';
    list.setAttribute('role', 'listbox');
    list.id = `ss-${++labelSeq}`;
    box.setAttribute('aria-controls', list.id);
    document.body.appendChild(list);
    let active = -1;
    const label = () => { const o = sel.options[sel.selectedIndex]; return o ? o.textContent.trim() : ''; };
    const sync = () => { box.value = label(); box.disabled = sel.disabled; box.placeholder = t('Search...'); };
    const opts = () => [...sel.options].filter((o) => !o.hidden);
    const draw = (q) => {
      const needle = (q || '').trim().toLowerCase();
      const items = opts().filter((o) => !needle || o.textContent.toLowerCase().includes(needle) || o.value.toLowerCase().includes(needle));
      list.innerHTML = items.length ? items.map((o, i) => `<li role="option" id="${list.id}-${i}" data-v="${esc(o.value)}" class="${o.selected ? 'sel' : ''}${o.disabled ? ' dis' : ''}" aria-selected="${o.selected}">${esc(o.textContent.trim()) || '&nbsp;'}</li>`).join('')
        : `<li class="ss-none muted">${esc(t('No matches'))}</li>`;
      active = items.findIndex((o) => o.selected);
      mark();
    };
    const mark = () => {
      const lis = [...list.querySelectorAll('li[data-v]')];
      lis.forEach((li, i) => li.classList.toggle('act', i === active));
      if (lis[active]) { lis[active].scrollIntoView({ block: 'nearest' }); box.setAttribute('aria-activedescendant', lis[active].id); }
    };
    const place = () => {
      const r = box.getBoundingClientRect();
      list.style.minWidth = `${Math.min(r.width, window.innerWidth - 16)}px`;
      list.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - list.offsetWidth - 8))}px`;
      const below = window.innerHeight - r.bottom;
      list.style.maxHeight = `${Math.max(140, Math.min(320, (below > 180 ? below : r.top) - 16))}px`;
      list.style.top = below > 180 ? `${r.bottom + 4}px` : `${Math.max(8, r.top - list.offsetHeight - 4)}px`;
    };
    const open = () => {
      if (sel.disabled || !list.classList.contains('hidden')) return;
      list.style.zIndex = String(overlayZ + 50);
      list.classList.remove('hidden');
      box.setAttribute('aria-expanded', 'true');
      box.select();
      draw('');
      place();
    };
    const close = () => {
      list.classList.add('hidden');
      box.setAttribute('aria-expanded', 'false');
      sync();
    };
    const pick = (v) => {
      if (sel.value !== v) {
        sel.value = v;
        sel.dispatchEvent(new Event('input', { bubbles: true }));
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      }
      close();
    };
    box.addEventListener('focus', open);
    box.addEventListener('click', open);
    box.addEventListener('input', () => { open(); draw(box.value); place(); });
    box.addEventListener('blur', () => setTimeout(() => { if (document.activeElement !== box) close(); }, 150));
    box.addEventListener('keydown', (e) => {
      const lis = [...list.querySelectorAll('li[data-v]')];
      if (e.key === 'ArrowDown') { e.preventDefault(); open(); active = Math.min(lis.length - 1, active + 1); mark(); }
      if (e.key === 'ArrowUp') { e.preventDefault(); active = Math.max(0, active - 1); mark(); }
      if (e.key === 'Enter' && !list.classList.contains('hidden')) { e.preventDefault(); if (lis[active] && !lis[active].classList.contains('dis')) pick(lis[active].dataset.v); }
      if (e.key === 'Escape' && !list.classList.contains('hidden')) { e.preventDefault(); e.stopPropagation(); close(); }
    });
    list.addEventListener('mousedown', (e) => {
      const li = e.target.closest('li[data-v]');
      e.preventDefault();
      if (li && !li.classList.contains('dis')) pick(li.dataset.v);
    });
    sel.addEventListener('change', sync);
    new window.MutationObserver(sync).observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled'] });
    window.addEventListener('scroll', (e) => { if (!list.contains(e.target) && !list.classList.contains('hidden')) place(); }, true);
    // Remove the floating list when the field leaves the page.
    const gone = new window.MutationObserver(() => { if (!box.isConnected) { list.remove(); gone.disconnect(); } });
    gone.observe(document.body, { childList: true, subtree: true });
    sync();
  }

  // Show/hide toggle on secret fields (passwords, keys, tokens).
  function enhanceSecret(inp) {
    if (inp.dataset.secretBound || inp.dataset.nosecret !== undefined) return;
    inp.dataset.secretBound = '1';
    const wrap = document.createElement('span');
    wrap.className = 'secret-wrap';
    inp.parentNode.insertBefore(wrap, inp);
    wrap.appendChild(inp);
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'secret-toggle';
    b.setAttribute('aria-label', t('Show'));
    b.setAttribute('aria-pressed', 'false');
    b.innerHTML = '&#128065;';
    b.onclick = () => {
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      b.setAttribute('aria-pressed', String(show));
      b.setAttribute('aria-label', t(show ? 'Hide' : 'Show'));
      b.classList.toggle('on', show);
    };
    wrap.appendChild(b);
  }

  // Data tables (every page except Sites & Routes): the last column stays reachable when
  // it holds row actions (sticky, opaque), addresses and hashes use a monospace font
  // (fingerprints get a copy button), and long tables get a search box in a toolbar.
  const MONO_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?::\d{1,5})?|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\/\d{1,3})?|(?:[0-9A-F]{2}:){15,}[0-9A-F]{2}|[0-9a-f]{40,64})$/i;
  const TABLE_SKIP_ROUTES = ['sites', 'requests', 'logs'];
  const pendingTables = new Set();
  function enhanceTables(root) {
    if (TABLE_SKIP_ROUTES.includes(state.currentRoute)) return;
    const first = !pendingTables.size;
    if (root.closest) { const tb = root.closest('.table-wrap table'); if (tb) pendingTables.add(tb); }
    root.querySelectorAll('.table-wrap table').forEach((tb) => pendingTables.add(tb));
    if (first && pendingTables.size) setTimeout(flushTables, 0);
  }
  const tableFilters = new Map();
  function flushTables() {
    const tables = [...pendingTables].filter((tb) => tb.isConnected);
    pendingTables.clear();
    tables.forEach((table) => {
      const rows = [...table.querySelectorAll(':scope > tbody > tr')];
      const acts = rows.filter((tr) => tr.lastElementChild && tr.lastElementChild.querySelector('.btn, .menu-wrap'));
      if (acts.length && acts.length >= rows.filter((tr) => tr.children.length > 1).length) {
        table.classList.add('has-actions');
        rows.forEach((tr) => { if (tr.lastElementChild && tr.children.length > 1) tr.lastElementChild.classList.add('col-actions'); });
        const th = table.querySelector(':scope > thead > tr > th:last-child');
        if (th) th.classList.add('col-actions');
      }
      table.querySelectorAll(':scope > tbody > tr > td').forEach((td) => {
        if (td.dataset.monoChecked || td.children.length > 1) return;
        td.dataset.monoChecked = '1';
        const v = td.textContent.trim();
        if (!v || !MONO_RE.test(v)) return;
        td.classList.add('mono');
        if (/:.*:.*:/.test(v) && v.length > 40 && !td.querySelector('.copy-btn')) td.insertAdjacentHTML('beforeend', copyHtml(v, 'Copy fingerprint'));
      });
      const wrap = table.closest('.table-wrap');
      if (rows.length < 10 || table.dataset.nofilter !== undefined || !wrap) return;
      let bar = wrap.previousElementSibling && wrap.previousElementSibling.classList.contains('table-toolbar') ? wrap.previousElementSibling : null;
      if (!bar) {
        wrap.insertAdjacentHTML('beforebegin', `<div class="table-toolbar"><input type="search" class="tt-search input-sm" placeholder="${esc(t('Filter rows...'))}" aria-label="${esc(t('Filter rows'))}"></div>`);
        bar = wrap.previousElementSibling;
        const inp = bar.querySelector('input');
        // Tables redrawn by a refresh keep the filter (and focus) of the one they replace.
        const holder = wrap.parentElement && wrap.parentElement.closest('[id]');
        const key = holder ? `${state.currentRoute}#${holder.id}#${table.className}` : '';
        const kept = key && tableFilters.get(key);
        if (kept) {
          inp.value = kept.value;
          if (kept.focused && !(document.activeElement && document.activeElement.isConnected && document.activeElement !== document.body)) inp.focus();
        }
        const remember = () => { if (key) tableFilters.set(key, { value: inp.value, focused: document.activeElement === inp }); };
        inp.addEventListener('input', () => { remember(); filterRows(table, bar); });
        inp.addEventListener('focus', remember);
        inp.addEventListener('blur', () => setTimeout(() => { if (inp.isConnected) remember(); }, 0));
      }
      filterRows(table, bar);
    });
  }
  function filterRows(table, bar) {
    const q = bar.querySelector('input').value.trim().toLowerCase();
    table.querySelectorAll(':scope > tbody > tr').forEach((tr) => { tr.classList.toggle('hidden', Boolean(q) && !tr.textContent.toLowerCase().includes(q)); });
  }

  // Applied to everything drawn on any page or dialog.
  function enhanceUI(root) {
    if (!root || !root.querySelectorAll) return;
    const all = (sel) => (root.matches && root.matches(sel) ? [root] : []).concat([...root.querySelectorAll(sel)]);
    all('select[data-search]').forEach(enhanceSelect);
    all('input[type="password"], input.secret').forEach(enhanceSecret);
    all('input[readonly][data-copyable]').forEach((inp) => {
      if (inp.dataset.copyBound) return;
      inp.dataset.copyBound = '1';
      inp.insertAdjacentHTML('afterend', copyHtml(inp.value));
      inp.addEventListener('input', () => { inp.nextElementSibling.dataset.copy = inp.value; });
    });
    enhanceTables(root);
    all('details.card-fold[id]').forEach((d) => {
      if (d.dataset.foldBound) return;
      d.dataset.foldBound = '1';
      let v = null;
      try { v = window.localStorage.getItem(`cmddy_fold_${d.id}`); } catch { /* storage blocked */ }
      if (v !== null) d.open = v === '1';
    });
  }

  document.addEventListener('toggle', (e) => {
    const d = e.target;
    if (d.matches && d.matches('details.card-fold[id]')) { try { window.localStorage.setItem(`cmddy_fold_${d.id}`, d.open ? '1' : '0'); } catch { /* storage blocked */ } }
  }, true);
  document.addEventListener('click', (e) => {
    const copy = e.target.closest('.copy-btn');
    if (copy) {
      e.preventDefault();
      const done = () => Toast.show(t('Copied'), 'success', 1800);
      if (navigator.clipboard) navigator.clipboard.writeText(copy.dataset.copy || '').then(done).catch(() => Toast.show(t('Copy failed'), 'error'));
      return;
    }
    const btn = e.target.closest('.info-btn, .badge-more');
    if (btn) {
      e.preventDefault();
      e.stopPropagation();
      if (popFor === btn && popPinned) hidePop(); else showPop(btn, popContent(btn), true);
      return;
    }
    if (popEl && !popEl.contains(e.target)) hidePop();
  });
  document.addEventListener('pointerover', (e) => {
    const btn = e.target.closest && e.target.closest('.info-btn');
    if (btn && e.pointerType === 'mouse' && !popPinned) showPop(btn, popContent(btn), false);
  });
  document.addEventListener('pointerout', (e) => {
    const btn = e.target.closest && e.target.closest('.info-btn');
    if (btn && popFor === btn && !popPinned && !btn.contains(e.relatedTarget)) hidePop();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && popEl && !popEl.classList.contains('hidden')) { hidePop(); } });
  window.addEventListener('resize', hidePop);
  window.addEventListener('scroll', (e) => {
    if (!popEl || popEl.classList.contains('hidden') || popEl.contains(e.target)) return;
    if (popFor && popFor.isConnected) placePop(popFor); else hidePop();
  }, true);

  // Async actions: the clicked button is disabled with a spinner until the request ends,
  // so a save can't be sent twice (every page except Sites & Routes, which keeps its own).
  let busyBtn = null;
  let busyAt = 0;
  document.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    busyBtn = b && !b.closest('.menu-pop, .info-btn, .copy-btn, .secret-toggle, .tab-btn') ? b : null;
    busyAt = Date.now();
  }, true);
  function markBusy(method) {
    const b = busyBtn;
    busyBtn = null;
    if (!b || Date.now() - busyAt > 1500 || method === 'GET' || state.currentRoute === 'sites' || !b.isConnected || b.disabled) return () => {};
    b.disabled = true;
    b.classList.add('btn-busy');
    b.setAttribute('aria-busy', 'true');
    return () => { b.disabled = false; b.classList.remove('btn-busy'); b.removeAttribute('aria-busy'); };
  }

  // Unsaved changes: forms marked data-track-dirty become dirty when the user edits a field
  // in them, and warn before navigation and page unload until a save succeeds.
  function trackDirty(form) {
    if (!form) return;
    form.dataset.trackDirty = '1';
    delete form.dataset.dirty;
  }
  function dirtyForms() { return [...document.querySelectorAll('[data-track-dirty][data-dirty="1"]')]; }
  function resetDirty() { document.querySelectorAll('[data-track-dirty][data-dirty]').forEach((f) => { delete f.dataset.dirty; }); }
  ['input', 'change'].forEach((ev) => document.addEventListener(ev, (e) => {
    if (!e.isTrusted || !e.target.closest) return;
    const f = e.target.closest('[data-track-dirty]');
    if (f && !e.target.closest('[data-nodirty], .tt-search, .ss-input')) f.dataset.dirty = '1';
  }, true));
  window.addEventListener('beforeunload', (e) => { if (dirtyForms().length) { e.preventDefault(); e.returnValue = ''; } });
  // Resolves true when there is nothing unsaved or the user chose to discard it.
  async function leaveDirty() {
    if (!dirtyForms().length) return true;
    const ok = await confirmAction('You have unsaved changes. Leave without saving them?', { title: 'Unsaved Changes', ok: 'Leave', danger: true });
    if (ok) resetDirty();
    return ok;
  }

  // ========== Stackable overlays ==========
  let overlayZ = 200;
  const overlayStack = [];
  function openOverlay(title, html, opts = {}) {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.style.zIndex = String(++overlayZ);
    overlay.innerHTML = `
      <div class="modal-card ${opts.large ? 'modal-lg' : ''} ${opts.xl ? 'modal-xl' : ''}">
        <div class="modal-header">
          <h3>${title}</h3>
          <button type="button" class="btn btn-ghost btn-icon modal-x" title="Close">&times;</button>
        </div>
        <div class="modal-body">${html}</div>
      </div>`;
    document.body.appendChild(overlay);
    overlayStack.push(overlay);
    const saveTracker = pinFooter(overlay, opts);
    const close = () => {
      const i = overlayStack.indexOf(overlay);
      if (i >= 0) overlayStack.splice(i, 1);
      overlay.remove();
      document.removeEventListener('keydown', onKey);
      if (opts.onClose) opts.onClose();
    };
    // User-initiated closing (X, Escape, backdrop) can be refused with opts.canClose.
    const tryClose = () => { if (!opts.canClose || opts.canClose()) close(); };
    const onKey = (e) => {
      if (e.key === 'Escape' && overlay === overlayStack[overlayStack.length - 1]) tryClose();
    };
    document.addEventListener('keydown', onKey);
    overlay.querySelector('.modal-x').onclick = tryClose;
    overlay.addEventListener('mousedown', (e) => {
      if (e.target === overlay && !opts.sticky) tryClose();
    });
    return {
      el: overlay, close, $: (sel) => overlay.querySelector(sel), $$: (sel) => overlay.querySelectorAll(sel),
      // markClean: the current values become the new baseline (after an async fill-in).
      markClean: () => saveTracker.reset(),
      isDirty: () => saveTracker.dirty(),
    };
  }

  // Dialog footers: the form's last .modal-footer moves to a footer fixed under the scrolling
  // body, so Save and Cancel are always visible. Elements marked data-footer-left (presets)
  // go to its left side. The Save (submit) button is only enabled once something changed.
  let footerSeq = 0;
  function formState(root) {
    return Array.from(root.querySelectorAll('input, select, textarea'))
      .filter((el) => el.type !== 'file' && !el.hasAttribute('data-nodirty'))
      .map((el) => (el.type === 'checkbox' || el.type === 'radio' ? (el.checked ? '1' : '0') : el.value))
      .join('\u0001') + '|' + root.querySelectorAll('input, select, textarea').length;
  }
  function pinFooter(overlay, opts) {
    const none = { reset: () => {}, dirty: () => false };
    const card = overlay.querySelector('.modal-card');
    const body = overlay.querySelector('.modal-body');
    const footers = Array.from(body.querySelectorAll('.modal-footer'));
    const src = footers[footers.length - 1];
    if (!src || opts.inlineFooter) return none;
    const form = src.closest('form');
    if (form && !form.id) form.id = `ovform-${++footerSeq}`;
    const bar = document.createElement('div');
    bar.className = 'modal-footer modal-footer-fixed';
    const left = document.createElement('div');
    left.className = 'footer-left';
    const right = document.createElement('div');
    right.className = 'footer-right';
    body.querySelectorAll('[data-footer-left]').forEach((el) => left.appendChild(el));
    while (src.firstChild) right.appendChild(src.firstChild);
    src.remove();
    bar.appendChild(left);
    bar.appendChild(right);
    card.appendChild(bar);
    const submits = form ? Array.from(right.querySelectorAll('button[type="submit"]')) : [];
    submits.forEach((b) => b.setAttribute('form', form.id));
    if (!submits.length || opts.alwaysSave) return none;
    // Baseline after the dialog's own setup code has run.
    let base = null;
    const check = () => {
      if (base === null) return;
      const dirty = formState(overlay) !== base;
      submits.forEach((b) => {
        b.disabled = !dirty;
        b.title = dirty ? '' : 'Nothing has changed yet';
      });
    };
    const reset = () => { base = formState(overlay); check(); };
    const dirty = () => base !== null && formState(overlay) !== base;
    setTimeout(reset, 0);
    const later = () => setTimeout(check, 0);
    ['input', 'change', 'click', 'keyup'].forEach((ev) => overlay.addEventListener(ev, later, true));
    new window.MutationObserver(later).observe(body, { childList: true, subtree: true });
    return { reset, dirty };
  }

  function anyOverlayOpen() {
    return overlayStack.length > 0;
  }

  // In-app confirmation and question dialogs (same look as every other dialog).
  // confirmAction resolves true when confirmed; destructive actions get a red button.
  const CONFIRM_VERBS = ['Delete', 'Remove', 'Forget', 'Reset', 'Stop', 'Restore', 'Re-issue', 'Switch', 'Apply', 'Fill', 'Make', 'Put', 'Create', 'Use', 'Download'];
  function confirmAction(message, opts = {}) {
    const first = String(message).split(/[\s?]/)[0];
    const verb = CONFIRM_VERBS.find((v) => v.toLowerCase() === first.toLowerCase());
    const danger = opts.danger ?? /^(Delete|Remove|Forget|Reset|Stop|Re-issue)$/i.test(first);
    const ok = opts.ok || verb || 'Continue';
    return new Promise((resolve) => {
      let done = false;
      const finish = (v) => { if (!done) { done = true; resolve(v); } };
      const ov = openOverlay(esc(opts.title || 'Please confirm'), `
        <p class="confirm-text">${esc(message).replace(/\n/g, '<br>')}</p>${opts.target ? `<p class="confirm-target"><strong>${esc(opts.target)}</strong></p>` : ''}
        <div class="modal-footer"><button type="button" class="btn btn-secondary" data-act="no">Cancel</button>
          <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-act="yes">${esc(ok)}</button></div>`,
      { onClose: () => finish(false) });
      ov.$('[data-act="no"]').onclick = () => { finish(false); ov.close(); };
      ov.$('[data-act="yes"]').onclick = () => { finish(true); ov.close(); };
      ov.$('[data-act="yes"]').focus();
    });
  }

  // promptText resolves the entered text, or null when cancelled.
  function promptText(message, value = '', opts = {}) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (v) => { if (!done) { done = true; resolve(v); } };
      const ov = openOverlay(esc(opts.title || message), `
        <form class="prompt-form">
          <div class="form-group"><label for="pt-input">${esc(message)}</label>
            <input type="text" id="pt-input" value="${esc(value)}" ${opts.placeholder ? `placeholder="${esc(opts.placeholder)}"` : ''} autocomplete="off"></div>
          <div class="modal-footer"><button type="button" class="btn btn-secondary" data-act="no">Cancel</button>
            <button type="submit" class="btn btn-primary">${esc(opts.ok || 'OK')}</button></div>
        </form>`, { onClose: () => finish(null), alwaysSave: true });
      const input = ov.$('#pt-input');
      ov.$('[data-act="no"]').onclick = () => { finish(null); ov.close(); };
      ov.$('form').onsubmit = (e) => { e.preventDefault(); finish(input.value); ov.close(); };
      input.focus();
      input.select();
    });
  }

  function showOutput(title, text) {
    openOverlay(esc(title), `<pre class="log-viewer output-pre">${esc(text || '(no output)')}</pre>`, { large: true });
  }

  // ========== API Client ==========
  const API = {
    async request(method, path, body) {
      const opts = { method, headers: {}, credentials: 'same-origin' };
      if (body !== undefined) {
        opts.headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body);
      }
      const unbusy = markBusy(method);
      let res;
      try { res = await fetch(path, opts); } finally { unbusy(); }
      if (res.ok && method !== 'GET') resetDirty();
      if (res.status === 401 && path !== '/api/login') {
        showLogin();
        throw new Error('Authentication required');
      }
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = { raw: text };
      }
      if (!res.ok) {
        const err = new Error((data && (data.error || data.message)) || `Request failed (${res.status})`);
        err.data = data;
        err.status = res.status;
        throw err;
      }
      return data;
    },
    get: (p) => API.request('GET', p),
    post: (p, b) => API.request('POST', p, b),
    put: (p, b) => API.request('PUT', p, b),
    del: (p) => API.request('DELETE', p),
    async download(path, fallbackName) {
      const res = await fetch(path, { credentials: 'same-origin' });
      if (res.status === 401) { showLogin(); throw new Error('Authentication required'); }
      if (!res.ok) {
        let msg = `Download failed (${res.status})`;
        try { const d = await res.json(); if (d && d.error) msg = d.error; } catch {}
        throw new Error(msg);
      }
      const blob = await res.blob();
      let name = fallbackName || 'download';
      const cd = res.headers.get('Content-Disposition') || '';
      const m = cd.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
      if (m) name = decodeURIComponent(m[1]);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    },
  };

  // Apply the generated configuration to Caddy (reload, or start when stopped).
  // Unless turned off, a review of the changes (diff + validation) is shown first.
  async function applyConfig(btn, opts = {}) {
    if (!opts.direct && localStorage.getItem('cmddy_review_apply') !== '0') return reviewAndApply();
    const label = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Applying...'; }
    try {
      let res;
      try {
        res = await API.post('/api/caddy/reload', opts.allowMissing ? { allow_missing: true } : {});
      } catch (e) {
        if (!(e.status === 409 && e.data && e.data.code === 'missing_plugins')) throw e;
        const choice = await missingPluginsDialog(e.data.missing);
        if (choice === 'build') { buildMissingPlugins(e.data.missing); return false; }
        if (choice !== 'apply') return false;
        await API.post('/api/caddy/reload', { allow_missing: true });
        Toast.show('Applied without the features this Caddy build can\'t run. The dashboard shows what is left out.', 'warning', 9000);
        loadMissingBanner();
        return true;
      }
      Toast.show(res && res.status === 'started' ? 'Caddy started with the new configuration' : 'Configuration applied and Caddy reloaded', 'success');
      loadMissingBanner();
      return true;
    } catch (e) {
      Toast.show(e.message, 'error', 8000);
      if (e.data && e.data.output) showOutput('Caddy rejected the configuration', e.data.output);
      return false;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = label; }
      refreshTopbarStatus();
      if (state.currentRoute === 'sites') loadSitesList();
    }
  }

  // ---------- web application firewall (host, route) ----------
  const WAF_MODES = { off: 'Off', detect: 'Detect only (log, never block)', block: 'Block attacks' };
  function wafFieldsetHtml(p, w, inheritLabel) {
    w = w || {};
    const o = (v, l, cur) => `<option value="${v}"${(cur || '') === v ? ' selected' : ''}>${esc(l)}</option>`;
    const wafOn = w.mode === 'detect' || w.mode === 'block';
    return `<fieldset class="fieldset http-only" ${needsAttr('waf', state.caps.waf)}>
      <legend>Web application firewall ${state.caps.waf ? '' : needsBadge('waf', false)}</legend>
      <p class="muted small">Coraza with the OWASP Core Rule Set inspects requests for SQL injection, cross-site scripting, path traversal and other attacks.${state.caps.waf ? '' : (wafOn ? ' The firewall is left out of the Caddyfile until Caddy includes the plugin; you can still turn it off here.' : ' Turned off until Caddy includes the plugin (Build Center).')}</p>
      <fieldset class="plain-fieldset" ${pluginGate('waf', wafOn)}>
      <div class="form-row">
        <div class="form-group"><label>Firewall</label><select id="${p}-waf-mode">${o('', inheritLabel, w.mode === 'inherit' ? '' : w.mode)}${Object.entries(WAF_MODES).map(([k, l]) => o(k, l, w.mode)).join('')}</select></div>
        <div class="form-group ${p}-waf-own"><label>Paranoia level</label><select id="${p}-waf-pl">${o('0', 'Inherit', String(w.paranoia || 0))}${[1, 2, 3, 4].map((n) => o(String(n), `${n}${n === 1 ? ' (fewest false alarms)' : n === 4 ? ' (strictest)' : ''}`, String(w.paranoia || 0))).join('')}</select></div>
        <div class="form-group ${p}-waf-own"><label>Anomaly threshold <span class="muted small">(0 = inherit; CRS default 5)</span></label><input type="number" id="${p}-waf-th" min="0" max="1000" value="${Number(w.anomaly_threshold || 0)}"></div>
      </div>
      <div class="form-row ${p}-waf-own">
        <div class="form-group"><label>Turn off rules <span class="muted small">(ids or ranges, e.g. 942100 920300-920350; empty = inherit)</span></label><input type="text" id="${p}-waf-ex" value="${esc(w.exclude_rules || '')}" class="code-input"></div>
      </div>
      <div class="form-group ${p}-waf-own"><label>Extra directives <span class="muted small">(SecLang, added after the rules; empty = inherit)</span></label><textarea id="${p}-waf-dir" rows="2" class="code-input">${esc(w.directives || '')}</textarea></div>
      </fieldset>
    </fieldset>`;
  }
  function bindWAF(root, p) {
    const q = (sel) => root.querySelector(sel);
    const sync = () => root.querySelectorAll(`.${p}-waf-own`).forEach((el) => el.classList.toggle('hidden', q(`#${p}-waf-mode`).value === 'off'));
    if (q(`#${p}-waf-mode`)) { q(`#${p}-waf-mode`).onchange = sync; sync(); }
  }
  function readWAF(root, p) {
    const q = (sel) => root.querySelector(sel);
    if (!q(`#${p}-waf-mode`)) return undefined;
    return { mode: q(`#${p}-waf-mode`).value, paranoia: Number(q(`#${p}-waf-pl`).value) || 0, anomaly_threshold: Number(q(`#${p}-waf-th`).value) || 0,
      exclude_rules: q(`#${p}-waf-ex`).value.trim(), directives: q(`#${p}-waf-dir`).value };
  }
  const wafGlobalLabel = () => (state.wafGlobal ? `Global default (${(WAF_MODES[state.wafGlobal.mode] || state.wafGlobal.mode).toLowerCase()})` : 'Global default');

  async function loadWAFCard(editable) {
    const el = document.getElementById('thr-waf-card');
    if (!el) return;
    let d;
    try { d = await API.get('/api/threat/waf'); } catch (e) { el.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    const w = d.settings;
    const o = (v, l, cur) => `<option value="${v}"${String(cur) === String(v) ? ' selected' : ''}>${esc(l)}</option>`;
    const rows = d.hosts.map((h) => `<tr><td>${esc(h.name)}</td><td>${h.mode === 'off' ? '<span class="badge badge-muted">off</span>' : `<span class="badge ${h.mode === 'block' ? 'badge-accent' : 'badge-warning'}">${esc(WAF_MODES[h.mode] || h.mode)}</span>`}</td>
      <td class="muted small">${h.inherits ? 'global default' : 'set on the host'}${h.routes_own ? `, ${h.routes_own} route${h.routes_own === 1 ? '' : 's'} with their own` : ''}</td></tr>`).join('');
    el.innerHTML = `<div class="card-header"><div><h3>Web Application Firewall ${needsBadge('waf', d.available)}</h3>
        <p class="muted">Coraza with the OWASP Core Rule Set. These are the defaults: each host inherits them or sets its own (host editor → Threat Blocking), and each route inherits its host's or sets its own. Start with <strong>Detect only</strong>, check the logs for false alarms, then switch to <strong>Block</strong>.</p></div></div>
      <fieldset class="plain-fieldset" ${editable && d.available ? '' : 'disabled'}>
      <div class="form-row">
        <div class="form-group"><label>Default for Hosts</label><select id="waf-mode">${Object.entries(WAF_MODES).map(([k, l]) => o(k, l, w.mode)).join('')}</select></div>
        <div class="form-group"><label>Paranoia Level</label><select id="waf-pl">${[1, 2, 3, 4].map((n) => o(n, String(n), w.paranoia)).join('')}</select></div>
        <div class="form-group"><label>Anomaly Threshold</label><input type="number" id="waf-th" min="1" max="1000" value="${Number(w.anomaly_threshold)}"></div>
      </div>
      <div class="form-group"><label>Turn Off Rules Everywhere <button type="button" class="info-btn" data-info="Ids or ranges" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="waf-ex" class="code-input" value="${esc(w.exclude_rules || '')}"></div>
      <div class="form-group"><label>Extra Directives <button type="button" class="info-btn" data-info="SecLang" aria-label="More information" aria-expanded="false">&#9432;</button></label><textarea id="waf-dir" rows="2" class="code-input">${esc(w.directives || '')}</textarea></div>
      ${editable && d.available ? '<div class="form-actions"><button type="button" class="btn btn-primary" id="waf-save">Save firewall defaults</button></div>' : ''}
      </fieldset>
      ${rows ? `<h4>Hosts</h4><div class="table-wrap"><table class="table"><thead><tr><th>Host</th><th>Firewall</th><th>Set by</th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}`;
    const sv = el.querySelector('#waf-save');
    if (sv) {
      sv.onclick = async () => {
        try {
          const r = await API.put('/api/threat/waf', { mode: el.querySelector('#waf-mode').value, paranoia: Number(el.querySelector('#waf-pl').value), anomaly_threshold: Number(el.querySelector('#waf-th').value),
            exclude_rules: el.querySelector('#waf-ex').value, directives: el.querySelector('#waf-dir').value });
          state.wafGlobal = r.settings;
          Toast.show('Firewall defaults saved (pending apply)', 'success');
          refreshTopbarStatus();
          loadWAFCard(editable);
        } catch (e) { Toast.show(e.message, 'error'); }
      };
    }
  }

  // ---------- Firewall events: why a request was blocked, and false-positive exclusions ----------
  const wafEvents = { blocked: false };
  async function loadWAFEvents() {
    const el = document.getElementById('thr-waf-events');
    if (!el) return;
    let d;
    try { d = await API.get(`/api/threat/waf/events${wafEvents.blocked ? '?blocked=1' : ''}`); } catch (e) { el.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    const events = d.events || [];
    const excl = d.exclusions || [];
    const scoring = (e) => (e.rules || []).filter((r) => r.scoring);
    const action = (e) => (e.blocked ? '<span class="badge badge-danger">Blocked</span>' : '<span class="badge badge-warning">Detected</span>');
    const evRows = events.map((e, i) => `<tr>
        <td class="nowrap small">${esc(formatTime(e.time))}</td>
        <td>${esc(e.host_name || (e.host_id ? `#${e.host_id}` : '—'))}</td>
        <td class="mono small">${esc(e.client_ip || '')}</td>
        <td class="mono small waf-uri" title="${esc(e.uri || '')}">${esc(e.uri || '')}</td>
        <td>${action(e)} <span class="muted small">score ${Number(e.score) || 0}</span></td>
        <td class="small">${scoring(e).map((r) => `<span class="badge badge-muted" title="${esc(r.msg)}">${Number(r.id)}</span>`).join(' ')}</td>
        <td><button type="button" class="btn btn-secondary btn-sm waf-explain" data-i="${i}">Explain</button></td></tr>`).join('');
    const top = (d.top_rules || []).map((r) => `<li><span class="mono">${Number(r.id)}</span> ${esc(r.msg)} ${r.category ? `<span class="muted small">(${esc(r.category)})</span>` : ''} <strong>${formatNum(r.count)}</strong></li>`).join('');
    const exRows = excl.map((x) => `<tr>
        <td class="mono">${Number(x.rule_id)}</td>
        <td>${x.host_id ? esc(x.host_name || `#${x.host_id}`) : '<em>Every host</em>'}</td>
        <td class="mono small">${x.path ? `${esc(x.path)}…` : '<span class="muted">all paths</span>'}</td>
        <td class="mono small">${x.variable ? esc(x.variable) : '<span class="muted">whole rule</span>'}</td>
        <td class="small">${esc(x.note || '')}<div class="muted small">${esc(x.created_by || '')} ${esc(formatTime(x.created_at))}</div></td>
        <td>${x.can_edit ? `<button type="button" class="btn btn-danger btn-sm waf-ex-del" data-id="${Number(x.id)}">Remove</button>` : ''}</td></tr>`).join('');
    el.innerHTML = `<div class="card-header"><div><h3>Firewall Events</h3>
        <p class="muted">Requests the firewall scored since CMDdy started (the last 1,000). <strong>Explain</strong> shows which rules matched and why; if the request was legitimate, add a narrow exclusion from there.</p></div>
        <div class="btn-row"><label class="small"><input type="checkbox" id="waf-ev-blocked" ${wafEvents.blocked ? 'checked' : ''}> Blocked Only</label>
        <button type="button" class="btn btn-secondary btn-sm" id="waf-ev-refresh">Refresh</button></div></div>
      ${events.length ? `${top ? `<h4>Most Frequent Rules</h4><ul class="plain-list">${top}</ul>` : ''}
        <div class="table-wrap"><table class="table"><thead><tr><th>Time</th><th>Host</th><th>Client</th><th>Request</th><th>Result</th><th>Rules</th><th></th></tr></thead><tbody>${evRows}</tbody></table></div>`
    : `<p class="muted">${d.available ? 'No firewall events yet. Hosts with the firewall in Detect only or Block mode show their matches here.' : 'The running Caddy has no firewall plugin.'}</p>`}
      <h4>Rule Exclusions</h4>
      ${excl.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Rule</th><th>Host</th><th>Path</th><th>Variable</th><th>Note</th><th></th></tr></thead><tbody>${exRows}</tbody></table></div>`
    : '<p class="muted">None. Exclusions you add from an event appear here and take effect on Apply.</p>'}`;
    el.querySelector('#waf-ev-refresh').onclick = loadWAFEvents;
    el.querySelector('#waf-ev-blocked').onchange = (ev) => { wafEvents.blocked = ev.target.checked; loadWAFEvents(); };
    el.querySelectorAll('.waf-explain').forEach((b) => { b.onclick = () => explainWAFEvent(events[Number(b.dataset.i)]); });
    el.querySelectorAll('.waf-ex-del').forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        try {
          await API.del(`/api/threat/waf/exclusions/${b.dataset.id}`);
          Toast.show('Exclusion removed (pending apply)', 'success');
          refreshTopbarStatus();
          loadWAFEvents();
        } catch (e) { Toast.show(e.message, 'error'); b.disabled = false; }
      };
    });
  }

  function explainWAFEvent(e) {
    if (!e) return;
    const rules = (e.rules || []).filter((r) => r.scoring);
    const thr = state.wafGlobal ? Number(state.wafGlobal.anomaly_threshold) : 0;
    const why = e.blocked
      ? `The request reached an anomaly score of <strong>${Number(e.score) || 0}</strong>, at or above the host's threshold, so the firewall answered 403.`
      : `The request scored <strong>${Number(e.score) || 0}</strong>. It was let through: the host is in Detect only mode, or the score stayed under its threshold${thr ? ` (global default ${thr})` : ''}.`;
    const ruleHtml = rules.map((r, i) => `<div class="waf-rule">
        <div><span class="badge badge-muted mono">${Number(r.id)}</span> <strong>${esc(r.msg)}</strong> ${r.category ? `<span class="muted small">${esc(r.category)}</span>` : ''} ${r.severity ? `<span class="badge badge-info">${esc(r.severity)}</span>` : ''}</div>
        ${r.variable ? `<div class="small">Matched in <span class="mono">${esc(r.variable)}</span></div>` : ''}
        ${r.data ? `<div class="mono small waf-data">${esc(r.data)}</div>` : ''}
        ${e.can_exclude ? `<button type="button" class="btn btn-secondary btn-sm waf-fp" data-i="${i}">This was a false positive</button>` : ''}
        <div class="waf-fp-form" id="waf-fp-${i}"></div></div>`).join('');
    const ov = openOverlay('Why the firewall matched this request', `
      <p><span class="mono">${esc(e.uri || '')}</span> from <span class="mono">${esc(e.client_ip || '')}</span> on ${esc(e.host_name || 'an unknown host')}, ${esc(formatTime(e.time))}.</p>
      <p>${why}</p>
      ${rules.length ? `<h4>Rules That Added to the Score</h4>${ruleHtml}` : '<p class="muted">No scoring rule was logged for this request.</p>'}
      <p class="muted small">Only add an exclusion when the request was legitimate. The narrowest one (this host, this path, this variable) keeps the rule working everywhere else.</p>`, { large: true });
    ov.$$('.waf-fp').forEach((b) => {
      b.onclick = () => {
        const r = rules[Number(b.dataset.i)];
        const box = ov.$(`#waf-fp-${b.dataset.i}`);
        b.classList.add('hidden');
        box.innerHTML = `<div class="form-row">
            <div class="form-group"><label>Where</label><select class="waf-fp-host">${e.host_id ? `<option value="${Number(e.host_id)}">${esc(e.host_name || 'This host')} only</option>` : ''}<option value="0">Every host</option></select></div>
            <div class="form-group"><label>Paths Starting With <button type="button" class="info-btn" data-info="Empty: all paths" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" class="waf-fp-path mono" value="${esc(e.suggested_path || '')}"></div>
            <div class="form-group"><label>Only For <button type="button" class="info-btn" data-info="Empty: the whole rule" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" class="waf-fp-var mono" value="${esc(r.variable || '')}" placeholder="ARGS:name"></div>
          </div>
          <div class="form-group"><label>Note</label><input type="text" class="waf-fp-note" placeholder="Why this is safe"></div>
          <div class="btn-row"><button type="button" class="btn btn-primary btn-sm waf-fp-add">Add exclusion for rule ${Number(r.id)}</button>
          <button type="button" class="btn btn-ghost btn-sm waf-fp-cancel">Cancel</button></div>`;
        box.querySelector('.waf-fp-cancel').onclick = () => { box.innerHTML = ''; b.classList.remove('hidden'); };
        box.querySelector('.waf-fp-add').onclick = async (btn) => {
          btn.target.disabled = true;
          try {
            await API.post('/api/threat/waf/exclusions', {
              rule_id: Number(r.id), host_id: Number(box.querySelector('.waf-fp-host').value),
              path: box.querySelector('.waf-fp-path').value.trim(), variable: box.querySelector('.waf-fp-var').value.trim(),
              note: box.querySelector('.waf-fp-note').value.trim(),
            });
            Toast.show(`Exclusion for rule ${Number(r.id)} added (pending apply)`, 'success');
            refreshTopbarStatus();
            box.innerHTML = '<p class="small">Added. It takes effect when you apply the configuration.</p>';
            loadWAFEvents();
          } catch (err) { Toast.show(err.message, 'error', 7000); btn.target.disabled = false; }
        };
      };
    });
  }

  // ---------- live traffic (WebSocket, one sample per second) ----------
  const live = { ws: null, samples: [], hover: false, retry: null };
  function closeLiveSocket() {
    if (live.retry) { window.clearTimeout(live.retry); live.retry = null; }
    if (live.ws) { const w = live.ws; live.ws = null; w.onclose = null; w.close(); }
  }
  function openLiveSocket() {
    closeLiveSocket();
    live.samples = [];
    const status = (t) => { const el = document.getElementById('live-status'); if (el) el.textContent = t; };
    let w;
    try { w = new window.WebSocket(`${window.location.protocol === 'https:' ? 'wss' : 'ws'}://${window.location.host}/api/stats/live`); } catch { status('Live updates are not available in this browser.'); return; }
    live.ws = w;
    w.onopen = () => status('Updates every second. Hover a chart to pause it.');
    w.onmessage = (ev) => {
      let m;
      try { m = JSON.parse(ev.data); } catch { return; }
      if (m.history) live.samples = m.history;
      if (m.sample) { live.samples.push(m.sample); if (live.samples.length > 300) live.samples.shift(); }
      renderLive();
    };
    w.onclose = () => {
      if (live.ws !== w) return;
      live.ws = null;
      if (state.currentRoute !== 'dashboard') return;
      status('Connection lost. Reconnecting...');
      live.retry = setTimeout(() => { if (state.currentRoute === 'dashboard') openLiveSocket(); }, 3000);
    };
  }
  function renderLive() {
    const tiles = document.getElementById('live-tiles');
    if (!tiles) { closeLiveSocket(); return; }
    const last = live.samples[live.samples.length - 1];
    const rate = (n) => (n >= 100 ? Math.round(n).toLocaleString() : (Math.round(n * 10) / 10).toLocaleString());
    const bps = (n) => `${fmtBytes(Math.round(n))}/s`;
    if (last) {
      tiles.morphHTML = last.up ? [
        ['Requests/s', rate(last.rps)], ['In flight', formatNum(last.in_flight)], ['Connections', formatNum(last.conns)],
        ['Sent to clients', bps(last.tx_bps)], ['Received', bps(last.rx_bps)],
      ].map(([k, v]) => `<div class="stat-tile"><span class="muted small">${k}</span><strong>${esc(v)}</strong></div>`).join('')
        : '<p class="muted">Caddy\'s metrics can\'t be read (is Caddy running?).</p>';
    }
    if (live.hover || live.samples.length < 2) return;
    const rpsSeries = [{ key: 'rps', label: 'Requests/s', color: CH.blue, type: 'line', fmt: rate }];
    const bwSeries = [
      { key: 'tx_bps', label: 'Sent to clients', color: CH.blue, type: 'line', fmt: bps },
      { key: 'rx_bps', label: 'Received', color: CH.aqua, type: 'line', fmt: bps },
    ];
    const draw = (boxId, id, series, fmt, title) => {
      const box = document.getElementById(boxId);
      if (!box) return;
      box.morphHTML = timeChart(id, live.samples, 's', series, fmt, { height: 150, title });
      bindTimeChart(box, id, live.samples, 's', series, fmt);
      const svg = box.querySelector('svg');
      if (svg.liveBound) return;
      svg.liveBound = true;
      svg.addEventListener('mouseenter', () => { live.hover = true; });
      svg.addEventListener('mouseleave', () => { live.hover = false; renderLive(); });
    };
    draw('live-rps-box', 'live-rps', rpsSeries, rate, 'Requests per second, last 5 minutes');
    draw('live-bw-box', 'live-bw', bwSeries, bps, 'Bandwidth, last 5 minutes');
  }

  // ---------- features the selected Caddy build can't run ----------
  function missingListHtml(missing) {
    return `<ul class="missing-list">${missing.map((m) => `<li><strong>${esc(m.name)}</strong> <span class="mono small">${esc(m.module)}</span>
      ${(m.used_by || []).length ? `<div class="muted small">Used by: ${m.used_by.map(esc).join(', ')}</div>` : ''}</li>`).join('')}</ul>`;
  }

  // Asks what to do when configured features need plugins Caddy lacks: 'build', 'apply' or null.
  function missingPluginsDialog(missing) {
    return new Promise((resolve) => {
      let choice = null;
      const ov = openOverlay('This Caddy build is missing plugins', `
        <p>These configured features need plugins that the selected Caddy executable doesn't include:</p>
        ${missingListHtml(missing)}
        <p class="muted small">You can build a Caddy that includes them (Build Center), or apply now with these features left out. Leaving them out keeps every setting: they come back as soon as a Caddy with the plugins is in use.</p>
        <div class="form-actions">
          ${isAdmin() ? '<button type="button" class="btn btn-primary" id="mp-build">Build Caddy with these plugins</button>' : ''}
          <button type="button" class="btn btn-warning" id="mp-apply">Apply without these features</button>
          <button type="button" class="btn btn-ghost" id="mp-cancel">Cancel</button>
        </div>
        ${isAdmin() ? '' : '<p class="muted small">Only an admin can build Caddy.</p>'}`, { onClose: () => resolve(choice) });
      const done = (c) => { choice = c; ov.close(); };
      const b = ov.el.querySelector('#mp-build');
      if (b) b.onclick = () => done('build');
      ov.el.querySelector('#mp-apply').onclick = () => done('apply');
      ov.el.querySelector('#mp-cancel').onclick = () => done(null);
    });
  }

  async function buildMissingPlugins(missing) {
    try {
      const r = await API.post('/api/plugins/ensure', { modules: missing.map((m) => m.module) });
      Toast.show(r.added.length ? `Added ${r.added.length} plugin${r.added.length === 1 ? '' : 's'} to the build. Building Caddy...` : 'Building Caddy...', 'info', 6000);
      window.location.hash = '#/build/autobuild';
    } catch (e) { Toast.show(e.message, 'error'); }
  }

  // The large dashboard warning while the running configuration lacks features.
  async function loadMissingBanner() {
    const el = document.getElementById('dash-missing');
    if (!el) return;
    let d;
    try { d = await API.get('/api/caddy/missing-plugins'); } catch { return; }
    if (!d.missing || !d.missing.length) { el.innerHTML = ''; el.classList.add('hidden'); return; }
    el.classList.remove('hidden');
    el.innerHTML = `<div class="missing-banner" role="alert">
        <div class="missing-banner-head"><span class="missing-banner-icon" aria-hidden="true">&#9888;</span>
          <div><h3>Not All Configured Features Are Running</h3>
          <p>The Caddy executable in use (<span class="mono small">${esc(d.caddy_bin || '')}</span>) lacks ${d.missing.length === 1 ? 'a plugin' : `${d.missing.length} plugins`}, so ${d.missing.length === 1 ? 'this feature is' : 'these features are'} left out of the running Caddyfile. The settings are kept and take effect once a Caddy with the plugins is in use.</p></div></div>
        ${missingListHtml(d.missing)}
        <div class="form-actions">${isAdmin() ? '<button type="button" class="btn btn-primary" id="dash-missing-build">Build Caddy with these plugins</button>' : ''}<a class="btn btn-secondary" href="#/build">Open Build Center</a></div>
      </div>`;
    const b = el.querySelector('#dash-missing-build');
    if (b) b.onclick = () => buildMissingPlugins(d.missing);
  }

  // ---------- diff view ----------
  function diffHtml(d, opts = {}) {
    const lines = (d && d.lines) || [];
    if (!lines.length) return `<p class="muted">${esc(opts.empty || 'No differences.')}</p>`;
    return `<div class="diff-view">${lines.map((l) => {
      if (l.op === '~') return `<div class="diff-line diff-skip">&#8943; ${esc(l.text)}</div>`;
      const cls = l.op === '+' ? 'diff-add' : (l.op === '-' ? 'diff-del' : 'diff-same');
      const num = l.op === '+' ? l.b : l.a;
      return `<div class="diff-line ${cls}"${l.host ? ` data-host="${Number(l.host)}"` : ''}><span class="diff-num">${num || ''}</span><span class="diff-op">${l.op === ' ' ? '&nbsp;' : esc(l.op)}</span><span class="diff-text">${diffMarked(l.text, l.marks) || '&nbsp;'}</span></div>`;
    }).join('')}</div>`;
  }

  // Highlights the changed words of a line ([start, end) in code points, from the server).
  function diffMarked(text, marks) {
    if (!marks || !marks.length) return esc(text);
    const chars = Array.from(text || '');
    let out = '', at = 0;
    for (const [a, b] of marks) {
      out += esc(chars.slice(at, a).join('')) + `<mark class="diff-word">${esc(chars.slice(a, b).join(''))}</mark>`;
      at = b;
    }
    return out + esc(chars.slice(at).join(''));
  }

  // Shows what Apply will change (hosts, Caddyfile diff) and whether Caddy accepts it.
  async function reviewAndApply() {
    let d;
    try { d = await API.get('/api/caddyfile/diff'); } catch (e) { Toast.show(e.message, 'error'); return false; }
    return new Promise((resolve) => {
      let result = false;
      const pend = d.pending_hosts || [];
      const df = d.diff || { added: 0, removed: 0, lines: [] };
      const nothing = !d.changed && !pend.length;
      const ov = openOverlay('Review changes before applying', `
        <div class="review-summary">
          ${nothing ? '<p>Nothing has changed: Caddy already runs this configuration. Applying reloads it anyway.</p>' : `
          <p><strong>${pend.length} host${pend.length === 1 ? '' : 's'} with unapplied edits</strong>${d.global_pending ? ' and changed global settings' : ''}.
            The Caddyfile gets <span class="diff-count-add">+${formatNum(df.added)}</span> / <span class="diff-count-del">&minus;${formatNum(df.removed)}</span> lines.</p>
          ${pend.length ? `<div class="chip-row">${pend.map((h) => {
            const inner = `${esc(h.name)}${h.enabled ? '' : ' <span class="muted small">(disabled)</span>'}`;
            return (df.lines || []).some((l) => l.host === h.id)
              ? `<button type="button" class="chip chip-btn" data-jump-host="${Number(h.id)}" title="Show this host's changes">${inner}</button>`
              : `<span class="chip">${inner}</span>`;
          }).join('')}</div>` : ''}`}
          ${!d.applied_exists ? '<p class="muted small">No Caddyfile has been applied yet, so every line is new.</p>' : ''}
          ${!d.running ? '<p class="muted small">Caddy is not running; Apply starts it.</p>' : ''}
        </div>
        <div id="rv-valid" class="review-valid"><span class="muted">Checking the new configuration with Caddy...</span></div>
        <details class="review-diff" ${df.added + df.removed > 0 && df.added + df.removed < 400 ? 'open' : ''}>
          <summary>Caddyfile changes</summary>
          ${d.diff_hidden ? '<p class="muted small">The line-by-line diff covers every host, so it is shown only to users who can see all hosts.</p>' : diffHtml(df, { empty: 'The generated Caddyfile is the same as the running one.' })}
          ${!d.diff_hidden && df.added + df.removed > 0 ? '<p class="muted small">Credentials (DNS tokens, API keys, client secrets, password hashes) are shown as [redacted].</p>' : ''}
        </details>
        <div class="modal-footer">
          <label class="toggle-label small review-skip"><input type="checkbox" id="rv-skip"> Apply Straight Away Next Time <button type="button" class="info-btn" data-info="Turn the review back on in Settings > Caddy." aria-label="More information" aria-expanded="false">&#9432;</button></label>
          <button type="button" class="btn btn-secondary" id="rv-cancel">Cancel</button>
          <button type="button" class="btn btn-primary" id="rv-apply">Apply now</button>
        </div>`, { xl: true, onClose: () => resolve(result) });
      ov.$('#rv-cancel').onclick = ov.close;
      // Host chips jump to the first changed line of that host's section.
      ov.el.querySelectorAll('[data-jump-host]').forEach((b) => {
        b.onclick = () => {
          const id = b.dataset.jumpHost;
          const view = ov.$('.review-diff');
          const line = view.querySelector(`.diff-line[data-host="${id}"]:is(.diff-add, .diff-del)`) || view.querySelector(`.diff-line[data-host="${id}"]`);
          if (!line) return;
          view.open = true;
          view.querySelectorAll('.diff-jump').forEach((x) => x.classList.remove('diff-jump'));
          line.classList.add('diff-jump');
          line.scrollIntoView({ block: 'center', behavior: 'smooth' });
        };
      });
      const applyBtn = ov.$('#rv-apply');
      API.post('/api/caddy/validate').then((r) => {
        const el = ov.$('#rv-valid');
        if (!el) return;
        if (r.valid) { el.innerHTML = '<span class="badge badge-accent">&#10003; Caddy accepts this configuration</span>'; return; }
        el.innerHTML = `<div class="form-error">&#9888; Caddy would reject this configuration: ${esc(r.error || '')} <button type="button" class="btn btn-ghost btn-sm" id="rv-out">Show output</button></div>
          <p class="muted small">Applying anyway keeps the current configuration running; nothing breaks, but the changes are not used.</p>`;
        applyBtn.textContent = 'Try to apply anyway';
        applyBtn.classList.replace('btn-primary', 'btn-warning');
        ov.$('#rv-out').onclick = () => showOutput('Validation output', r.output);
      }).catch((e) => {
        const el = ov.$('#rv-valid');
        if (el) el.innerHTML = `<span class="muted small">Could not validate: ${esc(e.message)}</span>`;
      });
      applyBtn.onclick = async () => {
        if (ov.$('#rv-skip').checked) localStorage.setItem('cmddy_review_apply', '0');
        result = await applyConfig(applyBtn, { direct: true });
        if (result) ov.close();
      };
    });
  }

  // After an edit, quietly check that Caddy would still accept the configuration.
  let validateTimer = null;
  function validateSoon() {
    window.clearTimeout(validateTimer);
    validateTimer = setTimeout(async () => {
      try {
        const r = await API.post('/api/caddy/validate');
        if (r && r.valid === false) Toast.show(`Saved, but Caddy would reject the configuration: ${r.error || 'see Validate'}. Fix it before applying.`, 'error', 12000);
      } catch { /* no Caddy binary yet, or no permission */ }
    }, 400);
  }

  // ---------- durations ("90s", "2m", "4h", "1d") ----------
  const DUR_UNITS = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  const DUR_NAMES = { w: 'week', d: 'day', h: 'hour', m: 'minute', s: 'second' };
  function durStr(sec) {
    let s = Math.round(Number(sec) || 0);
    if (s <= 0) return '0s';
    if (s % 604800 === 0) return `${s / 604800}w`;
    let out = '';
    for (const u of ['d', 'h', 'm', 's']) {
      const n = DUR_UNITS[u];
      if (s >= n) { out += `${Math.floor(s / n)}${u}`; s %= n; }
    }
    return out;
  }
  function durWords(sec) {
    let s = Math.round(Number(sec) || 0);
    if (s <= 0) return '0 seconds';
    const parts = [];
    for (const u of ['w', 'd', 'h', 'm', 's']) {
      const n = DUR_UNITS[u];
      if (s >= n) { const k = Math.floor(s / n); parts.push(`${k} ${DUR_NAMES[u]}${k === 1 ? '' : 's'}`); s %= n; }
    }
    return parts.join(' ');
  }
  // Parses "90s", "2m", "1h30m", "4h", "1.5d". A bare number uses defUnit. Returns NaN when invalid.
  function parseDur(str, defUnit = 's') {
    const t = String(str ?? '').trim().toLowerCase().replace(/\s+/g, '');
    if (t === '') return null;
    if (/^\d+(\.\d+)?$/.test(t)) return Math.round(Number(t) * (DUR_UNITS[defUnit] || 1));
    const re = /(\d+(?:\.\d+)?)(w|d|h|m|s)/g;
    let total = 0;
    let used = '';
    let m;
    while ((m = re.exec(t)) !== null) { total += Number(m[1]) * DUR_UNITS[m[2]]; used += m[0]; }
    return used === t ? Math.round(total) : NaN;
  }
  // A duration text field. opts: unit (bare-number unit), placeholder, zero (meaning of 0, e.g. "never").
  function durField(id, sec, opts = {}) {
    const has = sec !== null && sec !== undefined && sec !== '';
    const val = has ? durStr(sec) : '';
    return `<input type="text" id="${id}" class="dur-input" value="${esc(val)}" data-unit="${opts.unit || 's'}"
      ${opts.zero ? `data-zero="${esc(opts.zero)}"` : ''} ${opts.min !== undefined ? `data-min="${opts.min}"` : ''} ${opts.max !== undefined ? `data-max="${opts.max}"` : ''}
      placeholder="${esc(opts.placeholder || 'e.g. 90s, 2m, 4h, 1d')}" ${opts.attrs || ''} spellcheck="false" autocomplete="off">
      <p class="muted small dur-hint" data-for="${id}"></p>`;
  }
  function durHint(el) {
    const hint = el.parentElement && el.parentElement.querySelector(`.dur-hint[data-for="${el.id}"]`);
    const v = parseDur(el.value, el.dataset.unit);
    el.classList.toggle('input-invalid', Number.isNaN(v));
    if (!hint) return;
    if (v === null) hint.textContent = el.placeholder && !el.placeholder.startsWith('e.g.') ? '' : 'Write 90s, 2m, 4h or 1d';
    else if (Number.isNaN(v)) hint.textContent = 'Not a duration: use s, m, h, d or w, e.g. 90s, 2m, 1h30m';
    else if (v === 0 && el.dataset.zero) hint.textContent = `0 = ${el.dataset.zero}`;
    else hint.textContent = `= ${durWords(v)}`;
  }
  function bindDurInputs(root) {
    root.querySelectorAll('.dur-input').forEach((el) => {
      el.addEventListener('input', () => durHint(el));
      el.addEventListener('blur', () => {
        const v = parseDur(el.value, el.dataset.unit);
        if (v !== null && !Number.isNaN(v)) el.value = durStr(v);
        durHint(el);
      });
      durHint(el);
    });
  }
  // Reads a duration field in seconds; blank gives opts.blank (default 0). Throws on bad input.
  function readDur(root, id, opts = {}) {
    const el = root.querySelector(`#${id}`);
    if (!el) return opts.blank ?? 0;
    const v = parseDur(el.value, el.dataset.unit);
    const lab = (el.closest('.form-group') || el.closest('.bulk-field') || document.createElement('div')).querySelector('label');
    let label = id;
    if (lab) { const c = lab.cloneNode(true); c.querySelectorAll('.src-chip, .muted, input').forEach((x) => x.remove()); label = c.textContent.trim() || id; }
    if (Number.isNaN(v)) throw new Error(`${label.trim()}: "${el.value}" is not a duration (use 90s, 2m, 4h, 1d)`);
    if (v === null) return opts.blank ?? 0;
    const min = el.dataset.min !== undefined ? Number(el.dataset.min) : null;
    const max = el.dataset.max !== undefined ? Number(el.dataset.max) : null;
    if (v !== 0 && min !== null && v < min) throw new Error(`${label.trim()}: at least ${durWords(min)}`);
    if (max !== null && v > max) throw new Error(`${label.trim()}: at most ${durWords(max)}`);
    return v;
  }

  // ---------- where a setting comes from ----------
  // Fields with data-global="<global value>" fall back to the global default when blank.
  // Each gets a label chip saying "Global: x" or "This host", with a reset button.
  function bindSourceChips(root) {
    root.querySelectorAll('[data-global]').forEach((el) => {
      const group = el.closest('.form-group');
      const label = group && group.querySelector('label');
      if (!label || label.querySelector('.src-chip')) return;
      const chip = document.createElement('span');
      chip.className = 'src-chip';
      label.appendChild(chip);
      const update = () => {
        const own = String(el.value || '').trim() !== '';
        chip.classList.toggle('src-own', own);
        chip.innerHTML = own
          ? 'This host <button type="button" class="src-reset" title="Use the global default again">&#8634; use global</button>'
          : `Global: ${esc(el.dataset.global || 'default')}`;
        const b = chip.querySelector('.src-reset');
        if (b) b.onclick = (e) => {
          e.preventDefault();
          el.value = '';
          el.dispatchEvent(new window.Event('input', { bubbles: true }));
          el.dispatchEvent(new window.Event('change', { bubbles: true }));
        };
      };
      el.addEventListener('input', update);
      el.addEventListener('change', update);
      update();
    });
  }

  async function validateConfig(btn) {
    const label = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Validating...'; }
    try {
      const res = await API.post('/api/caddy/validate');
      if (res.valid) Toast.show('Generated Caddyfile is valid', 'success');
      else showOutput('Validation failed: ' + (res.error || ''), res.output);
    } catch (e) {
      Toast.show(e.message, 'error');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = label; }
    }
  }

  // ========== Auth & Shell ==========
  // ========== Setup guide (first run, and any time from the dashboard) ==========
  async function openSetupWizard() {
    let tc; let hosts = []; let tun = {};
    try { [tc, hosts, tun] = await Promise.all([API.get('/api/tls'), API.get('/api/hosts').catch(() => []), API.get('/api/settings/tunnel').catch(() => ({}))]); } catch (e) { Toast.show(e.message, 'error'); return; }
    const tunOn = Boolean(tun && (tun.settings ? tun.settings.enabled : tun.enabled));
    const publicNow = tc.cert_authority !== 'local' && Boolean(tc.acme_email || tc.dns_provider);
    const w = { reach: tunOn ? 'tunnel' : (publicNow ? 'direct' : 'local'), email: tc.acme_email || '', ca: ['production', 'staging', 'zerossl'].includes(tc.cert_authority) ? tc.cert_authority : 'production' };
    let step = 0;
    // No Caddy executable yet: the guide starts by building a standard Caddy and
    // can't be clicked through (or closed while the build runs) until it is ready.
    const needCaddy = Boolean(state.lastStatus && state.lastStatus.caddy_available === false);
    let cb = { state: 'idle' };
    let cbTimer = null;
    const cbReady = () => cb.state === 'done' || cb.caddy_available === true;
    // First run (setup not yet marked complete in the database): building Caddy can't be skipped; once
    // Caddy is ready, finishing or leaving the guide (the other steps are optional)
    // marks the installation as set up so the guide isn't shown again.
    const firstRun = Boolean(state.user && state.user.installed === false);
    const locked = () => needCaddy && !cbReady();
    const ov = openOverlay('Setup guide', '<div id="wz-body"></div><div class="wz-nav"><button type="button" class="btn btn-secondary" id="wz-back">Back</button><span class="muted small" id="wz-step"></span><span class="btn-row"><button type="button" class="btn btn-secondary hidden" id="wz-skip" title="Skip the remaining optional steps">Skip</button><button type="button" class="btn btn-primary" id="wz-next">Next</button></span></div>', {
      large: true,
      sticky: needCaddy || firstRun,
      canClose: () => !locked(),
      onClose: () => {
        clearTimeout(cbTimer);
        if (!firstRun || locked()) return;
        API.post('/api/setup/complete').then(() => { state.user.installed = true; }).catch((e) => Toast.show(e.message, 'error'));
      },
    });
    const $ = (s) => ov.el.querySelector(s);
    // The close button stays hidden until the first Caddy is built.
    const lockClose = () => {
      const x = ov.el.querySelector('.modal-x'); x.disabled = locked(); x.classList.toggle('hidden', x.disabled);
      const skip = ov.el.querySelector('#wz-skip'); if (skip) skip.classList.toggle('hidden', !firstRun || locked() || step === steps.length - 1);
    };
    const showCaddyBuild = (r) => {
      cb = r || cb;
      const st = $('#wz-cb-state');
      if (!st) return;
      const out = $('#wz-cb-out');
      if (out && cb.output !== undefined) {
        const atEnd = out.scrollTop + out.clientHeight >= out.scrollHeight - 20;
        out.textContent = cb.output;
        if (atEnd) out.scrollTop = out.scrollHeight;
      }
      if (out) out.classList.toggle('hidden', !cb.output);
      st.innerHTML = cbReady()
        ? '<span class="badge badge-accent">Caddy is ready</span> Continue with Next.'
        : (cb.state === 'failed'
          ? `<span class="form-error">${esc(cb.error || 'The build failed.')}</span>`
          : (cb.state === 'running' ? `${esc(cb.stage || 'Building Caddy')}${cb.step ? ` (step ${cb.step} of ${cb.steps})` : ''}... This can take several minutes.` : ''));
      $('#wz-cb-retry-row').classList.toggle('hidden', cb.state !== 'failed');
      $('#wz-cb-choose').classList.toggle('hidden', cbReady() || cb.state === 'running');
      if (step === 0) $('#wz-next').disabled = !cbReady();
      lockClose();
    };
    const pollCaddyBuild = async () => {
      clearTimeout(cbTimer);
      try { showCaddyBuild(await API.get('/api/setup/caddy-build')); } catch { /* transient; keep polling */ }
      if (cb.state === 'running') { cbTimer = setTimeout(pollCaddyBuild, 1000); return; }
      if (cbReady()) {
        Toast.show(`Caddy built and in use${cb.name ? ` (${cb.name})` : ''}`, 'success');
        await refreshTopbarStatus();
        if (state.currentRoute === 'build') navigate('#/dashboard');
      }
    };
    const startCaddyBuild = async () => {
      if (cb.state === 'running' || cbReady()) { showCaddyBuild(); return; }
      try { showCaddyBuild(await API.post('/api/setup/caddy-build')); } catch (e) { showCaddyBuild({ state: 'failed', error: e.message, output: cb.output }); return; }
      pollCaddyBuild();
    };
    const steps = [
      {
        title: 'How will people reach your sites?',
        html: () => `<p>This decides whether Caddy asks Let's Encrypt for real certificates. You can change it any time.</p>
          ${[['local', 'Only on my own network (for now)', 'Caddy uses its own local certificates and never contacts Let\'s Encrypt. Browsers warn until you trust the local CA. Good while you test.'],
            ['direct', 'Straight from the internet', 'Ports 80 and 443 on your router point at this machine, and your hostnames\' DNS points at your public IP.'],
            ['tunnel', 'Through a public server (SSH tunnel)', 'No ports opened at home: a cheap VPS forwards ports 80 and 443 to this machine over SSH, and DNS points at the VPS. Visitors\' real IPs still reach Caddy.']]
            .map(([k, t, d]) => `<label class="wz-choice ${w.reach === k ? 'on' : ''}"><input type="radio" name="wz-reach" value="${k}" ${w.reach === k ? 'checked' : ''}><span><strong>${t}</strong><span class="muted small">${d}</span></span></label>`).join('')}`,
        bind: () => ov.el.querySelectorAll('input[name="wz-reach"]').forEach((r) => { r.onchange = () => { w.reach = r.value; render(); }; }),
      },
      {
        title: 'Certificates',
        html: () => (w.reach === 'local'
          ? `<p><span class="badge badge-muted">Public certificates off</span> Caddy will only use its local CA, so no requests go to Let's Encrypt while the server isn't reachable from the internet.</p>
             <p class="muted small">When you're ready to go public, run this guide again or set an ACME email on the TLS, ACME &amp; DNS-01 page.</p>`
          : `<p>Let's Encrypt needs an email address for expiry notices, and it checks that each hostname really reaches this Caddy before issuing a certificate.</p>
             <div class="form-row"><div class="form-group"><label>ACME email</label><input type="email" id="wz-email" value="${esc(w.email)}" placeholder="you@example.com"></div>
               <div class="form-group"><label>Certificate authority</label><select id="wz-ca">${opt('production', "Let's Encrypt", w.ca)}${opt('staging', "Let's Encrypt staging (testing, untrusted certificates)", w.ca)}${opt('zerossl', 'ZeroSSL', w.ca)}</select></div></div>
             <p class="muted small">Tip: use staging while you check that everything works. Repeated failures against the real Let's Encrypt lock a hostname out for an hour.</p>
             <div class="form-group"><label>Check a hostname's DNS</label><div class="copy-row"><input type="text" id="wz-dns" placeholder="app.example.com"><button type="button" class="btn btn-secondary" id="wz-dns-go">Check</button></div><div id="wz-dns-out" class="small"></div></div>`),
        bind: () => {
          const go = $('#wz-dns-go');
          if (!go) return;
          go.onclick = async () => {
            const out = $('#wz-dns-out');
            try {
              const r = await API.get(`/api/setup/dns?host=${encodeURIComponent($('#wz-dns').value.trim())}`);
              out.innerHTML = r.error ? `<span class="form-error">${esc(r.error)}</span>`
                : `Resolves to <span class="mono">${esc(r.ips.join(', '))}</span>. ${r.private_only ? '<span class="form-error">These are private addresses: Let\'s Encrypt can\'t reach them.</span>' : `Make sure this is ${w.reach === 'tunnel' ? 'your public server\'s address' : 'your public IP'}.`}`;
            } catch (e) { out.innerHTML = `<span class="form-error">${esc(e.message)}</span>`; }
          };
        },
        save: async () => {
          const email = w.reach === 'local' ? '' : ($('#wz-email') ? $('#wz-email').value.trim() : w.email);
          if (w.reach !== 'local' && !email && !tc.dns_provider) throw new Error('Enter an email address, or choose "Only on my own network".');
          w.email = email;
          if ($('#wz-ca')) w.ca = $('#wz-ca').value;
          const ca = w.reach === 'local' ? 'local' : w.ca;
          if (ca !== tc.cert_authority || email !== (tc.acme_email || '')) {
            await API.put('/api/tls', { acme_email: email, cert_authority: ca }); // DNS-01 settings are kept
            tc.cert_authority = ca; tc.acme_email = email;
            refreshTopbarStatus();
          }
        },
      },
      {
        title: () => (w.reach === 'tunnel' ? 'The SSH tunnel' : 'Getting traffic here'),
        html: () => (w.reach === 'tunnel'
          ? `<p>${tunOn ? '<span class="badge badge-accent">Tunnel on</span> ' : ''}Set the public server's address, user and key in <a href="#/settings/tunnel" class="wz-link">Settings &rarr; SSH tunnel</a>. The page shows the one-time sshd settings the server needs (GatewayPorts) and tests the connection.</p>
             <p class="muted small">Then point your hostnames' DNS at the public server. The built-in client passes visitors' real IPs to Caddy.</p>`
          : (w.reach === 'direct'
            ? `<p>On your router, forward <strong>TCP 80 and 443</strong> (and UDP 443 for HTTP/3) to this machine. Then point each hostname's DNS (an A or AAAA record) at your public IP.</p>
               <p class="muted small">Port 80 must stay open: Let's Encrypt checks it, and visitors are redirected from it to HTTPS.</p>`
            : '<p>Nothing to set up: open your sites from this network. Add hostnames to your local DNS (or hosts file) pointing at this machine.</p>')),
      },
      {
        title: 'Your sites',
        html: () => `<p>${hosts.length ? `You have <strong>${hosts.length}</strong> host${hosts.length === 1 ? '' : 's'}.` : 'No hosts yet.'} Add one from a template (Nextcloud, Home Assistant, Jellyfin, MeshCentral and about 50 others), or bring existing sites over.</p>
          <div class="btn-row"><button type="button" class="btn btn-primary" id="wz-add">+ Add a host</button><button type="button" class="btn btn-secondary" id="wz-import">Import from Caddyfile / NPM</button></div>
          <h4 class="sub-head">Worth doing next</h4>
          <ul class="wz-list"><li><a href="#" id="wz-2fa">Two-factor sign-in</a> for your own account</li><li><a href="#/monitoring/notify" class="wz-link">Notifications</a> for outages, certificate problems and error spikes</li>
            <li><a href="#/monitoring/health" class="wz-link">Health checks</a> and a <a href="#/monitoring/status" class="wz-link">public status page</a></li><li><a href="#/cmddy/history" class="wz-link">Backups</a> of your configuration</li></ul>`,
        bind: () => {
          $('#wz-add').onclick = () => { ov.close(); navigate('#/sites'); setTimeout(() => openSiteModal(null), 300); };
          $('#wz-import').onclick = () => { ov.close(); navigate('#/sites'); setTimeout(openMigrationImport, 300); };
          $('#wz-2fa').onclick = (e) => { e.preventDefault(); openTwoFactor(); };
        },
      },
    ];
    if (needCaddy) {
      steps.unshift({
        title: 'Installing Caddy',
        html: () => `<p>No Caddy executable was found. Choose how to get one: CMDdy starts using it straight away, and the guide continues once it is ready.</p>
          <div class="btn-row" id="wz-cb-choose">
            <button type="button" class="btn btn-primary" id="wz-cb-download">Download official Caddy</button>
            <button type="button" class="btn btn-secondary" id="wz-cb-upload">Upload Caddy...</button>
            <button type="button" class="btn btn-secondary" id="wz-cb-build">Build Caddy here</button>
          </div>
          <p class="muted small"><strong>Download</strong> fetches a standard Caddy for this machine from caddyserver.com (quickest). <strong>Upload</strong> takes your own Caddy executable, checked before it is used. <strong>Build</strong> compiles a standard Caddy with Go and xcaddy (several minutes). Plugins can be added later in the Build Center.</p>
          <p id="wz-cb-state" class="small"></p>
          <pre id="wz-cb-out" class="log-viewer build-output hidden"></pre>
          <div class="btn-row hidden" id="wz-cb-retry-row"><button type="button" class="btn btn-primary" id="wz-cb-retry">Try again</button>${firstRun ? '' : '<a href="#/build" class="wz-link">Open the Build Center</a>'}</div>`,
        bind: () => {
          $('#wz-cb-retry').onclick = () => { cb = { state: 'idle', output: cb.output }; startCaddyBuild(); };
          $('#wz-cb-build').onclick = startCaddyBuild;
          const added = (res) => { if (res.activated || res.binary) { cb = { state: 'done', caddy_available: true, name: res.binary && res.binary.name }; showCaddyBuild(); } };
          $('#wz-cb-download').onclick = (e) => downloadOfficialCaddy(e.target, added);
          $('#wz-cb-upload').onclick = () => openUploadCaddy('', added);
          // Pick up a build that is already running (or done) instead of offering the choices.
          if (cb.state === 'running' || cbReady()) showCaddyBuild();
          else pollCaddyBuild();
        },
        blocked: () => !cbReady(),
      });
    }
    const render = () => {
      const s = steps[step];
      $('#wz-body').innerHTML = `<h3 class="wz-title">${esc(typeof s.title === 'function' ? s.title() : s.title)}</h3>${s.html()}`;
      $('#wz-step').textContent = `Step ${step + 1} of ${steps.length}`;
      $('#wz-back').disabled = step === 0;
      $('#wz-next').textContent = step === steps.length - 1 ? 'Done' : 'Next';
      $('#wz-next').disabled = Boolean(s.blocked && s.blocked());
      ov.el.querySelectorAll('.wz-link').forEach((a) => { a.addEventListener('click', (e) => { if (locked()) { e.preventDefault(); return; } ov.close(); }); });
      lockClose();
      if (s.bind) s.bind();
    };
    $('#wz-skip').onclick = () => { if (!locked()) ov.close(); };
    $('#wz-back').onclick = () => { if (step > 0) { step--; render(); } };
    $('#wz-next').onclick = async () => {
      if (steps[step].blocked && steps[step].blocked()) return;
      try { if (steps[step].save) await steps[step].save(); } catch (e) { Toast.show(e.message, 'error'); return; }
      if (step === steps.length - 1) { ov.close(); return; }
      step++;
      render();
    };
    render();
  }

  // ========== Template library ==========
  async function saveAsTemplate(src, name) {
    const n = await promptText('Template name', `${name} template`, { title: 'Save as template', ok: 'Save' });
    if (!n) return;
    try {
      await API.post('/api/templates', { ...src, name: n, description: '' });
      Toast.show('Saved to the template library', 'success');
    } catch (e) { Toast.show(e.message, 'error'); }
  }

  async function renderTemplates() {
    const main = document.getElementById('main-content');
    const editable = canEditFeature('hosts');
    let d;
    try { d = await API.get('/api/templates'); } catch (e) {
      main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const sel = new Set();
    // Same row layout as the Sites & Routes host list, without the ordering controls.
    const card = (t) => {
      const body = t.body || {};
      const type = t.kind === 'host' ? (TYPE_LABELS[body.type] || body.type || '') : '';
      const search = [t.name, t.description, t.category, type, ...(t.variables || []).map((v) => `${v.name} ${v.label || ''}`)].join(' ').toLowerCase();
      return `<div class="site-card tpl-row" data-id="${t.id}" data-search="${esc(search)}">
        <div class="site-info">
          <div class="site-title">${editable || t.built_in ? `<input type="checkbox" class="bulk-sel tpl-sel" data-id="${t.id}" title="Select for export">` : ''}
            <span>${esc(t.name)}</span>${t.built_in ? '<span class="badge badge-muted">built in</span>' : ''}${type ? `<span class="badge badge-info">${esc(type)}</span>` : ''}${tplRouteCount(t) ? `<span class="badge badge-info" title="Routes created with the host">${tplRouteCount(t)} route${tplRouteCount(t) === 1 ? '' : 's'}</span>` : ''}</div>
          ${t.description ? `<div class="site-meta"><span>${esc(t.description)}</span></div>` : ''}
          <div class="site-meta"><span>${t.variables.length ? `Asks for: ${t.variables.map((v) => esc(v.label || v.name)).join(', ')}` : 'No variables'}</span></div>
        </div>
        <div class="site-actions">
          ${editable ? '<button type="button" class="btn btn-primary btn-sm tpl-use">Use</button>' : ''}
          ${editable ? `<button type="button" class="btn btn-secondary btn-sm tpl-edit">${t.built_in ? 'Copy &amp; edit' : 'Edit'}</button>` : ''}
          ${menuHtml(`tpl-menu-${String(t.id).replace(/[^0-9a-z]/gi, '_')}`, [
            { cls: 'tpl-export', label: 'Export', title: 'Download this template as JSON' },
            editable && !t.built_in && { sep: true },
            editable && !t.built_in && { cls: 'tpl-del', label: 'Delete', danger: true },
          ], 'Actions')}
        </div>
      </div>`;
    };
    const catOf = (t) => (t.built_in ? (t.category || 'Generic') : 'Your templates');
    const catSort = (x, y) => (x === 'Your templates' ? -1 : y === 'Your templates' ? 1 : (x === 'Generic' ? -1 : y === 'Generic' ? 1 : x.localeCompare(y)));
    const allCats = [...new Set(d.templates.map(catOf))].sort(catSort);
    const group = (kind, title) => {
      const list = d.templates.filter((t) => t.kind === kind);
      const cats = [...new Set(list.map(catOf))].sort(catSort);
      const inCat = (c) => list.filter((t) => catOf(t) === c);
      return `<div class="card tpl-group"><div class="card-header"><h3>${title}</h3></div>${list.length ? cats.map((c) => `<div class="tpl-cat" data-cat="${esc(c)}"><h4 class="sub-head">${esc(c)}</h4><div class="site-list">${inCat(c).map(card).join('')}</div></div>`).join('') : '<p class="muted">None yet.</p>'}</div>`;
    };
    main.innerHTML = `<div class="card"><div class="card-header"><div><h3>Template Library</h3>
        <p class="muted small">Start hosts and routes from a template: pick one, fill in the blanks, done. Save your own from any host (Sites &amp; Routes → Save as template). Templates move between CMDdy installations as JSON files; access lists, basic auth groups and sign-in providers are matched by name.</p></div>
        <div class="btn-row">${editable ? '<button type="button" class="btn btn-secondary btn-sm" id="tpl-new">New template</button><label class="btn btn-secondary btn-sm">Import<input type="file" id="tpl-import" accept=".json,application/json" hidden></label>' : ''}
          <button type="button" class="btn btn-secondary btn-sm" id="tpl-export-sel" disabled>Export selected</button>
          <button type="button" class="btn btn-secondary btn-sm" id="tpl-export-all">Export library</button></div></div>
        <div class="btn-row tpl-filters">
          <input type="search" id="tpl-filter" class="input-sm" placeholder="Filter templates...">
          <select id="tpl-filter-cat" class="input-sm" aria-label="Category"><option value="">All categories</option>${allCats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('')}</select>
          <select id="tpl-filter-kind" class="input-sm" aria-label="Kind"><option value="">Hosts and routes</option><option value="host">Host templates</option><option value="route">Route templates</option></select>
        </div></div>
      ${group('host', 'Host templates')}${group('route', 'Route templates')}`;
    const byId = (id) => d.templates.find((t) => String(t.id) === String(id));
    bindMenus(main);
    const tf = main.querySelector('#tpl-filter');
    const tc = main.querySelector('#tpl-filter-cat');
    const tk = main.querySelector('#tpl-filter-kind');
    const applyTplFilter = () => {
      const q = tf.value.trim().toLowerCase();
      main.querySelectorAll('.tpl-row').forEach((el) => {
        const t = byId(el.dataset.id);
        el.classList.toggle('hidden', (q !== '' && !el.dataset.search.includes(q)) || (tc.value && catOf(t) !== tc.value) || (tk.value && t.kind !== tk.value));
      });
      main.querySelectorAll('.tpl-cat').forEach((el) => { el.classList.toggle('hidden', !el.querySelector('.tpl-row:not(.hidden)')); });
      main.querySelectorAll('.tpl-group').forEach((el) => { el.classList.toggle('hidden', Boolean(q || tc.value || tk.value) && !el.querySelector('.tpl-row:not(.hidden)')); });
      try { localStorage.setItem('cmddy_tpl_filter', JSON.stringify({ c: tc.value, k: tk.value })); } catch { /* private mode */ }
    };
    try {
      const saved = JSON.parse(localStorage.getItem('cmddy_tpl_filter') || '{}');
      if (saved.c && allCats.includes(saved.c)) tc.value = saved.c;
      if (saved.k) tk.value = saved.k;
    } catch { /* ignore */ }
    tf.oninput = applyTplFilter;
    tc.onchange = applyTplFilter;
    tk.onchange = applyTplFilter;
    applyTplFilter();
    main.querySelectorAll('.tpl-sel').forEach((c) => {
      c.onchange = () => { if (c.checked) sel.add(c.dataset.id); else sel.delete(c.dataset.id); main.querySelector('#tpl-export-sel').disabled = !sel.size; };
    });
    const exp = async (ids, name) => {
      try { await API.download(`/api/templates/export${ids ? `?ids=${ids}` : ''}`, name); } catch (e) { Toast.show(e.message, 'error'); }
    };
    main.querySelector('#tpl-export-sel').onclick = () => exp([...sel].join(','), 'cmddy-templates.json');
    main.querySelector('#tpl-export-all').onclick = () => exp('', 'cmddy-templates.json');
    main.querySelectorAll('.tpl-row').forEach((el) => {
      const t = byId(el.dataset.id);
      el.querySelector('.tpl-export').onclick = () => exp(String(t.id), `cmddy-template-${t.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.json`);
      const use = el.querySelector('.tpl-use');
      if (use) use.onclick = () => useTemplate(t);
      const ed = el.querySelector('.tpl-edit');
      if (ed) ed.onclick = () => editTemplate(t);
      const del = el.querySelector('.tpl-del');
      if (del) {
        del.onclick = async () => {
          if (!await confirmAction(`Delete the template "${t.name}"? Hosts made from it are not changed.`)) return;
          try { await API.del(`/api/templates/${t.id}`); Toast.show('Template deleted', 'success'); renderTemplates(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      }
    });
    const nw = main.querySelector('#tpl-new');
    if (nw) nw.onclick = () => editTemplate({ id: 0, kind: 'host', name: '', description: '', variables: [], body: { name: '{{name}}', hostnames: '{{hostname}}', type: 'reverse_proxy', dest_scheme: 'http', dest_host: '{{upstream_host}}', dest_port: '{{upstream_port}}' } });
    const imp = main.querySelector('#tpl-import');
    if (imp) {
      imp.onchange = async () => {
        const f = imp.files[0];
        if (!f) return;
        try {
          const r = await API.post('/api/templates/import', JSON.parse(await f.text()));
          Toast.show(`Imported ${r.imported.length} template${r.imported.length === 1 ? '' : 's'}${r.problems.length ? `; skipped ${r.problems.length}: ${r.problems.join('; ')}` : ''}`, r.problems.length ? 'warning' : 'success', 8000);
          renderTemplates();
        } catch (e) { Toast.show(e instanceof SyntaxError ? 'That file is not JSON' : e.message, 'error'); }
      };
    }
  }

  function tplRouteCount(t) {
    return t.kind === 'host' && t.body && Array.isArray(t.body.routes) ? t.body.routes.length : 0;
  }

  // Picker for "New host from template" on the Sites & Routes page.
  async function pickHostTemplate() {
    let d;
    try { d = await API.get('/api/templates'); } catch (e) { Toast.show(e.message, 'error'); return; }
    const list = d.templates.filter((t) => t.kind === 'host');
    const catOf = (t) => (t.built_in ? (t.category || 'Generic') : 'Your templates');
    const cats = [...new Set(list.map(catOf))].sort((x, y) => (x === 'Your templates' ? -1 : y === 'Your templates' ? 1 : (x === 'Generic' ? -1 : y === 'Generic' ? 1 : x.localeCompare(y))));
    const ov = openOverlay('New host from a template', `
      <input type="search" id="tp-filter" placeholder="Search templates (Jellyfin, Nextcloud, RDP...)" style="width:100%;margin-bottom:10px">
      <div class="tp-list">${cats.map((c) => `<div class="tp-cat"><h4 class="sub-head">${esc(c)}</h4>${list.filter((t) => catOf(t) === c).map((t) => `
        <button type="button" class="tp-item" data-id="${t.id}"><strong>${esc(t.name)}</strong>${tplRouteCount(t) ? ` <span class="badge badge-info">${tplRouteCount(t)} route${tplRouteCount(t) === 1 ? '' : 's'}</span>` : ''}
          <span class="muted small">${esc((t.description || '').slice(0, 160))}${(t.description || '').length > 160 ? '…' : ''}</span></button>`).join('')}</div>`).join('')}</div>
      <p class="muted small">Manage templates in the <a href="#/templates">Template library</a>.</p>`, { large: true });
    const f = ov.$('#tp-filter');
    f.focus();
    f.oninput = () => {
      const q = f.value.trim().toLowerCase();
      ov.$$('.tp-item').forEach((el) => el.classList.toggle('hidden', q !== '' && !el.textContent.toLowerCase().includes(q)));
      ov.$$('.tp-cat').forEach((el) => el.classList.toggle('hidden', !el.querySelector('.tp-item:not(.hidden)')));
    };
    ov.$$('.tp-item').forEach((b) => {
      b.onclick = () => { const t = list.find((x) => String(x.id) === b.dataset.id); ov.close(); useTemplate(t); };
    });
  }

  async function useTemplate(t) {
    let hosts = [];
    if (t.kind === 'route') {
      try { hosts = (await API.get('/api/hosts')).filter((h) => h.can_edit && h.type !== 'l4'); } catch { hosts = []; }
    }
    const ov = openOverlay(`New ${t.kind} from "${esc(t.name)}"`, `<form id="tpl-use-form">
      ${t.description ? `<div class="info-banner">${esc(t.description)}</div>` : ''}
      ${tplRouteCount(t) ? `<p class="muted small">Also creates ${tplRouteCount(t)} route${tplRouteCount(t) === 1 ? '' : 's'}: ${t.body.routes.map((r) => esc(r.path_matcher || '')).join(', ')}</p>` : ''}
      ${t.kind === 'route' ? `<div class="form-group"><label>Add to Host</label><select id="tpl-host" data-search>${hosts.map((h) => `<option value="${h.id}">${esc(h.name)}</option>`).join('')}</select></div>` : ''}
      ${t.variables.map((v) => `<div class="form-group"><label>${esc(v.label || v.name)}${v.required ? ' *' : ''}</label>
        <input type="text" data-var="${esc(v.name)}" value="${esc(v.default || '')}" ${v.required ? 'required' : ''}>${v.help ? `<p class="muted small">${esc(v.help)}</p>` : ''}</div>`).join('')}
      <div class="form-actions"><button type="submit" class="btn btn-primary">Create ${t.kind}</button></div></form>`);
    ov.el.querySelector('#tpl-use-form').onsubmit = async (e) => {
      e.preventDefault();
      const values = {};
      ov.el.querySelectorAll('[data-var]').forEach((i) => { values[i.dataset.var] = i.value; });
      const hs = ov.el.querySelector('#tpl-host');
      try {
        const r = await API.post(`/api/templates/${t.id}/apply`, { values, host_id: hs ? Number(hs.value) : 0 });
        ov.close();
        const warn = [].concat((r.missing_refs || []).map((m) => `not found here: ${m}`), r.route_errors || []);
        Toast.show(`${t.kind === 'host' ? 'Host' : 'Route'} created (pending apply)${warn.length ? `. Check: ${warn.join('; ')}` : ''}`, warn.length ? 'warning' : 'success', warn.length ? 10000 : 4000);
        if (state.currentRoute === 'sites') afterHostChange(); else window.location.hash = '#/sites';
      } catch (err) { Toast.show(err.message, 'error', 8000); }
    };
  }

  // Field reference shown on the template editor's "Fields" tab: [field, applies to, description].
  const TEMPLATE_FIELD_DOCS = [
    ['Template', [
      ['Name', 'both', 'Shown in the library and the "New host from a template" picker (up to 100 characters).'],
      ['Makes a', 'both', 'host creates a new host (and its routes); route adds a route to a host picked when the template is used.'],
      ['Description', 'both', 'Help text shown in the library and above the form when the template is used.'],
      ['Variables', 'both', 'One per line: name | Label | default | required. Each is asked for when the template is used and replaces {{name}} in the settings. Variables used in the settings but not listed are added automatically.'],
      ['{{name}}', 'both', 'Put a variable anywhere in a text value. When a value is only {{name}} and the answer is true or false, it becomes a true/false setting.'],
      ['{{first_hostname}}', 'host', 'Filled in automatically: the first entry of the hostname variable, without scheme, port or path.'],
    ]],
    ['Basics', [
      ['name', 'host', 'Display name of the host.'],
      ['hostnames', 'host', 'Domains the host answers on, comma or newline separated (e.g. app.example.com).'],
      ['type', 'both', 'reverse_proxy, static, custom or l4 (Layer 4 TCP/UDP, needs caddy-l4).'],
      ['enabled', 'host', 'false keeps the host saved but leaves it out of the Caddyfile.'],
      ['disabled', 'route', 'true keeps the route saved but leaves it out of the Caddyfile.'],
      ['path_matcher', 'route', 'Path the route handles, e.g. /api/* (L4 routes leave it empty).'],
      ['notes', 'both', 'Free text notes (written as a comment for routes).'],
      ['color', 'host', 'Colour stripe in the host list, e.g. #4ea8de.'],
      ['security_tag', 'host', 'Tag used by user permissions to group hosts.'],
    ]],
    ['Ports and upstreams', [
      ['listeners', 'host', 'Listening ports table: [{ "enabled": true, "scheme": "https", "port": "443", "note": "" }]. scheme is http/https; L4 hosts use l4_protocol for every row.'],
      ['upstreams', 'host', 'Upstreams table: [{ "enabled": true, "scheme": "http", "host": "{{upstream_host}}", "port": "{{upstream_port}}", "note": "" }]. Notes are one line, up to 128 characters.'],
      ['dest_scheme / dest_host / dest_port', 'both', 'Single upstream (older form, still used by routes): http or https, host name or IP, and port. Several hosts can be comma separated.'],
      ['port_80 / port_443 / custom_ports', 'host', 'Older form of the listening ports; listeners take priority when present.'],
      ['load_balance', 'host', 'Object: policy (round_robin, least_conn, first, ip_hash, cookie, header, query...), policy_arg, try_duration, try_interval, retries, max_fails, fail_duration.'],
    ]],
    ['Proxy behaviour', [
      ['websocket', 'both', 'true to pass WebSocket upgrades through.'],
      ['strip_prefix / prepend_prefix', 'both', 'Remove or add a path prefix before proxying.'],
      ['proxy_headers', 'both', 'Object of headers sent upstream: host, host_value, x_real_ip, x_forwarded_for, x_forwarded_proto, x_forwarded_host, forwarded, custom ("Header Value" lines), custom_down, tls_insecure_skip_verify, stream_close_delay.'],
      ['root_dir / browse_enabled', 'both', 'Static files: folder to serve and whether to list directories.'],
      ['custom_config', 'both', 'Raw Caddyfile lines for custom hosts and routes (raw caddy-l4 matcher lines for l4_matcher custom).'],
    ]],
    ['TLS', [
      ['tls_mode', 'host', 'global (automatic HTTPS), internal (Caddy local CA), custom (your own files) or off.'],
      ['tls_cert_file / tls_key_file', 'host', 'Certificate and key paths for tls_mode custom.'],
      ['tls_protocols', 'host', 'Blank (inherit the global versions), default (Caddy\'s), tls1.2, tls1.3 or tls1.2-tls1.3.'],
      ['tls_on_demand', 'host', 'Blank (inherit the global setting), on or off: obtain the certificate during the first TLS handshake.'],
      ['force_https / hsts_enabled', 'host', 'Redirect HTTP to HTTPS, and send the HSTS header.'],
    ]],
    ['Access control', [
      ['forward_auth_id_ref', 'both', 'Sign-in provider by name (matched on the installation the template is used on).'],
      ['basic_auth_group_id_ref', 'host', 'Basic auth group by name.'],
      ['access_list_id_ref', 'host', 'IP access list by name.'],
      ['security_policy_id_ref', 'host', 'caddy-security policy by name.'],
      ['lan_only', 'host', 'true to allow private network addresses only.'],
      ['ip_match_type / ip_match_not / ip_match_values', 'host', 'remote_ip or remote_ip_list, whether to invert, and the IPs/CIDRs or list file.'],
      ['geoip_mode / geoip_countries', 'host', 'allow or block, and ISO country codes (needs the GeoIP plugin).'],
      ['fail2ban_enabled / crowdsec_enabled', 'host', 'Block IPs from the fail2ban ban file, or use the CrowdSec bouncer.'],
      ['access_override / access', 'route', 'true to give the route its own access control (object) instead of the host\'s.'],
      ['rate_limit / waf / threat', 'both', 'Rate limit zones, web application firewall and threat blocking overrides (objects; easiest to copy from a host saved as a template).'],
    ]],
    ['Layer 4 (type l4)', [
      ['l4_protocol', 'both', 'tcp, udp or both. Every listening port and upstream of the host uses it.'],
      ['l4_matcher', 'both', 'any, tls, quic, http, ssh, rdp, openvpn, wireguard, postgres, dns, socks4, socks5, xmpp, winbox, proxy_protocol, regexp or custom.'],
      ['l4_sni / l4_alpn', 'both', 'Server names and ALPN protocols for the tls and quic matchers (l4_sni holds the Host names for http).'],
      ['l4_regex_pattern / l4_regex_count', 'both', 'Regular expression matched against the first bytes, and how many bytes to read.'],
      ['l4_proxy_protocol', 'both', 'Blank, v1 or v2 to send a PROXY protocol header upstream.'],
    ]],
    ['Other', [
      ['routes', 'host', 'Host templates only: a list of route objects created with the host, in order.'],
      ['health / maintenance / request_log / stats_api', 'host', 'Health check, maintenance page, request log and statistics API settings (objects).'],
      ['id, pending, sort_order, created_at...', 'both', 'Ignored: state of an existing host or route is removed when a template is used.'],
    ]],
  ];

  function templateFieldsHtml() {
    return `<p class="muted small">Settings are the same JSON fields as the API. Use Sites &amp; Routes → Save as template to start from a working host. Fields left out get their normal defaults.</p>
      <input type="search" id="te-doc-filter" class="input-sm" placeholder="Filter fields..." style="width:100%;margin-bottom:8px">
      <div class="table-wrap"><table class="data-table compact te-docs"><thead><tr><th>Field</th><th>For</th><th>What it does</th></tr></thead><tbody>
      ${TEMPLATE_FIELD_DOCS.map(([sec, rows]) => `<tr class="te-doc-sec"><th colspan="3">${esc(sec)}</th></tr>${rows.map(([f, k, d]) => `<tr class="te-doc-row" data-search="${esc(`${f} ${d}`.toLowerCase())}"><td class="mono te-doc-field">${esc(f)}</td><td class="small muted">${k === 'both' ? 'host, route' : esc(k)}</td><td class="small">${esc(d)}</td></tr>`).join('')}`).join('')}
      </tbody></table></div>`;
  }

  function editTemplate(t) {
    const copy = t.built_in;
    const ov = openOverlay(copy ? `Copy of "${esc(t.name)}"` : (t.id ? `Edit template: ${esc(t.name)}` : 'New template'), `<form id="tpl-edit-form">
      <div class="tabs" id="te-tabs">
        <button type="button" class="tab-btn active" data-tab="edit">Template</button>
        <button type="button" class="tab-btn" data-tab="fields">Fields reference</button>
      </div>
      <div class="tab-pane active" data-pane="edit">
      <div class="form-row"><div class="form-group"><label>Name</label><input type="text" id="te-name" value="${esc(copy ? `${t.name} (copy)` : t.name)}" required maxlength="100"></div>
        <div class="form-group"><label>Template Type</label><select id="te-kind"><option value="host"${t.kind === 'host' ? ' selected' : ''}>host</option><option value="route"${t.kind === 'route' ? ' selected' : ''}>route</option></select></div></div>
      <div class="form-group"><label>Description</label><input type="text" id="te-desc" value="${esc(t.description || '')}" maxlength="1000"></div>
      <div class="form-group"><label>Variables <span class="muted small">(one per line: <span class="mono">name | Label | default | required</span>)</span></label>
        <textarea id="te-vars" rows="4" class="mono small">${esc(t.variables.map((v) => [v.name, v.label || '', v.default || '', v.required ? 'required' : ''].join(' | ')).join('\n'))}</textarea></div>
      <div class="form-group"><label>Settings (JSON, the same fields as the API; write <span class="mono">{{name}}</span> where a variable goes. See the Fields reference tab.)</label>
        <textarea id="te-body" rows="14" class="mono small">${esc(JSON.stringify(t.body, null, 2))}</textarea></div>
      </div>
      <div class="tab-pane" data-pane="fields">${templateFieldsHtml()}</div>
      <div class="form-actions"><button type="submit" class="btn btn-primary">Save template</button></div></form>`, { large: true });
    ov.$$('#te-tabs .tab-btn').forEach((b) => {
      b.onclick = () => {
        ov.$$('#te-tabs .tab-btn').forEach((x) => x.classList.toggle('active', x === b));
        ov.$$('#tpl-edit-form > .tab-pane').forEach((p) => p.classList.toggle('active', p.dataset.pane === b.dataset.tab));
      };
    });
    const df = ov.$('#te-doc-filter');
    df.oninput = () => {
      const q = df.value.trim().toLowerCase();
      ov.$$('.te-doc-row').forEach((r) => r.classList.toggle('hidden', q !== '' && !r.dataset.search.includes(q)));
      ov.$$('.te-doc-sec').forEach((r) => {
        let n = r.nextElementSibling; let any = false;
        while (n && !n.classList.contains('te-doc-sec')) { if (!n.classList.contains('hidden')) any = true; n = n.nextElementSibling; }
        r.classList.toggle('hidden', !any);
      });
    };
    ov.el.querySelector('#tpl-edit-form').onsubmit = async (e) => {
      e.preventDefault();
      let body;
      try { body = JSON.parse(ov.el.querySelector('#te-body').value); } catch (err) { Toast.show(`Settings are not valid JSON: ${err.message}`, 'error'); return; }
      const variables = ov.el.querySelector('#te-vars').value.split('\n').map((l) => l.split('|').map((x) => x.trim())).filter((p) => p[0])
        .map(([name, label, def, req]) => ({ name, label: label || name, default: def || '', required: req === 'required' }));
      const payload = { kind: ov.el.querySelector('#te-kind').value, name: ov.el.querySelector('#te-name').value, description: ov.el.querySelector('#te-desc').value, variables, body };
      try {
        if (t.id > 0) await API.put(`/api/templates/${t.id}`, payload); else await API.post('/api/templates', payload);
        ov.close();
        Toast.show('Template saved', 'success');
        renderTemplates();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  // ========== My account (sign-in security, API tokens, API reference) ==========
  const ACCOUNT_TABS = [['security', 'Sign-In Security'], ['tokens', 'API Tokens'], ['api', 'API Reference']];
  // accountTabs fills root with the account tabs; onTab runs after each switch.
  function accountTabs(root, first, onTab) {
    root.innerHTML = `<div class="tabs settings-tabs account-tabs">${ACCOUNT_TABS.map(([k, l]) => `<button type="button" class="tab-btn" data-tab="${k}">${l}</button>`).join('')}</div>
      <div id="account-pane"></div>`;
    const setTab = (tab) => {
      if (!ACCOUNT_TABS.some(([k]) => k === tab)) tab = 'security';
      root.querySelectorAll('.account-tabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
      if (onTab) onTab(tab);
      const pane = root.querySelector('#account-pane');
      pane.innerHTML = '<div class="card"><p class="muted">Loading...</p></div>';
      if (tab === 'security') loadAccountSecurity(pane);
      if (tab === 'tokens') loadTokensPane(pane);
      if (tab === 'api') loadAPIReference(pane);
    };
    root.querySelectorAll('.account-tabs .tab-btn').forEach((b) => { b.onclick = () => setTab(b.dataset.tab); });
    setTab(first || 'security');
  }

  // The account opens as a dialog over the current page (the #/account page still works for links).
  function openAccountDialog(tab) {
    const name = (state.user && state.user.username) || 'My account';
    const ov = openOverlay(`<span class="avatar">${esc(name.slice(0, 1).toUpperCase())}</span> ${esc(name)}`, '<div id="account-dialog"></div>', { xl: true });
    ov.el.querySelector('.modal-card').classList.add('account-modal');
    accountTabs(ov.el.querySelector('#account-dialog'), tab);
    return ov;
  }

  async function renderAccount() {
    accountTabs(document.getElementById('main-content'), state.subRoute, (tab) => {
      if (window.location.hash !== `#/account/${tab}`) window.history.replaceState(null, '', `#/account/${tab}`);
    });
  }

  async function loadAccountSecurity(pane) {
    let st = { enabled: false };
    try { st = await API.get('/api/me/2fa'); } catch { /* shown as off */ }
    pane.innerHTML = `<div class="card"><div class="card-header"><h3>Two-Factor Sign-In</h3></div>
        <p>${st.enabled ? '<span class="badge badge-accent">On</span> Signing in needs a code from your authenticator app.' : 'Off. Signing in needs only your password.'}</p>
        <div class="form-actions"><button type="button" class="btn btn-secondary" id="acc-2fa">${st.enabled ? 'Manage' : 'Set up'} two-factor sign-in</button></div></div>
      <div id="passkeys-card"></div>
      <div class="card"><div class="card-header"><h3>Theme</h3></div>
        <p class="muted small">Saved to your account, so it follows you to every browser.</p>
        <div class="form-group" style="max-width:20rem">${themeSelectHtml('acc-theme')}</div></div>
      <div class="card"><div class="card-header"><h3>Language</h3></div>
        <p class="muted small">Saved to your account, so it follows you to every browser. Text that has no translation yet stays in English.</p>
        <div class="form-group" style="max-width:20rem">${languageSelectHtml('acc-lang')}</div></div>`;
    bindLanguageSelect('acc-lang', true);
    bindThemeSelect('acc-theme');
    pane.querySelector('#acc-2fa').onclick = () => openTwoFactor();
    loadPasskeysCard(pane.querySelector('#passkeys-card'));
  }

  async function loadTokensPane(pane) {
    let d;
    try { d = await API.get(`/api/tokens${isAdmin() ? '?all=1' : ''}`); } catch (e) {
      pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const lvRank = { none: 0, view: 1, edit: 2 };
    const scopeRows = d.features.map((f) => {
      const max = d.effective[f] || 'none';
      const opts = ['none', 'view', 'edit'].filter((lv) => lvRank[lv] <= lvRank[max]);
      return `<tr><th><label for="tok-${f}">${esc(d.labels[f] || f)}</label></th><td><select id="tok-${f}" class="input-sm tok-scope" data-f="${esc(f)}">${opts.map((lv) => `<option value="${lv}">${lv}</option>`).join('')}</select></td></tr>`;
    }).join('');
    const rows = d.tokens.map((t) => {
      const sc = Object.entries(t.scopes || {}).map(([f, lv]) => `<span class="badge">${esc(f)}:${esc(lv)}</span>`).join(' ') + (t.admin ? ' <span class="badge badge-warning">admin</span>' : '');
      return `<tr><td>${esc(t.name)}<div class="muted small mono">${esc(t.prefix)}…</div></td>${d.is_admin ? `<td>${esc(t.username)}</td>` : ''}<td>${sc}</td>
        <td>${t.expires_at ? `${t.expired ? '<span class="badge badge-danger">expired</span> ' : ''}${esc(formatTime(t.expires_at))}` : '<span class="muted">never</span>'}</td>
        <td>${t.last_used_at ? `${esc(formatTime(t.last_used_at))}<div class="muted small">${esc(t.last_used_ip || '')}</div>` : '<span class="muted">never</span>'}</td>
        <td><button type="button" class="btn btn-danger btn-sm tok-del" data-id="${t.id}" data-name="${esc(t.name)}">Revoke</button></td></tr>`;
    }).join('');
    pane.innerHTML = `<div class="card"><div class="card-header"><h3>API Tokens</h3></div>
        <p class="muted small">A token lets scripts and other tools use the CMDdy API as you, limited to the scopes you choose (never more than your own access). Send it as <span class="mono">Authorization: Bearer cmddy_pat_…</span>. Tokens can't change sign-in settings or manage tokens. See the API reference tab for every endpoint.</p>
        ${d.tokens.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th>${d.is_admin ? '<th>Owner</th>' : ''}<th>Scopes</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="muted">No tokens yet.</p>'}
      </div>
      <div class="card"><div class="card-header"><h3>New Token</h3></div>
        <div class="form-row"><div class="form-group"><label for="tok-name">Name</label><input type="text" id="tok-name" maxlength="80" placeholder="e.g. Backup script"></div>
          <div class="form-group"><label for="tok-exp">Expires</label><select id="tok-exp"><option value="30">in 30 days</option><option value="90" selected>in 90 days</option><option value="365">in a year</option><option value="0">never</option></select></div></div>
        <div class="form-group"><label>Scopes</label><div class="table-wrap"><table class="table kv-table"><tbody>${scopeRows}</tbody></table></div>
          <div class="form-actions"><button type="button" class="btn btn-ghost btn-sm" id="tok-allview">Everything: view</button>${d.is_admin ? '<label class="toggle-label"><input type="checkbox" id="tok-admin"> Admin Scope <button type="button" class="info-btn" data-info="Users, groups, restores and other admin-only endpoints." aria-label="More information" aria-expanded="false">&#9432;</button></label>' : ''}</div></div>
        <div class="form-actions"><button type="button" class="btn btn-primary" id="tok-create">Create token</button></div>
        <div id="tok-secret"></div></div>`;
    pane.querySelector('#tok-allview').onclick = () => {
      pane.querySelectorAll('.tok-scope').forEach((sel) => { if (sel.querySelector('option[value="view"]')) sel.value = 'view'; });
    };
    pane.querySelector('#tok-create').onclick = async () => {
      const scopes = {};
      pane.querySelectorAll('.tok-scope').forEach((sel) => { if (sel.value !== 'none') scopes[sel.dataset.f] = sel.value; });
      const adm = pane.querySelector('#tok-admin');
      try {
        const r = await API.post('/api/tokens', { name: pane.querySelector('#tok-name').value, scopes, admin: Boolean(adm && adm.checked), expires_days: Number(pane.querySelector('#tok-exp').value) });
        await loadTokensPane(pane);
        const box = pane.querySelector('#tok-secret');
        box.innerHTML = `<div class="pending-banner"><strong>Copy the token now.</strong> It won't be shown again.
          <div class="copy-row"><input type="text" readonly class="mono" id="tok-val" value="${esc(r.token)}"><button type="button" class="btn btn-secondary" id="tok-copy">Copy</button></div></div>`;
        box.querySelector('#tok-copy').onclick = () => { navigator.clipboard.writeText(r.token).then(() => Toast.show('Copied', 'success')).catch(() => {}); };
        box.scrollIntoView({ block: 'nearest' });
      } catch (e) { Toast.show(e.message, 'error'); }
    };
    pane.querySelectorAll('.tok-del').forEach((b) => {
      b.onclick = async () => {
        if (!await confirmAction(`Revoke the token "${b.dataset.name}"? Anything using it stops working.`)) return;
        try { await API.del(`/api/tokens/${b.dataset.id}`); Toast.show('Token revoked', 'success'); loadTokensPane(pane); } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
  }

  async function loadAPIReference(pane) {
    let spec;
    try { spec = await API.get('/api/openapi.json'); } catch (e) {
      pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const byTag = {};
    Object.entries(spec.paths).forEach(([path, ops]) => {
      Object.entries(ops).forEach(([m, op]) => {
        const tag = (op.tags || ['Other'])[0];
        (byTag[tag] = byTag[tag] || []).push({ m: m.toUpperCase(), path, op });
      });
    });
    const tags = Object.keys(byTag).sort();
    pane.innerHTML = `<div class="card"><div class="card-header"><div><h3>API Reference</h3><p class="muted small">${esc(spec.info.description)}</p></div>
        <a class="btn btn-secondary btn-sm" href="/api/openapi.json" download="cmddy-openapi.json">Download OpenAPI 3.1 file</a></div>
        <div class="form-group"><input type="search" id="api-filter" placeholder="Filter endpoints"></div>
        <p class="muted small">Example: <span class="mono">curl -H "Authorization: Bearer $CMDDY_TOKEN" ${esc(window.location.origin)}/api/hosts</span></p></div>
      <div class="card"><div class="table-wrap"><table class="api-table">
        <colgroup><col class="api-col-method"><col class="api-col-path"><col></colgroup>
        <thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>
        <tbody>${tags.map((t) => `<tr class="sp-cat api-cat" data-cat="${esc(t)}"><th colspan="3">${esc(t)} <span class="muted small">(${byTag[t].length})</span></th></tr>
        ${byTag[t].sort((a, b) => a.path.localeCompare(b.path) || a.m.localeCompare(b.m)).map((e) => `<tr class="api-row" data-cat="${esc(t)}" data-q="${esc(`${e.m} ${e.path} ${e.op.summary} ${t}`.toLowerCase())}"><td class="api-method"><span class="badge api-${e.m.toLowerCase()}">${e.m}</span></td><td class="mono small api-path">${esc(e.path)}</td><td class="small">${esc(e.op.summary)}${e.op.description ? `<div class="muted small">${esc(e.op.description)}</div>` : ''}</td></tr>`).join('')}`).join('')}
        </tbody></table></div>
        <p class="muted hidden" id="api-empty">No endpoints match the filter.</p></div>`;
    pane.querySelector('#api-filter').oninput = (ev) => {
      const terms = ev.target.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const shown = new Set();
      pane.querySelectorAll('tr.api-row').forEach((tr) => {
        const hit = terms.every((q) => tr.dataset.q.includes(q));
        tr.classList.toggle('hidden', !hit);
        if (hit) shown.add(tr.dataset.cat);
      });
      pane.querySelectorAll('tr.api-cat').forEach((tr) => tr.classList.toggle('hidden', !shown.has(tr.dataset.cat)));
      pane.querySelector('#api-empty').classList.toggle('hidden', shown.size > 0);
    };
  }

  // ========== Passkeys (WebAuthn) ==========
  const b64u = {
    toBuf: (s) => { const b = window.atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)); return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer; },
    from: (buf) => window.btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  };
  function credToJSON(c) {
    const r = c.response;
    const out = { id: c.id, rawId: b64u.from(c.rawId), type: c.type, response: { clientDataJSON: b64u.from(r.clientDataJSON) } };
    if (r.attestationObject) {
      out.response.attestationObject = b64u.from(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    }
    if (r.authenticatorData) {
      out.response.authenticatorData = b64u.from(r.authenticatorData);
      out.response.signature = b64u.from(r.signature);
      if (r.userHandle) out.response.userHandle = b64u.from(r.userHandle);
    }
    out.clientExtensionResults = c.getClientExtensionResults ? c.getClientExtensionResults() : {};
    return out;
  }

  async function passkeySignIn() {
    const errEl = document.getElementById('login-error');
    errEl.classList.add('hidden');
    try {
      const b = await API.post('/api/passkeys/login/begin', {});
      const pk = b.options.publicKey;
      pk.challenge = b64u.toBuf(pk.challenge);
      (pk.allowCredentials || []).forEach((c) => { c.id = b64u.toBuf(c.id); });
      const cred = await navigator.credentials.get({ publicKey: pk });
      const res = await API.post(`/api/passkeys/login/finish?ceremony=${encodeURIComponent(b.ceremony)}`, credToJSON(cred));
      await showApp(res.user);
    } catch (e) {
      if (e && e.name === 'NotAllowedError') return; // cancelled
      errEl.textContent = e.message;
      errEl.classList.remove('hidden');
    }
  }

  async function loadPasskeysCard(el) {
    let d;
    try { d = await API.get('/api/me/passkeys'); } catch (e) { el.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const rows = d.passkeys.map((p) => `<tr><td>${esc(p.name)}</td><td class="mono small">${esc(p.rp_id)}</td><td>${esc(formatTime(p.created_at))}</td><td>${p.last_used_at ? esc(formatTime(p.last_used_at)) : '<span class="muted">never</span>'}</td>
      <td><button type="button" class="btn btn-danger btn-sm pk-del" data-id="${p.id}" data-name="${esc(p.name)}">Remove</button></td></tr>`).join('');
    el.innerHTML = `<div class="card"><div class="card-header"><h3>Passkeys</h3></div>
      <p class="muted small">Sign in without a password using your device (Windows Hello, Touch ID, Android, iPhone) or a security key. A passkey works for the address it was made on${d.rp_id ? ` (now <span class="mono">${esc(d.rp_id)}</span>)` : ''}.</p>
      ${d.passkeys.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Address</th><th>Added</th><th>Last used</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="muted">No passkeys yet.</p>'}
      ${d.unavailable ? `<p class="form-error">${esc(d.unavailable)}</p>` : `<div class="copy-row"><input type="text" id="pk-name" maxlength="60" placeholder="Name, e.g. Work laptop"><button type="button" class="btn btn-primary" id="pk-add">Add a passkey</button></div>`}</div>`;
    const add = el.querySelector('#pk-add');
    if (add) {
      add.onclick = async () => {
        if (!window.PublicKeyCredential) { Toast.show('This browser does not support passkeys', 'error'); return; }
        try {
          const b = await API.post('/api/me/passkeys/begin', { name: el.querySelector('#pk-name').value });
          const pk = b.options.publicKey;
          pk.challenge = b64u.toBuf(pk.challenge);
          pk.user.id = b64u.toBuf(pk.user.id);
          (pk.excludeCredentials || []).forEach((c) => { c.id = b64u.toBuf(c.id); });
          const cred = await navigator.credentials.create({ publicKey: pk });
          await API.post(`/api/me/passkeys/finish?ceremony=${encodeURIComponent(b.ceremony)}`, credToJSON(cred));
          Toast.show('Passkey added', 'success');
          loadPasskeysCard(el);
        } catch (e) {
          if (e && e.name === 'NotAllowedError') return;
          Toast.show(e.message, 'error', 8000);
        }
      };
    }
    el.querySelectorAll('.pk-del').forEach((b) => {
      b.onclick = async () => {
        if (!await confirmAction(`Remove the passkey "${b.dataset.name}"? It can no longer sign in.`)) return;
        try { await API.del(`/api/me/passkeys/${b.dataset.id}`); Toast.show('Passkey removed', 'success'); loadPasskeysCard(el); } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
  }

  // ========== Two-factor sign-in (own account) ==========
  async function openTwoFactor() {
    let st;
    try { st = await API.get('/api/me/2fa'); } catch (e) { Toast.show(e.message, 'error'); return; }
    const ov = openOverlay('Two-factor sign-in', '<div id="tf-body"></div>');
    const body = ov.el.querySelector('#tf-body');
    const showOff = () => {
      body.innerHTML = `<p>Two-factor sign-in is <strong>off</strong> for <span class="mono">${esc(state.user.username)}</span>. With it on, signing in also needs a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Aegis...).</p>
        <div class="form-actions"><button type="button" class="btn btn-primary" id="tf-start">Set up two-factor sign-in</button></div>`;
      body.querySelector('#tf-start').onclick = async () => {
        let s;
        try { s = await API.post('/api/me/2fa/setup', {}); } catch (e) { Toast.show(e.message, 'error'); return; }
        body.innerHTML = `<p><strong>1.</strong> Scan this with your authenticator app, or enter the key by hand.</p>
          <div class="tf-qr">${s.qr ? `<img src="${esc(s.qr)}" alt="QR code for the authenticator app" width="200" height="200">` : ''}
            <div><div class="muted small">Key</div><div class="mono tf-secret">${esc(s.secret.replace(/(.{4})/g, '$1 ').trim())}</div></div></div>
          <p><strong>2.</strong> Enter the 6-digit code it shows.</p>
          <div class="copy-row"><input type="text" id="tf-code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="123456"><button type="button" class="btn btn-primary" id="tf-confirm">Turn on</button></div>`;
        body.querySelector('#tf-code').focus();
        body.querySelector('#tf-confirm').onclick = async () => {
          try {
            const r = await API.post('/api/me/2fa/enable', { code: body.querySelector('#tf-code').value });
            body.innerHTML = `<p><span class="badge badge-accent">On</span> Two-factor sign-in is on.</p>
              <p><strong>Save these recovery codes now.</strong> Each one works once if you lose your phone; they won't be shown again.</p>
              <pre class="log-viewer output-pre">${esc(r.recovery_codes.join('\n'))}</pre>
              <div class="form-actions"><button type="button" class="btn btn-secondary" id="tf-copy">Copy codes</button></div>`;
            body.querySelector('#tf-copy').onclick = () => { navigator.clipboard.writeText(r.recovery_codes.join('\n')).then(() => Toast.show('Copied', 'success')).catch(() => {}); };
          } catch (e) { Toast.show(e.message, 'error'); }
        };
      };
    };
    const showOn = () => {
      body.innerHTML = `<p><span class="badge badge-accent">On</span> Two-factor sign-in is on for <span class="mono">${esc(state.user.username)}</span>. ${st.recovery_left} recovery code${st.recovery_left === 1 ? '' : 's'} left.</p>
        <p class="muted small">To turn it off, enter a current code (or a recovery code). ${isAdmin() ? 'As an admin you can also remove the device without a code, here or on the Users page (for any user).' : 'Lost your phone and your codes? An admin can remove the device on the Users page.'}</p>
        <div class="copy-row"><input type="text" id="tf-off-code" maxlength="11" placeholder="123456"><button type="button" class="btn btn-danger" id="tf-off">Turn off</button></div>
        ${isAdmin() ? '<div class="form-actions"><button type="button" class="btn btn-ghost btn-sm" id="tf-admin-off">Remove my device without a code (admin)</button></div>' : ''}`;
      const adminOff = body.querySelector('#tf-admin-off');
      if (adminOff) {
        adminOff.onclick = async () => {
          if (!await confirmAction('Remove your authenticator device? You will sign in with only your password until you set it up again.')) return;
          try { await API.del(`/api/users/2fa?username=${encodeURIComponent(state.user.username)}`); Toast.show('Two-factor device removed', 'success'); st = { enabled: false }; showOff(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      }
      body.querySelector('#tf-off').onclick = async () => {
        try { await API.post('/api/me/2fa/disable', { code: body.querySelector('#tf-off-code').value }); Toast.show('Two-factor sign-in is off', 'success'); st = { enabled: false }; showOff(); } catch (e) { Toast.show(e.message, 'error'); }
      };
    };
    if (st.enabled) showOn(); else showOff();
  }

  const hideBootLoader = () => { const b = document.getElementById('boot-loader'); if (b) b.remove(); };
  function showLogin() {
    hideBootLoader();
    stopTimers();
    closeLogStream();
    state.user = null;
    document.getElementById('app-shell').classList.add('hidden');
    document.getElementById('login-overlay').classList.remove('hidden');
    document.getElementById('login-error').classList.add('hidden');
    loadLoginOptions();
  }

  // Sign-in buttons for single sign-on providers (and passkeys) under the password form.
  async function loadLoginOptions() {
    const alt = document.getElementById('login-alt');
    const form = document.getElementById('login-form');
    if (!alt) return;
    let d = { providers: [], hide_password: false };
    try { d = await API.get('/api/sso/providers'); } catch { /* none */ }
    const passkeys = Boolean(window.PublicKeyCredential);
    const btns = d.providers.map((p) => `<a class="btn btn-secondary btn-block" href="/api/sso/${encodeURIComponent(p.id)}/start">Sign in with ${esc(p.name)}</a>`);
    if (passkeys) btns.push('<button type="button" class="btn btn-secondary btn-block" id="login-passkey">Sign in with a passkey</button>');
    const showPw = !d.hide_password || window.location.hash === '#password';
    form.classList.toggle('hidden', !showPw);
    alt.innerHTML = btns.length ? `${showPw ? '<div class="login-sep"><span>or</span></div>' : ''}${btns.join('')}` : '';
    alt.classList.toggle('hidden', !btns.length);
    const pk = alt.querySelector('#login-passkey');
    if (pk) pk.onclick = () => passkeySignIn();
  }

  async function loadCapabilities() {
    try {
      const caps = await API.get('/api/plugins/capabilities');
      state.caps = {
        geoip: Boolean(caps.geoip),
        l4: Boolean(caps.l4),
        fail2ban: Boolean(caps.fail2ban),
        crowdsec: Boolean(caps.crowdsec),
        crowdsec_l4: Boolean(caps.crowdsec_l4),
        security: Boolean(caps.security),
        ratelimit: Boolean(caps.ratelimit),
        remote_host: Boolean(caps.remote_host),
        waf: Boolean(caps.waf),
        l4_matchers: caps.l4_matchers || [],
        plugin_hints: caps.plugin_hints || {},
        dns_providers: caps.dns_providers,
        dns_catalog: caps.dns_catalog || [],
        geoip_db: caps.geoip_db || { exists: false },
        caddy_bin: caps.caddy_bin || '',
        error: caps.error || '',
      };
    } catch {
      state.caps = { geoip: false, l4: false, l4_matchers: [] };
    }
    try { state.wafGlobal = (await API.get('/api/threat/waf')).settings; } catch { state.wafGlobal = null; }
  }

  async function showApp(user) {
    hideBootLoader();
    state.user = user;
    if (user.theme && window.CMDdyTheme && user.theme !== window.CMDdyTheme.get()) window.CMDdyTheme.set(user.theme);
    // The language is saved in the user's profile; a choice made in this browser before
    // that (or on the sign-in page) is moved there once.
    if (user.language && user.language !== i18n.lang) setLanguage(user.language, true);
    else if (!user.language) {
      let saved = '';
      try { saved = window.localStorage.getItem('cmddy_lang') || ''; } catch { /* storage blocked */ }
      if (saved) API.put('/api/me/language', { language: saved }).then(() => { user.language = saved; }).catch(() => {});
    }
    await loadDashCfg(true);
    document.getElementById('login-overlay').classList.add('hidden');
    document.getElementById('app-shell').classList.remove('hidden');
    document.getElementById('current-user-name').textContent = user.username;
    document.getElementById('btn-account').title = `${user.username} (${user.role}): my account, sign-in security and API tokens`;
    document.getElementById('current-user-avatar').textContent = (user.username || '?').slice(0, 1).toUpperCase();
    document.querySelectorAll('.admin-only').forEach((el) => el.classList.toggle('hidden', user.role !== 'admin'));
    document.querySelectorAll('.nav-link[data-route]').forEach((el) => {
      if (ROUTE_FEATURE[el.dataset.route]) el.classList.toggle('hidden', !routeAllowed(el.dataset.route));
    });

    await loadCapabilities();
    await refreshTopbarStatus();
    if (!state.statusTimer) state.statusTimer = setInterval(refreshTopbarStatus, 5000);
    navigate(window.location.hash || '#/dashboard');
    // First run: until setup is marked complete in the database, admins get the setup guide at
    // every sign-in (its first step, building Caddy, can't be skipped).
    if (user.role === 'admin' && user.installed === false) openSetupWizard();
  }

  // Caddy's main HTTP and HTTPS ports (Settings > Caddy, else the installation's default).
  function mainPorts() {
    const st = state.lastStatus || {};
    return { http: st.http_port || 80, https: st.https_port || 443, defHttp: st.default_http_port || 80, defHttps: st.default_https_port || 443 };
  }

  // ---------- Build progress notification ----------
  // While a Caddy build runs, every page (the Build Center too) shows a sticky
  // notification with its stage and progress (admins only), with buttons for the
  // build log and the Build Center. Polled with the status: every tick while a build
  // runs, otherwise every sixth (about 30 seconds) to notice builds started elsewhere.
  let buildTick = 0;
  function drawBuildSticky(b) {
    const was = state.buildActive;
    state.buildActive = b.state === 'running';
    let bar = document.getElementById('build-sticky');
    if (!bar) {
      bar = document.createElement('div');
      bar.id = 'build-sticky';
      bar.className = 'build-sticky hidden';
      bar.setAttribute('role', 'status');
      bar.innerHTML = `<div class="bp-head"><span class="bp-spin" aria-hidden="true"></span><strong class="bs-stage">Building Caddy</strong><span class="muted small bs-meta"></span></div><div class="bp-bar"><div class="bp-fill"></div></div>
        <div class="btn-row bs-actions"><button type="button" class="btn btn-secondary btn-sm" id="bs-log">Show log</button><a class="btn btn-ghost btn-sm" id="bs-open" href="#/build">Build Center</a></div>`;
      document.body.appendChild(bar);
      bar.querySelector('#bs-log').onclick = openBuildLog;
    }
    bar.classList.toggle('hidden', !state.buildActive);
    bar.querySelector('#bs-open').classList.toggle('hidden', state.currentRoute === 'build');
    if (state.buildActive) {
      const steps = b.steps || 6;
      const step = Math.min(b.step || 1, steps);
      bar.querySelector('.bs-stage').textContent = b.stage || 'Building Caddy';
      bar.querySelector('.bs-meta').textContent = `Step ${step} of ${steps}${b.elapsed ? ` · ${Math.floor(b.elapsed / 60)}:${String(b.elapsed % 60).padStart(2, '0')}` : ''}`;
      bar.querySelector('.bp-fill').style.width = `${Math.round(((step - 0.5) / steps) * 100)}%`;
    } else if (was && state.currentRoute !== 'build' && ['done', 'failed', 'cancelled'].includes(b.state)) {
      Toast.show(b.state === 'done' ? `Caddy build finished${b.name ? ` (${b.name})` : ''}` : (b.error || 'The Caddy build failed'), { done: 'success', failed: 'error', cancelled: 'warning' }[b.state], 8000);
    }
  }

  async function refreshBuildSticky(force) {
    if (!isAdmin()) return;
    buildTick += 1;
    if (!force && !state.buildActive && buildTick % 6 !== 1) return;
    let b;
    try { b = await API.get('/api/plugins/build'); } catch { return; }
    drawBuildSticky(b);
  }

  // The build log in a dialog, refreshed every second, with a button to cancel the build.
  let buildLogTimer = null;
  function openBuildLog() {
    clearTimeout(buildLogTimer);
    const ov = openOverlay('Caddy build', `
      <p id="bl-stage" class="small"></p>
      <pre id="bl-out" class="log-viewer build-output"></pre>
      <div class="modal-footer">
        <button type="button" class="btn btn-danger" id="bl-cancel">Cancel build</button>
        <button type="button" class="btn btn-secondary" id="bl-close">Close</button>
      </div>`, { large: true, onClose: () => clearTimeout(buildLogTimer) });
    const out = ov.$('#bl-out');
    const cancel = ov.$('#bl-cancel');
    ov.$('#bl-close').onclick = ov.close;
    const draw = (b) => {
      const running = b.state === 'running';
      const atEnd = out.scrollTop + out.clientHeight >= out.scrollHeight - 20;
      out.textContent = b.output || b.error || '';
      if (atEnd) out.scrollTop = out.scrollHeight;
      ov.$('#bl-stage').innerHTML = running
        ? `${esc(b.stage || 'Building Caddy')}${b.step ? ` (step ${Math.min(b.step, b.steps || 6)} of ${b.steps || 6})` : ''}`
        : ({ done: `<span class="badge badge-accent">Finished</span> ${esc(b.name || '')}`, failed: `<span class="form-error">${esc(b.error || 'The build failed')}</span>`, cancelled: '<span class="badge badge-warning">Cancelled</span>' }[b.state] || 'No build is running.');
      cancel.classList.toggle('hidden', !running);
      drawBuildSticky(b);
    };
    const poll = async () => {
      clearTimeout(buildLogTimer);
      if (!document.body.contains(out)) return;
      try { draw(await API.get('/api/plugins/build')); } catch { /* transient */ }
      if (state.buildActive) buildLogTimer = setTimeout(poll, 1000);
    };
    cancel.onclick = async () => {
      if (!await confirmAction('Stop the running Caddy build? Its partial files are cleaned up and nothing changes.', { ok: 'Cancel build', danger: true })) return;
      cancel.disabled = true;
      try { draw(await API.post('/api/plugins/build/cancel')); Toast.show('Cancelling the build...', 'warning'); } catch (e) { Toast.show(e.message, 'error'); }
      cancel.disabled = false;
      poll();
    };
    poll();
  }

  async function refreshTopbarStatus() {
    if (!state.user || document.hidden) return;
    refreshBuildSticky();
    try {
      const st = await API.get('/api/status');
      state.lastStatus = st;
      setBuildOnly(st.caddy_available === false);
      const n = st.pending_hosts || 0;
      const canApply = st.pending_reload && canEditAnyHost();
      const pend = document.getElementById('topbar-pending');
      if (pend) {
        pend.classList.toggle('hidden', !canApply);
        pend.innerHTML = `<span class="lbl-long">${n > 0 ? `${n} pending change${n === 1 ? '' : 's'} · ` : 'Pending changes · '}</span>Apply${n > 0 ? `<span class="lbl-short"> (${n})</span>` : ''}`;
      }
      updateSidebarStatus(st, n, canApply);
    } catch {
      // ignore (logged out or transient)
    }
  }

  // With no Caddy executable available, only the Build Center is shown.
  function setBuildOnly(on) {
    if (state.buildOnly === on) return;
    const was = state.buildOnly;
    state.buildOnly = on;
    document.getElementById('app-shell').classList.toggle('build-only', on);
    if (on && state.currentRoute !== 'build') navigate('#/build');
    else if (!on && was) {
      loadCapabilities().then(() => {
        if (state.currentRoute === 'build') renderPlugins();
      });
    }
  }

  function updateSidebarStatus(st, pendingCount, canApply) {
    const dot = document.getElementById('sc-dot');
    if (!dot) return;
    const sv = st.supervisor || {};
    const restarting = sv.next_restart_at && !String(sv.next_restart_at).startsWith('0001');
    dot.className = 'status-dot ' + (st.running ? 'running' : (restarting ? 'restarting' : 'stopped'));
    document.getElementById('sc-title').textContent = st.running ? 'Caddy running' : (restarting ? 'Caddy restarting' : 'Caddy stopped');
    let sub = st.running ? `Up ${st.uptime || '0s'} · PID ${st.pid}` : (sv.gave_up ? 'Auto-restart gave up' : (restarting ? `Attempt ${sv.restarts}` : 'Not running'));
    if (pendingCount > 0) sub += ` · ${pendingCount} pending`;
    else if (st.pending_reload) sub += ' · changes pending';
    document.getElementById('sc-sub').textContent = sub;
    const editor = canEditAnyHost();
    document.getElementById('sc-start').classList.toggle('hidden', !(editor && !st.running && !restarting));
    document.getElementById('sc-apply').classList.toggle('hidden', !(canApply && st.running));
    updateSidebarTunnel(st.tunnel);
    const badge = document.getElementById('nav-badge-sites');
    badge.textContent = String(pendingCount);
    badge.classList.toggle('hidden', pendingCount === 0);
  }

  // Tunnel quick status under the Caddy one; hidden while the tunnel is off.
  function updateSidebarTunnel(t) {
    const box = document.getElementById('sidebar-tunnel');
    if (!box) return;
    box.classList.toggle('hidden', !t);
    if (!t) return;
    const [label] = TUNNEL_STATES[t.state] || [t.state || 'Down'];
    const ok = t.state === 'connected';
    const warn = ['connecting', 'retrying', 'waiting_for_caddy'].includes(t.state);
    document.getElementById('st-dot').className = 'status-dot ' + (ok ? 'running' : (warn ? 'restarting' : 'stopped'));
    document.getElementById('st-title').textContent = `Tunnel ${label.toLowerCase()}`;
    const sub = ok && t.uptime_sec ? `Up ${durText(t.uptime_sec)}` : (ok ? 'Up' : 'Not connected');
    document.getElementById('st-sub').textContent = t.reconnects ? `${sub} · ${t.reconnects} reconnect${t.reconnects === 1 ? '' : 's'}` : sub;
  }

  // On phones the open menu is pinned to the viewport and the page behind it is locked,
  // so it can't be scrolled away; the lock is lifted (and the scroll position restored)
  // as soon as it closes, so normal page scrolling still lets browser bars fold away.
  const phoneNav = window.matchMedia ? window.matchMedia('(max-width: 820px)') : null;
  function lockPage(lock) {
    const b = document.body;
    if (lock && !b.classList.contains('nav-locked')) {
      b.dataset.navY = String(window.scrollY);
      b.style.top = `-${window.scrollY}px`;
      b.classList.add('nav-locked');
    } else if (!lock && b.classList.contains('nav-locked')) {
      const y = Number(b.dataset.navY || 0);
      b.classList.remove('nav-locked');
      b.style.top = '';
      window.scrollTo(0, y);
    }
  }
  function setSidebarOpen(open) {
    const sb = document.getElementById('sidebar');
    sb.classList.toggle('open', open);
    document.getElementById('sidebar-backdrop').classList.toggle('show', open);
    lockPage(open && Boolean(phoneNav && phoneNav.matches));
  }

  function setSidebarCollapsed(collapsed) {
    document.getElementById('app-shell').classList.toggle('sidebar-collapsed', collapsed);
    const btn = document.getElementById('sidebar-collapse');
    btn.innerHTML = collapsed ? '&#187;' : '&#171;';
    btn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
    localStorage.setItem('cmddy_sidebar_collapsed', collapsed ? '1' : '0');
  }

  function stopPageTimer() {
    if (state.pageTimer) {
      clearInterval(state.pageTimer);
      state.pageTimer = null;
    }
  }

  function stopTimers() {
    stopPageTimer();
    if (state.statusTimer) {
      clearInterval(state.statusTimer);
      state.statusTimer = null;
    }
  }

  function closeLogStream() {
    if (state.logEventSource) {
      state.logEventSource.close();
      state.logEventSource = null;
    }
  }

  // ========== Router ==========
  const routeTitles = {
    account: 'My Account',
    templates: 'Template Library',
    dashboard: 'Dashboard & Performance',
    sites: 'Sites & Routes',
    access: 'Access Control',
    threats: 'Threat Blocking',
    monitoring: 'Monitoring & Alerts',
    settings: 'Proxy Settings',
    dns: 'DNS',
    cmddy: 'CMDdy Settings',
    logs: 'Logs',
    requests: 'Request History',
    certs: 'Certificates & TLS',
    build: 'Build Center',
    users: 'Users & Permissions',
    help: 'Help',
  };
  const routeAliases = { 'forward-auth': 'access', plugins: 'build' };

  // ========== Category pages ==========
  // Related options live on one page per category, one tab per feature or plugin (at most
  // eight). A tab shows cards from one or more of the existing renderers: a "page" source
  // runs that page's renderer into its own box, a "settings" source shows one Global
  // Settings pane (the whole settings form is still rendered, hidden, so Save keeps
  // every field). cards lists the ids to show; without it everything is shown.
  const CATEGORIES = {
    certs: [
      { k: 'acme', l: 'ACME & DNS-01', help: 'docs/certificates-tls.md#acme--dns-01', feat: 'tls', src: [{ page: 'tls' }] },
      { k: 'certs', l: 'Certificates', help: 'docs/certificates-tls.md#certificates', feat: 'certs', src: [{ page: 'certs', cards: ['certs-inuse-card', 'certs-custom-card', 'certs-list-card'] }] },
      { k: 'wildcards', l: 'Wildcards', help: 'docs/certificates-tls.md#wildcards', feat: 'certs', src: [{ page: 'certs', cards: ['certs-wild-banners', 'certs-wild-card'] }] },
      { k: 'storage', l: 'Storage', help: 'docs/certificates-tls.md', feat: 'certs', src: [{ page: 'certs', cards: ['certs-storage-card'] }] },
      { k: 'localca', l: 'Local CA', help: 'docs/certificates-tls.md#local-ca', feat: 'certs', src: [{ page: 'certs', cards: ['certs-ca-card'] }] },
    ],
    threats: [
      { k: 'overview', l: 'Overview', help: 'docs/threat-blocking.md', feat: 'threats', src: [{ page: 'threats', cards: ['thr-tiles', 'thr-test-card', 'thr-watch-card', 'thr-f2b-card'] }] },
      { k: 'fail2ban', l: 'fail2ban', help: 'docs/threat-blocking.md#fail2ban', plugin: 'fail2ban', feat: 'threats', src: [{ settings: 'threats', cards: ['gs-threat-card', 'gs-scan-card'] }] },
      { k: 'crowdsec', l: 'CrowdSec', help: 'docs/threat-blocking.md#crowdsec', plugin: 'crowdsec', feat: 'threats', src: [{ page: 'threats', cards: ['thr-cs-card'] }, { settings: 'threats', cards: ['gs-cs-card'] }] },
      { k: 'waf', l: 'Web Firewall (WAF)', help: 'docs/threat-blocking.md#web-firewall-coraza-waf', plugin: 'waf', feat: 'threats', src: [{ page: 'threats', cards: ['thr-waf-card'] }] },
      { k: 'geoip', l: 'GeoIP', help: 'docs/threat-blocking.md#geoip-country-filters', plugin: 'geoip', feat: 'settings', src: [{ settings: 'geoip' }] },
    ],
    monitoring: [
      { k: 'health', l: 'Health Checks', help: 'docs/monitoring.md#health-checks', feat: 'settings', src: [{ settings: 'health' }] },
      { k: 'notify', l: 'Notifications', help: 'docs/monitoring.md#notifications', feat: 'settings', src: [{ settings: 'notify' }] },
      { k: 'stats', l: 'Statistics', help: 'docs/monitoring.md#statistics', feat: 'settings', src: [{ settings: 'stats' }] },
      { k: 'statsapi', l: 'Statistics API', help: 'docs/monitoring.md#statistics-api', feat: 'settings', src: [{ settings: 'statsapi' }] },
      { k: 'status', l: 'Status Page', help: 'docs/monitoring.md#status-page', feat: 'settings', src: [{ settings: 'status' }] },
      { k: 'reqlog', l: 'Request History', help: 'docs/monitoring.md#request-history', feat: 'settings', src: [{ settings: 'reqlog' }] },
    ],
    // Proxy Settings: Caddy, how it is reached, and what unmatched or refused requests get.
    settings: [
      { k: 'caddy', l: 'Caddy', help: 'docs/settings.md#caddy', feat: 'settings', src: [{ settings: 'caddy' }] },
      { k: 'tunnel', l: 'SSH Tunnel', help: 'docs/settings.md#ssh-tunnel', feat: 'settings', src: [{ settings: 'tunnel' }] },
      { k: 'errors', l: 'Error Pages', help: 'docs/settings.md#error-pages', feat: 'settings', src: [{ settings: 'errors' }] },
    ],
    // CMDdy Settings: CMDdy's own updates, web interface, sign-in and backups.
    cmddy: [
      { k: 'updates', l: 'Updates', help: 'docs/settings.md#updates', feat: 'settings', admin: true, src: [{ page: 'updates' }] },
      { k: 'webui', l: 'Web UI', help: 'docs/settings.md#web-ui', feat: 'settings', src: [{ settings: 'webui' }] },
      { k: 'sso', l: 'Single Sign-On', help: 'docs/settings.md#single-sign-on', feat: 'settings', admin: true, src: [{ settings: 'sso' }] },
      { k: 'history', l: 'History & Backup', help: 'docs/settings.md#history--backup', feat: 'settings', src: [{ settings: 'history' }] },
    ],
    // DNS: records CMDdy keeps on LAN DNS servers and at public DNS hosts.
    dns: [
      { k: 'localdns', l: 'Local DNS', help: 'docs/local-dns.md', feat: 'settings', admin: true, src: [{ page: 'localdns' }] },
      { k: 'ddns', l: 'Dynamic DNS', help: 'docs/ddns.md', feat: 'settings', admin: true, src: [{ page: 'ddns' }] },
    ],
  };
  // Where the old Global Settings tabs moved (keeps bookmarks and in-app links working).
  const SETTINGS_TAB_HOME = {
    threats: 'threats/fail2ban', geoip: 'threats/geoip', health: 'monitoring/health', notify: 'monitoring/notify',
    stats: 'monitoring/stats', reqlog: 'monitoring/reqlog', statsapi: 'monitoring/statsapi', status: 'monitoring/status',
    requests: 'settings/errors', updates: 'cmddy/updates', webui: 'cmddy/webui', sso: 'cmddy/sso', history: 'cmddy/history',
  };
  state.roots = {};
  function pageRoot(name) {
    const r = state.roots[name];
    return r && r.isConnected ? r : document.getElementById('main-content');
  }
  function categoryTabs(cat) {
    return (CATEGORIES[cat] || []).filter((t) => (!t.admin || isAdmin()) && (featLevel(t.feat) !== 'none'
      || (cat === 'threats' && t.feat === 'threats' && hasFlag('unban'))));
  }
  function categoryAllowed(cat) { return categoryTabs(cat).length > 0; }
  // Show only the listed cards among a box's top-level cards (and those of the visible
  // settings pane), again whenever the renderer redraws.
  function filterCards(box, ids) {
    if (!ids) return;
    const apply = () => {
      const tops = [...box.children];
      box.querySelectorAll('#settings-form > fieldset > .tab-pane.active').forEach((pn) => tops.push(...pn.children));
      tops.forEach((el) => {
        if (el.classList.contains('card') || el.classList.contains('stats-grid')) el.classList.toggle('hidden', !ids.includes(el.id));
      });
    };
    apply();
    new window.MutationObserver(apply).observe(box, { childList: true });
  }
  const PAGE_RENDERERS = { certs: () => renderCerts(), tls: () => renderTLS(), threats: () => renderThreats(), updates: () => renderUpdates(), localdns: () => renderLocalDNS(), ddns: () => renderDDNS() };
  function renderCategory(cat) {
    const main = document.getElementById('main-content');
    const tabs = categoryTabs(cat);
    const plug = (t) => (t.plugin && !capOk(t.plugin) ? `<span class="tab-dot dot-warn" title="${esc(pluginTip(t.plugin))}" aria-label="${esc(pluginTip(t.plugin))}"></span>` : '');
    main.innerHTML = `<div class="tabs settings-tabs" id="cat-tabs">${tabs.map((t) => `<button type="button" class="tab-btn" data-tab="${t.k}">${esc(t.l)}${plug(t)}</button>`).join('')}<a id="cat-help" class="cat-help hidden" href="#/help/docs/index.md" title="Open the built-in help for this page">&#10067; Help</a></div>
      <div id="cat-pane"></div>`;
    const setTab = (k) => {
      const tab = tabs.find((t) => t.k === k) || tabs[0];
      if (!tab) return;
      stopPageTimer();
      main.querySelectorAll('#cat-tabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab.k));
      localStorage.setItem(`cmddy_cat_${cat}`, tab.k);
      if (window.location.hash !== `#/${cat}/${tab.k}`) window.history.replaceState(null, '', `#/${cat}/${tab.k}`);
      const help = document.getElementById('cat-help');
      help.classList.toggle('hidden', !tab.help);
      if (tab.help) { help.href = `#/help/${tab.help}`; help.title = `Help: ${tab.l}`; }
      const pane = document.getElementById('cat-pane');
      pane.innerHTML = tab.plugin ? tabPluginBanners([].concat(tab.plugin)) : '';
      state.roots = {};
      // Settings first, so a page renderer's cards come after the settings in the tab.
      const srcs = [...tab.src].sort((a, b) => (a.page ? 1 : 0) - (b.page ? 1 : 0));
      for (const s of tab.src) {
        const box = document.createElement('div');
        box.className = 'cat-src';
        pane.appendChild(box);
        s.box = box;
      }
      for (const s of srcs) {
        const name = s.page || 'settings';
        state.roots[name] = s.box;
        filterCards(s.box, s.cards);
        if (s.page) PAGE_RENDERERS[s.page]();
        else renderSettings({ tab: s.settings });
      }
    };
    main.querySelectorAll('#cat-tabs .tab-btn').forEach((b) => { b.onclick = async () => { if (await leaveDirty()) setTab(b.dataset.tab); }; });
    setTab(state.subRoute || localStorage.getItem(`cmddy_cat_${cat}`) || (tabs[0] && tabs[0].k));
  }

  // A page is shown when its feature is at least "view". Threat Blocking also opens with the unblock-only
  // permission, and Access Control with the inline basic auth permission.
  function routeAllowed(route) {
    if (CATEGORIES[route]) return categoryAllowed(route);
    const f = ROUTE_FEATURE[route];
    if (!f || featLevel(f) !== 'none') return true;
    if (route === 'threats' && hasFlag('unban')) return true;
    if (route === 'access' && hasFlag('basic_auth_inline')) return true;
    if (route === 'logs' && featLevel('audit') !== 'none') return true;
    return false;
  }

  // Colour theme picker (My account). theme.js applies the choice; it is saved per user.
  function themeSelectHtml(id) {
    if (!window.CMDdyTheme) return '';
    return `<select id="${id}" aria-label="Colour theme">${window.CMDdyTheme.list().map((t) => `<option value="${t.key}">${esc(t.name)}</option>`).join('')}</select>`;
  }
  function bindThemeSelect(id) {
    const sel = document.getElementById(id);
    if (!sel || !window.CMDdyTheme) return;
    sel.value = window.CMDdyTheme.get();
    sel.onchange = async () => {
      window.CMDdyTheme.set(sel.value);
      if (state.user) state.user.theme = sel.value;
      try { await API.put('/api/me/theme', { theme: sel.value }); } catch (e) { Toast.show(e.message, 'error'); }
    };
  }

  function navigate(hash) {
    let clean = (hash || '#/dashboard').replace(/^#\/?/, '') || 'dashboard';
    const slash = clean.indexOf('/');
    state.subRoute = slash > 0 ? clean.slice(slash + 1) : '';
    if (slash > 0) clean = clean.slice(0, slash);
    // Pages and settings tabs that moved into a category page.
    let moved = '';
    if (clean === 'tls') moved = 'certs/acme';
    else if (clean === 'audit') moved = 'logs/audit';
    else if (clean === 'settings' && SETTINGS_TAB_HOME[state.subRoute]) moved = SETTINGS_TAB_HOME[state.subRoute];
    else if (clean === 'cmddy' && (state.subRoute === 'localdns' || state.subRoute === 'ddns')) moved = `dns/${state.subRoute}`;
    if (moved) {
      [clean, state.subRoute] = moved.split('/');
      window.history.replaceState(null, '', `#/${moved}`);
    }
    if (routeAliases[clean]) {
      clean = routeAliases[clean];
      window.history.replaceState(null, '', `#/${clean}`);
    }
    let route = routeTitles[clean] ? clean : 'dashboard';
    if (route === 'users' && !isAdmin()) route = 'dashboard';
    if (ROUTE_FEATURE[route] && !routeAllowed(route)) {
      route = Object.keys(ROUTE_FEATURE).find(routeAllowed) || route;
      window.history.replaceState(null, '', `#/${route}`);
    }
    if (state.buildOnly && route !== 'build' && route !== 'help') {
      route = 'build';
      window.history.replaceState(null, '', '#/build');
    }
    state.currentRoute = route;
    const buildBar = document.getElementById('build-sticky');
    if (buildBar) buildBar.classList.toggle('hidden', !state.buildActive || route === 'build');

    stopPageTimer();
    if (route !== 'dashboard') { closeLogStream(); closeLiveSocket(); }
    if (route !== 'logs') closeLogsPageStream();

    document.getElementById('page-title').textContent = routeTitles[route];
    document.querySelectorAll('.nav-link').forEach((a) => a.classList.toggle('active', a.dataset.route === route));
    setSidebarOpen(false);
    window.scrollTo(0, 0);

    switch (route) {
      case 'dashboard': renderDashboard(); break;
      case 'sites': renderSites(); break;
      case 'access': renderAccessControl(); break;
      case 'threats': case 'settings': case 'cmddy': case 'dns': case 'monitoring': case 'certs': renderCategory(route); break;
      case 'logs': renderLogs(); break;
      case 'requests': renderRequests(); break;
      case 'build': renderPlugins(); break;
      case 'users': renderUsers(); break;
      case 'help': renderHelp(); break;
      case 'account': renderAccount(); break;
      case 'templates': renderTemplates(); break;
    }
  }

  // Run fn every state.refreshMs while route is active and the tab is visible.
  function startPageTimer(route, fn) {
    stopPageTimer();
    if (!state.refreshMs) return;
    state.pageTimer = setInterval(() => {
      if (state.currentRoute !== route || document.hidden) return;
      fn();
    }, state.refreshMs);
  }

  function refreshSelectorHtml(id) {
    const choices = [[2000, '2s'], [5000, '5s'], [10000, '10s'], [30000, '30s'], [0, 'Off']];
    return `<label class="inline-select">Auto-Refresh
      <select id="${id}">${choices.map(([v, l]) => opt(v, l, state.refreshMs)).join('')}</select>
    </label>`;
  }

  function bindRefreshSelector(id, route, fn) {
    const sel = document.getElementById(id);
    if (!sel) return;
    sel.onchange = () => {
      state.refreshMs = Number(sel.value);
      saveDashCfg({ refresh_ms: state.refreshMs });
      startPageTimer(route, fn);
    };
  }

  // Simple single-series sparkline (SVG polyline).
  function sparkline(values, opts = {}) {
    const w = opts.width || 160;
    const h = opts.height || 36;
    const pts = values.filter((v) => Number.isFinite(v));
    if (pts.length < 2) return `<svg class="sparkline" width="${w}" height="${h}" aria-hidden="true"></svg>`;
    const max = Math.max(...pts, opts.min0 === false ? -Infinity : 0) || 1;
    const min = opts.min0 === false ? Math.min(...pts) : 0;
    const span = max - min || 1;
    const step = w / (pts.length - 1);
    const coords = pts.map((v, i) => `${(i * step).toFixed(1)},${(h - 3 - ((v - min) / span) * (h - 6)).toFixed(1)}`);
    return `<svg class="sparkline" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <polyline points="${coords.join(' ')}" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
    </svg>`;
  }

  // ========== Dashboard ==========
  // ---------- Caddy Supervisor and Live Caddy logs cards (dashboard widgets and Settings > Caddy) ----------
  function supervisorCardHtml(opts = {}) {
    const editable = canEditAnyHost();
    const fullControl = canEditGlobal();
    return `<div class="card" id="${opts.id || 'dash-supervisor-card'}">
        <div class="card-header">
          <div>
            <h3>Caddy Supervisor</h3>
            <p id="dash-status-detail" class="muted">Checking status...</p>
          </div>
          <div class="btn-row">
            ${editable ? `<button type="button" id="btn-caddy-start" class="btn btn-primary btn-sm">Start Caddy</button>
              <button type="button" id="btn-caddy-reload" class="btn btn-secondary btn-sm">Apply &amp; Reload</button>` : ''}
            ${fullControl ? '<button type="button" id="btn-caddy-stop" class="btn btn-danger btn-sm">Stop Caddy</button>' : ''}
            ${opts.stats ? '<button type="button" id="btn-caddy-stats" class="btn btn-secondary btn-sm">Caddy stats</button>' : ''}
            ${!editable ? '<span class="badge badge-muted">Read-only</span>' : ''}
            ${opts.setup && isAdmin() ? '<button type="button" id="btn-setup-guide" class="btn btn-secondary btn-sm" title="Certificates, going public, tunnel, first hosts">Setup guide</button>' : ''}
          </div>
        </div>
        <div id="dash-pending" class="pending-banner hidden"></div>
      </div>`;
  }
  // Fills the supervisor card from /api/status.
  function renderSupervisorStatus(st) {
    if (!st) return;
    const detail = document.getElementById('dash-status-detail');
    if (detail) {
      detail.morphHTML = (st.running
        ? `<span class="badge badge-accent">Running</span> &nbsp; PID <strong>${esc(st.pid)}</strong> · Uptime <strong>${esc(st.uptime || '0s')}</strong> · <span class="mono small">${esc(st.caddy_bin || '')}</span>`
        : `<span class="badge badge-danger">Stopped</span> &nbsp; Caddy is not running. <span class="mono small">${esc(st.caddy_bin || '')}</span>`) + supervisorNote(st.supervisor);
    }
    const startBtn = document.getElementById('btn-caddy-start');
    const stopBtn = document.getElementById('btn-caddy-stop');
    if (startBtn) startBtn.disabled = st.running;
    if (stopBtn) stopBtn.disabled = !st.running;
    const pend = document.getElementById('dash-pending');
    if (pend) {
      pend.classList.toggle('hidden', !st.pending_reload);
      pend.morphHTML = `<strong>Changes not applied yet.</strong> ${st.pending_hosts ? `${st.pending_hosts} host(s) have edits that Caddy is not running.` : 'Global settings changed since the last apply.'} <a href="#/sites">Review in Sites &amp; Routes</a>`;
    }
  }
  // Binds Start / Apply / Stop; after() refreshes whatever page shows the card.
  function bindSupervisorCard(after) {
    const act = async (path, okMsg) => {
      try {
        await API.post(path);
        Toast.show(okMsg, 'success');
      } catch (e) {
        Toast.show(e.message, 'error', 8000);
        if (e.data && e.data.output) showOutput('Caddy output', e.data.output);
      }
      after();
      refreshTopbarStatus();
    };
    const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
    on('btn-caddy-start', () => act('/api/caddy/start', 'Caddy started'));
    on('btn-caddy-reload', async (e) => { await applyConfig(e.target); after(); });
    on('btn-caddy-stop', async () => {
      if (await confirmAction('Stop Caddy? All proxied sites will go offline.')) act('/api/caddy/stop', 'Caddy stopped');
    });
    on('btn-setup-guide', openSetupWizard);
  }
  // logsCardHtml is the Live Caddy logs card (dashboard widget).
  function logsCardHtml() {
    return `<div class="card" id="dash-logs-card">
        <div class="card-header">
          <h3>Live Caddy Logs</h3>
          <div class="checkbox-row">
            <label class="toggle-label"><input type="checkbox" id="chk-log-stream" ${checked(state.logStreaming)}> Live Stream</label>
            <label class="toggle-label"><input type="checkbox" id="chk-log-scroll" ${checked(state.logAutoScroll)}> Auto-Scroll</label>
            <label class="toggle-label"><input type="checkbox" id="chk-log-access" ${checked(state.hideAccessLogs)}> Hide Access &amp; Admin API Logs</label>
            <button type="button" id="btn-clear-logs" class="btn btn-secondary btn-sm">Clear</button>
          </div>
        </div>
        <div id="log-viewer" class="log-viewer"></div>
      </div>`;
  }
  async function bindLogsCard() {
    if (!document.getElementById('log-viewer')) return; // the page changed meanwhile
    document.getElementById('btn-clear-logs').onclick = () => { document.getElementById('log-viewer').innerHTML = ''; };
    document.getElementById('chk-log-scroll').onchange = (e) => { state.logAutoScroll = e.target.checked; };
    document.getElementById('chk-log-access').onchange = (e) => {
      state.hideAccessLogs = e.target.checked;
      localStorage.setItem('cmddy_hide_access', state.hideAccessLogs ? '1' : '0');
      loadInitialLogs();
    };
    document.getElementById('chk-log-stream').onchange = (e) => {
      state.logStreaming = e.target.checked;
      if (state.logStreaming) startLogStream(); else closeLogStream();
    };
    await loadInitialLogs();
    if (state.logStreaming) startLogStream();
  }

  // Caddy stats dialog (Settings > Caddy): metrics, per-server telemetry, performance and the binary.
  function openCaddyStats() {
    const ids = ['m-requests', 'm-conns', 'm-inflight', 'm-bandwidth'];
    let timer = null;
    const ov = openOverlay('Caddy stats', `<div class="caddy-stats">
        <div class="stats-grid">${ids.map((id) => DASH_WIDGETS.find((w) => w.id === id).html()).join('')}</div>
        ${perfCardHtml(false)}
        ${DASH_WIDGETS.find((w) => w.id === 'servers').html()}
        ${DASH_WIDGETS.find((w) => w.id === 'binary').html()}
      </div>`, { xl: true, onClose: () => clearInterval(timer) });
    const load = async () => {
      const [m, prof, st] = await Promise.all([
        API.get('/api/metrics').catch(() => null),
        API.get('/api/profiling').catch(() => null),
        API.get('/api/status').catch(() => null),
      ]);
      if (!ov.el.isConnected) return;
      fillCaddyMetrics(m);
      renderPerf(prof, m);
      if (st) loadBinaryInfo(st.pid);
    };
    timer = setInterval(() => { if (!document.hidden) load(); }, 5000);
    load();
    return ov;
  }

  // ---------- Dashboard widgets ----------
  // Every dashboard section is a widget: users add, remove, drag to reorder and resize them
  // (width in twelfths, height in pixels or automatic). The layout is kept per user in this browser.
  const statCard = (label, id, sub, subId) => `<div class="stat-card"><div class="stat-label">${label}</div><div class="stat-value" id="${id}">${id.startsWith('metric') ? '0' : '–'}</div><div class="stat-sub"${subId ? ` id="${subId}"` : ''}>${sub}</div></div>`;
  const DASH_WIDGETS = [
    { id: 'supervisor', group: 'Caddy', title: 'Caddy Supervisor', w: 12, html: () => supervisorCardHtml({ refresh: true, setup: true }) },
    { id: 'live', group: 'Traffic', title: 'Live Traffic', w: 12, off: true, html: () => `<div class="card" id="dash-live-card"><div class="card-header"><div><h3>Live Traffic</h3><p class="muted small" id="live-status">Connecting...</p></div></div><div class="stat-tiles st-tiles" id="live-tiles"></div></div>` },
    { id: 'live-rps', group: 'Traffic', title: 'Requests per Second (Live)', w: 6, off: true, html: () => '<div class="card"><div class="card-header"><h3>Requests per Second</h3></div><div id="live-rps-box"></div></div>' },
    { id: 'live-bw', group: 'Traffic', title: 'Bandwidth (Live)', w: 6, off: true, html: () => '<div class="card"><div class="card-header"><h3>Bandwidth</h3></div><div id="live-bw-box"></div></div>' },
    { id: 'health', group: 'Health', title: 'Backend Health', w: 12, html: () => `<div class="card" id="dash-health-card"><div class="card-header"><div><h3>Backend Health</h3>
        <p class="muted">Every health-checked backend and sign-in server, with outages in the last 24 hours.</p></div>
        <button type="button" class="btn btn-ghost btn-icon btn-sm dh-gear" title="Table settings" aria-label="Table settings">&#9881;</button></div><div id="dash-health"><p class="muted">Loading...</p></div></div>` },
    { id: 'm-requests', group: 'Traffic', title: 'Total Requests', w: 3, off: true, html: () => statCard('Total Requests', 'metric-requests', '– req/s', 'metric-rps') },
    { id: 'm-conns', group: 'Traffic', title: 'Active Connections', w: 3, off: true, html: () => statCard('Active Connections', 'metric-conns', 'Open upstream connections') },
    { id: 'm-inflight', group: 'Traffic', title: 'In-Flight Requests', w: 3, off: true, html: () => statCard('In-Flight Requests', 'metric-inflight', 'Currently processing') },
    { id: 'm-bandwidth', group: 'Traffic', title: 'Bandwidth Served', w: 3, off: true, html: () => statCard('Bandwidth Served', 'metric-bandwidth', 'In: 0 B / Out: 0 B', 'metric-bw-detail') },
    { id: 'x-hosts', group: 'Sites & Certificates', title: 'Hosts', w: 3, off: true, html: () => statCard('Hosts', 'dx-hosts', '&nbsp;', 'dx-hosts-sub') },
    { id: 'x-req', group: 'Traffic', title: 'Requests (24 H)', w: 3, off: true, html: () => statCard('Requests (24 H, History)', 'dx-req', '&nbsp;', 'dx-req-sub') },
    { id: 'x-lat', group: 'Traffic', title: 'Response Time (24 H)', w: 3, off: true, html: () => statCard('Response Time (24 H)', 'dx-lat', '&nbsp;', 'dx-lat-sub') },
    { id: 'x-cert', group: 'Sites & Certificates', title: 'Certificates', w: 3, off: true, html: () => statCard('Certificates', 'dx-cert', '&nbsp;', 'dx-cert-sub') },
    { id: 'tunnel', group: 'SSH Tunnel', title: 'SSH Tunnel', w: 12, off: true, html: () => `<div class="card hidden" id="dash-tunnel-card"><div class="card-header">
        <div><h3>SSH Tunnel</h3><p class="muted" id="dash-tunnel-sub">Reverse tunnel to the public server.</p></div>
        <a class="btn btn-secondary btn-sm" href="#/settings/tunnel">Tunnel settings</a></div><div id="dash-tunnel"></div></div>` },
    { id: 'threats', group: 'Security', title: 'Threat Blocking', w: 12, off: true, html: () => `<div class="card"><div class="card-header"><div><h3>Threat Blocking</h3>
        <p class="muted">fail2ban bans made by CMDdy and CrowdSec decisions.</p></div>
        <a class="btn btn-secondary btn-sm" href="#/threats">Manage bans</a></div><div id="dash-threats"><p class="muted">Loading...</p></div></div>` },
    { id: 'why-blocked', group: 'Security', title: 'Why Was This Blocked?', w: 12, off: true, html: () => `<div class="card" id="dash-why-card"><div class="card-header"><div><h3>Why Was This Blocked?</h3>
        <p class="muted small">Simulate a request against the current rules: enter a hostname, client IP and optionally a path and method.</p></div></div>
        ${requestTesterHtml('dw-why', true)}</div>` },
    { id: 'perf', group: 'Caddy', title: 'Caddy Performance', w: 12, off: true, html: () => perfCardHtml() },
    { id: 'top-sites', group: 'Traffic', title: 'Top Sites', w: 12, off: true, html: () => `<div class="card"><div class="card-header"><div><h3>Top Sites</h3>
        <p class="muted">Counted from Caddy's access logs since CMDdy started.</p></div>
        ${canEditGlobal() ? '<button type="button" id="btn-reset-stats" class="btn btn-secondary btn-sm">Reset counters</button>' : ''}</div>
        <div id="dash-top-sites" class="top-grid"><p class="muted">Loading...</p></div></div>` },
    { id: 'servers', group: 'Caddy', title: 'Per-Server Telemetry', w: 12, off: true, html: () => `<div class="card"><div class="card-header"><h3>Per-Server Telemetry</h3></div>
        <div class="table-wrap"><table><thead><tr><th>Server</th><th>Requests</th><th>Connections</th><th>In-flight</th><th>Bytes read</th><th>Bytes written</th></tr></thead>
        <tbody id="per-service-body"><tr><td colspan="6" class="muted">Loading metrics...</td></tr></tbody></table></div></div>` },
    { id: 'binary', group: 'Caddy', title: 'Caddy Binary', w: 12, off: true, html: () => `<div class="card"><div class="card-header"><div><h3>Caddy Binary</h3>
        <p class="muted">Read once each time the Caddy process starts.</p></div></div><div id="dash-binary"><p class="muted">Loading...</p></div></div>` },
    { id: 'logs', group: 'Caddy', title: 'Live Caddy Logs', w: 12, off: true, html: () => logsCardHtml() },
    { id: 'tunnel-log', group: 'SSH Tunnel', title: 'SSH Tunnel Log', w: 12, off: true, html: () => `<div class="card hidden" id="dash-tunnel-log-card"><div class="card-header">
        <div><h3>SSH Tunnel Log</h3><p class="muted">Output of the SSH client (passwords are hidden).</p></div>
        <div class="checkbox-row"><label class="toggle-label"><input type="checkbox" id="chk-tn-log-scroll" checked> Auto-Scroll</label>
          <a class="btn btn-secondary btn-sm" href="#/settings/tunnel">Tunnel settings</a></div></div>
        <pre class="log-viewer" id="dash-tunnel-log"></pre></div>` },
    // Host system and glance widgets (see renderGlanceWidgets). off: hidden until added (the
    // default dashboard shows Caddy, the host and backend health). group: Add Widget list.
    { id: 'sys-glance', group: 'Host System', title: 'System at a Glance', w: 12, html: () => gw('sys-glance', 'System at a Glance', '<div class="gl-tiles" data-g="sys-glance"></div>') },
    { id: 'sys-cpu', group: 'Host System', title: 'CPU Usage (Gauge)', w: 4, off: true, html: () => gw('sys-cpu', 'CPU Usage', '<div data-g="sys-cpu" class="gl-center"></div>') },
    { id: 'sys-mem', group: 'Host System', title: 'Memory (Ring)', w: 4, off: true, html: () => gw('sys-mem', 'Memory', '<div data-g="sys-mem" class="gl-center"></div>') },
    { id: 'sys-disk', group: 'Host System', title: 'Storage Space', w: 4, off: true, html: () => gw('sys-disk', 'Storage', '<div data-g="sys-disk"></div>') },
    { id: 'sys-cpu-chart', group: 'Host System', title: 'CPU History (Area Chart)', w: 6, off: true, html: () => gw('sys-cpu-chart', 'CPU History', '<div data-g="sys-cpu-chart"></div>') },
    { id: 'sys-mem-chart', group: 'Host System', title: 'Memory History (Area Chart)', w: 6, off: true, html: () => gw('sys-mem-chart', 'Memory History', '<div data-g="sys-mem-chart"></div>') },
    { id: 'sys-net', group: 'Host System', title: 'Network Throughput (Line Chart)', w: 6, off: true, html: () => gw('sys-net', 'Network Throughput', '<div data-g="sys-net"></div>') },
    { id: 'sys-load', group: 'Host System', title: 'Load Average (Bars)', w: 4, off: true, html: () => gw('sys-load', 'Load Average', '<div data-g="sys-load"></div>') },
    { id: 'sys-info', group: 'Host System', title: 'Host Information', w: 4, html: () => gw('sys-info', 'Host', '<div data-g="sys-info"></div>') },
    { id: 'sys-proc', group: 'Host System', title: 'CMDdy Process', w: 4, off: true, html: () => gw('sys-proc', 'CMDdy Process', '<div data-g="sys-proc"></div>') },
    { id: 'g-req-donut', group: 'Traffic', title: 'Request Outcomes (Donut, 24 H)', w: 4, off: true, html: () => gw('g-req-donut', 'Request Outcomes (24 H)', '<div data-g="g-req-donut" class="gl-center"></div>') },
    { id: 'g-top-bars', group: 'Traffic', title: 'Top Sites (Bar Chart)', w: 6, off: true, html: () => gw('g-top-bars', 'Top Sites by Requests', '<div data-g="g-top-bars"></div>') },
    { id: 'g-health-donut', group: 'Health', title: 'Backend Health (Donut)', w: 4, off: true, html: () => gw('g-health-donut', 'Backend Health', '<div data-g="g-health-donut" class="gl-center"></div>') },
    { id: 'g-certs', group: 'Sites & Certificates', title: 'Certificate Status (Meter)', w: 4, off: true, html: () => gw('g-certs', 'Certificates', '<div data-g="g-certs"></div>') },
    { id: 'g-rps', group: 'Traffic', title: 'Requests per Second (Big Number)', w: 4, off: true, html: () => gw('g-rps', 'Requests per Second', '<div data-g="g-rps"></div>') },
    { id: 'g-latency', group: 'Traffic', title: 'Average Latency (Big Number)', w: 4, off: true, html: () => gw('g-latency', 'Average Latency', '<div data-g="g-latency"></div>') },
    { id: 'g-clock', group: 'Host System', title: 'Server Clock', w: 3, off: true, html: () => gw('g-clock', 'Server Time', '<div data-g="g-clock" class="gl-center"></div>') },
    { id: 'g-country-map', group: 'Traffic', title: 'Requests by Country (Map)', w: 6, off: true, html: () => `<div class="card gl-card" id="gw-g-country-map"><div class="card-header"><h3>Requests by Country</h3>
        <button type="button" class="btn btn-ghost btn-icon btn-sm cm-gear" title="Map settings" aria-label="Map settings">&#9881;</button></div>
        <div class="rq-map rq-map-dash" data-g="g-country-map"></div></div>` },
    { id: 'g-caddy-up', group: 'Caddy', title: 'Caddy Uptime', w: 3, off: true, html: () => gw('g-caddy-up', 'Caddy', '<div data-g="g-caddy-up" class="gl-center"></div>') },
    // Admin-only summaries from GET /api/dashboard/integrations (loadDashIntegrations).
    { id: 'g-localdns', group: 'Local DNS', title: 'Local DNS Servers', w: 6, off: true, admin: true, html: () => gw('g-localdns', 'Local DNS Servers', '<div data-g="g-localdns"></div>') },
    { id: 'g-public-ip', group: 'Dynamic DNS', title: 'Public IP', w: 4, off: true, admin: true, html: () => gw('g-public-ip', 'Public IP', '<div data-g="g-public-ip" class="gl-center"></div>') },
    { id: 'g-ddns', group: 'Dynamic DNS', title: 'DDNS Updaters', w: 6, off: true, admin: true, html: () => gw('g-ddns', 'DDNS Updaters', '<div data-g="g-ddns"></div>') },
    { id: 'g-ip-history', group: 'Dynamic DNS', title: 'Public IP Changes', w: 6, off: true, admin: true, html: () => gw('g-ip-history', 'Public IP Changes', '<div data-g="g-ip-history"></div>') },
    { id: 'g-notify', group: 'Notifications', title: 'Recent Notifications', w: 6, off: true, admin: true, html: () => gw('g-notify', 'Recent Notifications', '<div data-g="g-notify"></div>') },
    { id: 'g-notify-24h', group: 'Notifications', title: 'Notifications Sent (24 H)', w: 4, off: true, admin: true, html: () => gw('g-notify-24h', 'Notifications (24 H)', '<div data-g="g-notify-24h"></div>') },
  ];
  const DASH_INT_WIDGETS = ['g-localdns', 'g-public-ip', 'g-ddns', 'g-ip-history', 'g-notify', 'g-notify-24h'];
  // A glance widget's card: its body is filled by renderGlanceWidgets.
  function gw(id, title, body) { return `<div class="card gl-card" id="gw-${id}"><div class="card-header"><h3>${esc(title)}</h3></div>${body}</div>`; }
  const DASH_WIDTHS = [[3, '¼'], [4, '⅓'], [6, '½'], [8, '⅔'], [9, '¾'], [12, 'Full']];
  function perfCardHtml(downloads = true) {
    return `<div class="card" id="dash-perf-card">
        <div class="card-header">
          <div>
            <h3>Caddy Performance</h3>
            <p class="muted" id="perf-sub">Runtime metrics collected from Caddy's admin API.</p>
          </div>
          ${downloads && canEditGlobal() ? `<div class="btn-row">
            <span class="muted small">Download pprof:</span>
            <button type="button" class="btn btn-secondary btn-sm btn-pprof" data-type="profile" data-seconds="10">CPU (10s)</button>
            <button type="button" class="btn btn-secondary btn-sm btn-pprof" data-type="heap">Heap</button>
            <button type="button" class="btn btn-secondary btn-sm btn-pprof" data-type="goroutine">Goroutines</button>
            <button type="button" class="btn btn-secondary btn-sm btn-pprof" data-type="allocs">Allocs</button>
          </div>` : ''}
        </div>
        <div id="perf-grid" class="perf-grid"><p class="muted">Loading performance data...</p></div>
      </div>`;
  }
  // Dashboard layout: GridStack.js (vendored) places widgets on a 12-column grid that
  // drops to 6 columns on tablets and 1 on phones. Each widget is sized to its content
  // ("auto height") until the user resizes it. The layout, widget settings and Auto-Refresh
  // choice are kept per user in the database (GET/PUT/DELETE /api/me/dashboard).
  const DASH_CELL = 10;
  const DASH_REFRESH = [2000, 5000, 10000, 30000, 0];
  // A layout this browser kept before dashboards moved to the database (moved there once).
  function localDashLayout() {
    const u = (state.user && state.user.username) || '';
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(`cmddy_dash_grid:${u}`) || 'null'); } catch { saved = null; }
    if (Array.isArray(saved)) return saved;
    // Older layouts (ordered list with pixel heights) are carried over too.
    let old = null;
    try { old = JSON.parse(localStorage.getItem(`cmddy_dash_layout:${u}`) || 'null'); } catch { old = null; }
    return Array.isArray(old) ? old.map((x) => x && ({ id: x.id, w: x.w, h: x.h ? Math.round(x.h / DASH_CELL) : 0, auto: !x.h, hidden: x.hidden })) : null;
  }
  async function loadDashCfg(first) {
    let d;
    try { d = await API.get('/api/me/dashboard'); } catch { return; }
    state.dashCfg = { widgets: d.widgets || [], settings: d.settings || {}, refresh_ms: d.refresh_ms };
    if (first) {
      const u = (state.user && state.user.username) || '';
      const part = {};
      let ms = null;
      try { ms = localStorage.getItem('cmddy_refresh_ms'); } catch { /* storage blocked */ }
      if (d.refresh_ms == null && ms !== null && DASH_REFRESH.includes(Number(ms))) part.refresh_ms = Number(ms);
      const loc = localDashLayout();
      if (!state.dashCfg.widgets.length && loc && loc.length) part.widgets = dashWidgetsOut(dashLayout(loc));
      if (Object.keys(part).length) saveDashCfg(part);
      try { ['cmddy_refresh_ms', `cmddy_dash_grid:${u}`, `cmddy_dash_layout:${u}`, `cmddy_dash_cmap:${u}`].forEach((k) => localStorage.removeItem(k)); } catch { /* ignore */ }
    }
    if (state.dashCfg.refresh_ms != null) state.refreshMs = state.dashCfg.refresh_ms;
  }
  // saveDashCfg changes parts of the dashboard configuration (widgets, refresh_ms, settings by
  // widget) and sends them shortly after, so a drag that fires many changes saves once.
  let dashSaveTimer = null;
  let dashPending = {};
  function saveDashCfg(part) {
    const c = state.dashCfg;
    if (part.widgets) c.widgets = part.widgets;
    if (part.refresh_ms !== undefined) c.refresh_ms = part.refresh_ms;
    if (part.settings) c.settings = { ...(c.settings || {}), ...part.settings };
    dashPending = { ...dashPending, ...part, settings: part.settings ? { ...(dashPending.settings || {}), ...part.settings } : dashPending.settings };
    clearTimeout(dashSaveTimer);
    dashSaveTimer = setTimeout(flushDashCfg, 400);
  }
  function flushDashCfg(keepalive) {
    clearTimeout(dashSaveTimer);
    dashSaveTimer = null;
    const body = dashPending;
    dashPending = {};
    if (!Object.keys(body).length) return Promise.resolve();
    if (keepalive === true) return fetch('/api/me/dashboard', { method: 'PUT', keepalive: true, credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).catch(() => {});
    return API.put('/api/me/dashboard', body).catch((e) => Toast.show(`Dashboard changes not saved: ${e.message}`, 'error'));
  }
  window.addEventListener('pagehide', () => { if (dashSaveTimer) flushDashCfg(true); });
  window.cmddyFlushDashboard = () => flushDashCfg();
  function dashLayout(from) {
    const saved = from || state.dashCfg.widgets || [];
    const byId = Object.fromEntries(DASH_WIDGETS.map((w) => [w.id, w]));
    const num = (v, lo, hi) => (Number.isInteger(v) && v >= lo && v <= hi ? v : undefined);
    const out = [];
    saved.forEach((x) => {
      if (!x || !byId[x.id] || out.some((o) => o.id === x.id)) return;
      const h = num(x.h, 1, 400);
      out.push({ id: x.id, x: num(x.x, 0, 11), y: num(x.y, 0, 100000), w: num(x.w, 1, 12) || byId[x.id].w, h, auto: x.auto !== false || !h, hidden: Boolean(x.hidden) });
    });
    DASH_WIDGETS.forEach((d) => { if (!out.some((o) => o.id === d.id)) out.push({ id: d.id, w: d.w, auto: true, hidden: Boolean(d.off) }); });
    return out;
  }
  const dashWidgetsOut = (layout) => layout.map(({ id, x, y, w, h, auto, hidden }) => ({ id, x, y, w, h: auto ? undefined : h, auto, hidden }));
  function saveDashLayout(layout) {
    const widgets = dashWidgetsOut(layout);
    if (JSON.stringify(widgets) === JSON.stringify(state.dashCfg.widgets)) return;
    saveDashCfg({ widgets });
  }
  function dashWidgetHtml(x) {
    const d = DASH_WIDGETS.find((w) => w.id === x.id);
    const pos = `${x.x !== undefined ? ` gs-x="${x.x}"` : ''}${x.y !== undefined ? ` gs-y="${x.y}"` : ''}${!x.auto && x.h ? ` gs-h="${x.h}"` : ''}`;
    return `<div class="grid-stack-item dw${x.hidden ? ' dw-hidden' : ''}${x.auto ? '' : ' dw-fixed'}" data-w="${x.id}" gs-id="${x.id}" gs-w="${x.w}"${pos}${x.auto ? ' gs-size-to-content="true"' : ''} aria-label="${esc(d.title)}">
      <div class="grid-stack-item-content"><div class="dw-body">
        <div class="dw-tools" role="toolbar" aria-label="${esc(d.title)} widget">
          <span class="dw-grip" title="Drag to move" aria-hidden="true">&#x2630;</span>
          <span class="dw-name">${esc(d.title)}</span>
          <button type="button" class="btn btn-ghost btn-sm dw-prev" title="Move earlier" aria-label="Move ${esc(d.title)} earlier">&#8593;</button>
          <button type="button" class="btn btn-ghost btn-sm dw-next" title="Move later" aria-label="Move ${esc(d.title)} later">&#8595;</button>
          <select class="dw-width input-sm" title="Width" aria-label="Width">${DASH_WIDTHS.map(([n, l]) => opt(n, l, x.w)).join('')}</select>
          <button type="button" class="btn btn-ghost btn-sm dw-autoh" title="Size to content" ${x.auto ? 'disabled' : ''}>Auto Height</button>
          <button type="button" class="btn btn-ghost btn-sm dw-remove" title="Remove widget" aria-label="Remove ${esc(d.title)}">&times;</button>
        </div>
        ${d.html()}
      </div></div>
    </div>`;
  }
  // Customize mode: drag the grip to move, drag an edge or corner (or pick a width) to
  // resize, arrows to move with the keyboard, × to remove.
  function bindDashWidgets(gridEl) {
    let layout = dashLayout();
    const parked = document.getElementById('dash-parked');
    const toolbar = document.getElementById('dash-toolbar');
    const item = (id) => layout.find((x) => x.id === id);
    const elOf = (id) => document.querySelector(`.dw[data-w="${id}"]`);
    if (!window.GridStack) { gridEl.classList.add('dash-fallback'); return; }
    const grid = window.GridStack.init({
      column: 12, cellHeight: DASH_CELL, margin: 8, float: false, staticGrid: true, animate: false,
      handle: '.dw-grip', resizable: { handles: 'e,s,se' }, alwaysShowResizeHandle: true,
      columnOpts: { breakpointForWindow: true, breakpoints: [{ w: 640, c: 1 }, { w: 1100, c: 6 }] },
    }, gridEl);
    state.dashGrid = grid;
    // Keep the page order (keyboard and screen readers) the same as the visual order.
    // Items in grid order. removeWidget fires 'change' while the removed element is
    // still in the DOM without a gridstackNode, so skip those.
    const ordered = () => grid.getGridItems().filter((el) => el.gridstackNode)
      .sort((a, b) => (a.gridstackNode.y - b.gridstackNode.y) || (a.gridstackNode.x - b.gridstackNode.x));
    const sortDom = () => ordered().forEach((el) => gridEl.appendChild(el));
    const save = () => {
      if (grid.getColumn() === 12) {
        grid.getGridItems().forEach((el) => {
          const n = el.gridstackNode;
          const x = item(el.dataset.w);
          if (!x || !n) return;
          Object.assign(x, { x: n.x, y: n.y, w: n.w, h: x.auto ? undefined : n.h });
        });
      }
      sortDom();
      saveDashLayout(layout);
      refreshAddList();
    };
    const apply = (x) => {
      const el = elOf(x.id);
      el.classList.toggle('dw-fixed', !x.auto);
      el.classList.toggle('dw-hidden', x.hidden);
      el.querySelector('.dw-width').value = String(x.w);
      el.querySelector('.dw-autoh').disabled = x.auto;
    };
    // Auto-height widgets follow their content as data loads.
    const fit = new window.ResizeObserver((entries) => entries.forEach((en) => {
      const el = en.target.closest('.grid-stack-item');
      const n = el && el.gridstackNode;
      if (!n || !n.sizeToContent) return;
      const rows = Math.ceil((en.target.offsetHeight + 16) / DASH_CELL);
      if (rows !== n.h) grid.resizeToContent(el);
    }));
    gridEl.querySelectorAll('.dw-body').forEach((b) => fit.observe(b));
    // Re-flow visible widgets in the given order, packing them left to right.
    const reflow = (order) => {
      grid.batchUpdate();
      order.forEach((el, i) => grid.update(el, { x: 0, y: i * 1000 }));
      grid.compact('list', true);
      grid.batchUpdate(false);
      save();
    };
    const refreshAddList = () => {
      const sel = document.getElementById('dash-add');
      const hidden = layout.filter((x) => x.hidden);
      // Grouped alphabetically, with the widgets of each group in alphabetical order.
      const byGroup = {};
      hidden.forEach((x) => {
        const d = DASH_WIDGETS.find((w) => w.id === x.id);
        if (d.admin && !isAdmin()) return;
        (byGroup[d.group || 'Other'] = byGroup[d.group || 'Other'] || []).push(d);
      });
      const cmp = (a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' });
      sel.innerHTML = `<option value="">${hidden.length ? 'Add widget...' : 'All widgets shown'}</option>${Object.keys(byGroup).sort(cmp).map((g) => `<optgroup label="${esc(g)}">${byGroup[g].sort((a, b) => cmp(a.title, b.title)).map((d) => opt(d.id, d.title, '')).join('')}</optgroup>`).join('')}`;
      sel.disabled = !hidden.length;
    };
    refreshAddList();
    grid.on('change', save);
    grid.on('resizestop', (e, el) => {
      const x = item(el.dataset.w);
      x.auto = false;
      grid.update(el, { sizeToContent: false });
      apply(x);
      save();
    });
    const show = (x) => {
      const el = elOf(x.id);
      x.hidden = false;
      el.classList.remove('dw-hidden');
      gridEl.appendChild(el);
      grid.makeWidget(el, { w: x.w, sizeToContent: x.auto, autoPosition: true });
      fit.observe(el.querySelector('.dw-body'));
      apply(x);
      if (DASH_INT_WIDGETS.includes(x.id)) loadDashIntegrations();
      if (x.id === 'g-country-map') loadDashCountryMap(true);
    };
    const hide = (x) => {
      const el = elOf(x.id);
      x.hidden = true;
      grid.removeWidget(el, false);
      parked.appendChild(el);
      apply(x);
    };
    document.getElementById('dash-add').onchange = (e) => {
      const x = item(e.target.value);
      if (!x) return;
      layout = layout.filter((o) => o !== x).concat(x); // added widgets go to the end
      show(x);
      reflow(ordered().filter((el) => el !== elOf(x.id)).concat(elOf(x.id)));
      if (x.id.startsWith('sys-')) loadDashSystem(); else renderGlanceWidgets();
    };
    document.getElementById('dash-edit').onclick = () => {
      const on = !gridEl.classList.contains('dash-editing');
      gridEl.classList.toggle('dash-editing', on);
      toolbar.classList.toggle('is-editing', on);
      grid.setStatic(!on);
      document.getElementById('dash-edit').textContent = on ? 'Done' : 'Customize';
    };
    document.getElementById('dash-reset').onclick = async () => {
      if (!await confirmAction('Reset the dashboard to the default widgets and layout?', { ok: 'Reset' })) return;
      state.dashCfg.widgets = [];
      layout = dashLayout();
      grid.batchUpdate();
      layout.forEach((x) => {
        const el = elOf(x.id);
        const inGrid = Boolean(el.gridstackNode);
        if (x.hidden && inGrid) hide(x);
        else if (!x.hidden && !inGrid) show(x);
        if (!x.hidden) grid.update(el, { w: x.w, sizeToContent: true });
        apply(x);
      });
      grid.batchUpdate(false);
      reflow(layout.filter((x) => !x.hidden).map((x) => elOf(x.id)));
    };
    const bindItem = (el) => {
      const x = item(el.dataset.w);
      el.querySelector('.dw-remove').onclick = () => { hide(x); save(); };
      el.querySelector('.dw-width').onchange = (e) => { x.w = Number(e.target.value); grid.update(el, { w: x.w }); apply(x); save(); };
      el.querySelector('.dw-autoh').onclick = () => { x.auto = true; grid.update(el, { sizeToContent: true }); grid.resizeToContent(el); apply(x); save(); };
      // Arrows move a widget past the next visible one (keyboard alternative to dragging).
      const step = (d) => {
        const order = ordered();
        const i = order.indexOf(el);
        const j = i + d;
        if (i < 0 || j < 0 || j >= order.length) return;
        [order[i], order[j]] = [order[j], order[i]];
        reflow(order);
        el.querySelector(d < 0 ? '.dw-prev' : '.dw-next').focus();
      };
      el.querySelector('.dw-prev').onclick = () => step(-1);
      el.querySelector('.dw-next').onclick = () => step(1);
    };
    document.querySelectorAll('.dw').forEach(bindItem);
    sortDom();
  }

  async function renderDashboard() {
    // Read the configuration again (another tab or device may have changed it) unless a save is pending.
    if (!dashSaveTimer) await loadDashCfg();
    if (state.currentRoute !== 'dashboard') return;
    const main = document.getElementById('main-content');
    const fullControl = canEditGlobal();
    const layout = dashLayout();
    main.innerHTML = `
      <div id="dash-missing" class="hidden"></div>
      <div class="dash-toolbar" id="dash-toolbar">
        <select id="dash-add" class="input-sm dash-edit-only" aria-label="Add widget"></select>
        <button type="button" id="dash-reset" class="btn btn-secondary btn-sm dash-edit-only">Reset layout</button>
        ${refreshSelectorHtml('dash-refresh')}
        <button type="button" id="dash-edit" class="btn btn-secondary btn-sm" title="Add, remove, move and resize dashboard widgets">Customize</button>
      </div>
      <div class="grid-stack dash-grid" id="dash-grid">${layout.filter((x) => !x.hidden).map(dashWidgetHtml).join('')}</div>
      <div id="dash-parked" class="dash-parked">${layout.filter((x) => x.hidden).map(dashWidgetHtml).join('')}</div>
    `;
    bindDashWidgets(document.getElementById('dash-grid'));
    bindRequestTester(main, 'dw-why', null);
    bindSupervisorCard(updateDashboardData);
    if (fullControl) {
      document.querySelectorAll('.btn-pprof').forEach((b) => {
        b.onclick = async () => {
          const t = b.dataset.type;
          const secs = b.dataset.seconds ? `&seconds=${b.dataset.seconds}` : '';
          const label = b.textContent;
          b.disabled = true;
          b.textContent = t === 'profile' ? 'Profiling...' : 'Fetching...';
          try {
            await API.download(`/api/profiling/download?type=${t}${secs}`, `caddy-${t}.pprof`);
          } catch (e) { Toast.show(e.message, 'error'); }
          b.disabled = false;
          b.textContent = label;
        };
      });
      document.getElementById('btn-reset-stats').onclick = async () => {
        if (!await confirmAction('Reset all per-site counters?')) return;
        try { await API.post('/api/stats/sites/reset'); updateDashboardData(); } catch (e) { Toast.show(e.message, 'error'); }
      };
    }
    bindRefreshSelector('dash-refresh', 'dashboard', updateDashboardData);

    const logsReady = bindLogsCard();
    await updateDashboardData();
    await logsReady;
    if (state.currentRoute !== 'dashboard') return;
    loadMissingBanner();
    openLiveSocket();
    let missingAt = Date.now();
    startPageTimer('dashboard', () => {
      updateDashboardData();
      if (Date.now() - missingAt > 60000) { missingAt = Date.now(); loadMissingBanner(); }
    });
  }

  async function loadBinaryInfo(pid) {
    const el = document.getElementById('dash-binary');
    if (!el) return;
    let pi;
    try { pi = await API.get('/api/caddy/process'); } catch { return; }
    state.binInfoPid = pid;
    state.binInfoPending = Boolean(pi.info_pending || (pi.running && !pi.info));
    const info = pi.info;
    const plugins = info && info.plugins && info.plugins.length
      ? info.plugins.map((p) => `<span class="badge badge-muted" title="${esc(p.modules.join('\n'))}">${esc(p.package.replace(/^github\.com\//, ''))} · ${p.modules.length}</span>`).join(' ')
      : (info ? '<span class="muted">Standard modules only</span>' : '<span class="muted">Not read yet</span>');
    el.morphHTML = `<div class="kv-grid kv-wide">
      <span>Executable</span><span class="mono">${esc(pi.binary)}${info && info.size ? ` <span class="muted small">(${formatBytes(info.size)}${info.modified ? ', modified ' + esc(formatTime(info.modified)) : ''})</span>` : ''}</span>
      <span>Version</span><span class="mono">${esc(info ? (info.version || '?') : (pi.info_pending ? 'reading...' : '–'))}</span>
      <span>Plugins</span><span>${plugins}</span>
      <span>Command line</span><span class="mono">${esc(pi.args && pi.args.length ? pi.command : '(Caddy has not been started yet)')}</span>
      <span>Working dir</span><span class="mono">${esc(pi.work_dir || '–')}</span>
      <span>Started</span><span>${pi.running && pi.started_at ? esc(formatTime(pi.started_at)) + ` · PID ${esc(pi.pid)}` : '<span class="muted">not running</span>'}</span>
    </div>${info && info.error ? `<p class="form-error" style="margin-top:8px">${esc(info.error)}</p>` : ''}`;
  }

  function supervisorNote(sv) {
    if (!sv) return '';
    const parts = [];
    if (sv.next_restart_at && !sv.next_restart_at.startsWith('0001')) {
      const secs = Math.max(0, Math.round((new Date(sv.next_restart_at) - Date.now()) / 1000));
      parts.push(`<span class="badge badge-warning">Restarting in ${secs}s (attempt ${sv.restarts})</span>`);
    }
    if (sv.gave_up) parts.push('<span class="badge badge-danger">Auto-restart gave up</span>');
    if (sv.total_restarts) parts.push(`<span class="muted small">${sv.total_restarts} automatic restart${sv.total_restarts === 1 ? '' : 's'}</span>`);
    if (sv.last_exit && sv.last_exit_at && !sv.last_exit_at.startsWith('0001')) {
      parts.push(`<span class="muted small" title="${esc(sv.last_exit)}">Last crash ${esc(relTime(sv.last_exit_at))}: ${esc(sv.last_exit.slice(0, 80))}</span>`);
    }
    return parts.length ? `<div class="sup-note">${parts.join(' ')}</div>` : '';
  }

  function perfTile(label, value, sub, series, opts) {
    return `<div class="perf-tile">
      <div class="stat-label">${esc(label)}</div>
      <div class="perf-value">${esc(value)}</div>
      <div class="perf-spark">${sparkline(series, opts)}</div>
      <div class="stat-sub">${esc(sub || '')}</div>
    </div>`;
  }

  function renderPerf(prof, metrics) {
    const grid = document.getElementById('perf-grid');
    if (!grid) return;
    const sub = document.getElementById('perf-sub');
    if (!prof || !prof.available) {
      grid.morphHTML = `<p class="muted">${esc((prof && prof.error) || 'Caddy is not running or its admin API is unreachable.')}</p>`;
      return;
    }
    const now = Date.now();
    const hist = state.perfHistory;
    const prev = hist[hist.length - 1];
    const point = {
      t: now,
      cpuTotal: prof.cpu_seconds_total,
      reqTotal: metrics ? metrics.total_requests : 0,
      heap: prof.heap_alloc_bytes,
      rss: prof.resident_mem_bytes || prof.sys_bytes,
      goroutines: prof.goroutines,
      latency: prof.avg_request_latency_ms,
      gc: prof.gc_count,
      cpuPct: NaN,
      rps: NaN,
    };
    if (prev) {
      const dt = (now - prev.t) / 1000;
      if (dt > 0) {
        if (point.cpuTotal >= prev.cpuTotal) point.cpuPct = ((point.cpuTotal - prev.cpuTotal) / dt) * 100;
        if (point.reqTotal >= prev.reqTotal) point.rps = (point.reqTotal - prev.reqTotal) / dt;
      }
    }
    hist.push(point);
    while (hist.length > 60) hist.shift();
    const series = (k) => hist.map((p) => p[k]);
    const last = (k) => point[k];

    const rpsEl = document.getElementById('metric-rps');
    if (rpsEl) rpsEl.textContent = Number.isFinite(point.rps) ? `${point.rps.toFixed(1)} req/s` : '– req/s';

    grid.morphHTML = [
      perfTile('CPU', Number.isFinite(last('cpuPct')) ? last('cpuPct').toFixed(1) + '%' : '–', `${(prof.cpu_seconds_total || 0).toFixed(1)} CPU-seconds total`, series('cpuPct')),
      perfTile('Requests / sec', Number.isFinite(last('rps')) ? last('rps').toFixed(1) : '–', 'All HTTP servers', series('rps')),
      perfTile('Avg latency', formatMs(last('latency')), 'Mean request duration', series('latency')),
      perfTile('Heap in use', formatBytes(last('heap')), `${formatNum(prof.heap_objects)} objects`, series('heap')),
      perfTile('Process memory', formatBytes(last('rss')), prof.resident_mem_bytes ? 'Resident set size' : 'Reserved from OS', series('rss')),
      perfTile('Goroutines', formatNum(last('goroutines')), `${formatNum(prof.threads)} OS threads`, series('goroutines')),
      perfTile('GC cycles', formatNum(last('gc')), `${(prof.gc_total_pause_ms || 0).toFixed(1)} ms total pause`, series('gc'), { min0: false }),
    ].join('');
    if (sub) sub.textContent = `Runtime metrics from Caddy's admin API · updated ${new Date(prof.fetched_at || now).toLocaleTimeString()} · ${hist.length} samples`;
  }

  function topList(title, items, valueFn, fmt) {
    const max = Math.max(...items.map(valueFn), 0) || 1;
    const rows = items.length === 0
      ? '<li class="muted empty">No traffic recorded yet.</li>'
      : items.map((s, i) => `
        <li>
          <span class="rank">${i + 1}</span>
          <span class="top-name" title="${esc(s.hostnames)}">${esc(s.host_name)}</span>
          <span class="top-val">${esc(fmt(valueFn(s)))}</span>
          <span class="meter"><span style="width:${Math.max(3, (valueFn(s) / max) * 100).toFixed(1)}%"></span></span>
        </li>`).join('');
    return `<div class="top-card"><h4>${esc(title)}</h4><ol class="top-list">${rows}</ol></div>`;
  }

  function topSitesHtml(stats, n = 3) {
    const top = (fn) => stats.filter((s) => fn(s) > 0).sort((a, b) => fn(b) - fn(a)).slice(0, n);
    return [
      topList('Most requests', top((s) => s.accesses), (s) => s.accesses, formatNum),
      topList('Most bandwidth', top((s) => s.bandwidth), (s) => s.bandwidth, formatBytes),
      topList('Most server errors (5xx)', top((s) => s.errors), (s) => s.errors, formatNum),
      topList('Slowest (avg latency)', top((s) => s.avg_latency_ms), (s) => s.avg_latency_ms, formatMs),
    ].join('');
  }

  // Fills the Caddy metric tiles and the per-server table (dashboard widgets and the Caddy stats dialog).
  function fillCaddyMetrics(m) {
    if (!m) return;
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    set('metric-requests', formatNum(m.total_requests));
    set('metric-conns', formatNum(m.active_connections));
    set('metric-inflight', formatNum(m.in_flight_requests));
    set('metric-bandwidth', formatBytes((m.total_bytes_read || 0) + (m.total_bytes_written || 0)));
    set('metric-bw-detail', `In: ${formatBytes(m.total_bytes_read)} / Out: ${formatBytes(m.total_bytes_written)}`);
    const tbody = document.getElementById('per-service-body');
    if (tbody) {
      const services = Object.entries(m.per_service || {});
      tbody.morphHTML = services.length === 0
        ? `<tr><td colspan="6" class="muted">${m.error ? esc(m.error) : 'No per-server metrics reported yet.'}</td></tr>`
        : services.map(([name, sm]) => `
          <tr><td class="mono">${esc(name)}</td><td>${formatNum(sm.requests)}</td><td>${formatNum(sm.connections)}</td>
          <td>${formatNum(sm.in_flight)}</td><td>${formatBytes(sm.bytes_read)}</td><td>${formatBytes(sm.bytes_written)}</td></tr>`).join('');
    }
  }

  // ---------- Glance widgets: host system stats and other compact views ----------
  const glVisible = (id) => Boolean(document.querySelector(`.dw[data-w="${id}"]:not(.dw-hidden) [data-g="${id}"]`));
  const glLevel = (pct) => (pct >= 90 ? 'crit' : (pct >= 75 ? 'warn' : 'good'));
  const glColor = (pct) => CH[glLevel(pct)];
  const pct1 = (v) => `${(Number(v) || 0).toFixed(Number(v) >= 10 ? 0 : 1)}%`;
  function meterHtml(pct, label) {
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    return `<div class="gl-meter" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${p.toFixed(0)}"${label ? ` aria-label="${esc(label)}"` : ''}><span class="gl-meter-${glLevel(p)}" style="width:${p.toFixed(1)}%"></span></div>`;
  }
  // Half-circle gauge for a 0-100 value.
  function gaugeSvg(pct, text, sub) {
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    const r = 70, cx = 90, cy = 86, len = Math.PI * r;
    const arc = `M${cx - r},${cy} A${r},${r} 0 0 1 ${cx + r},${cy}`;
    return `<svg class="gl-gauge" viewBox="0 0 180 104" role="img" aria-label="${esc(text)}">
      <path d="${arc}" fill="none" stroke="${CH.grid}" stroke-width="14" stroke-linecap="round"/>
      <path d="${arc}" fill="none" stroke="${glColor(p)}" stroke-width="14" stroke-linecap="round" stroke-dasharray="${(len * p / 100).toFixed(1)} ${len.toFixed(1)}"/>
      <text x="${cx}" y="${cy - 14}" text-anchor="middle" class="gl-gauge-val">${esc(text)}</text>
      <text x="${cx}" y="${cy + 12}" text-anchor="middle" class="gl-gauge-sub">${esc(sub || '')}</text></svg>`;
  }
  // Donut chart. parts: [{ label, value, color }]; ring mode when one part is a percentage.
  function donutSvg(parts, center, sub) {
    const total = parts.reduce((n, x) => n + Math.max(0, Number(x.value) || 0), 0);
    const r = 52, c = 2 * Math.PI * r;
    let off = 0;
    const segs = total ? parts.filter((x) => x.value > 0).map((x) => {
      const l = (x.value / total) * c;
      const seg = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${x.color}" stroke-width="18" stroke-dasharray="${l.toFixed(2)} ${(c - l).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 70 70)"><title>${esc(x.label)}: ${esc(formatNum(x.value))}</title></circle>`;
      off += l;
      return seg;
    }).join('') : '';
    return `<div class="gl-donut"><svg viewBox="0 0 140 140" role="img" aria-label="${esc(center)} ${esc(sub || '')}">
        <circle cx="70" cy="70" r="${r}" fill="none" stroke="${CH.grid}" stroke-width="18"/>${segs}
        <text x="70" y="70" text-anchor="middle" class="gl-donut-val">${esc(center)}</text>
        <text x="70" y="88" text-anchor="middle" class="gl-gauge-sub">${esc(sub || '')}</text></svg>
      <div class="ch-legend gl-legend">${parts.map((x) => `<span><i style="background:${x.color}"></i>${esc(x.label)} <strong>${esc(x.fmt ? x.fmt(x.value) : formatNum(x.value))}</strong></span>`).join('')}</div></div>`;
  }
  // Area chart over the samples kept in this page (values 0..max).
  function areaSvg(series, opts = {}) {
    const W = 400, H = opts.height || 110, T = 6, B = 4;
    const n = Math.max(...series.map((x) => x.values.length), 0);
    if (n < 2) return '<p class="muted small">Collecting samples...</p>';
    const max = opts.max || niceMax(Math.max(1, ...series.flatMap((x) => x.values.filter(Number.isFinite))));
    const y = (v) => T + (H - T - B) * (1 - Math.max(0, Math.min(max, v)) / max);
    const x = (i) => (i / (n - 1)) * W;
    const paths = series.map((sr) => {
      const pts = sr.values.map((v, i) => `${x(i).toFixed(1)},${y(Number.isFinite(v) ? v : 0).toFixed(1)}`);
      return `${sr.fill === false ? '' : `<path d="M0,${H - B} L${pts.join(' L')} L${W},${H - B} Z" fill="${sr.color}" opacity="0.18"/>`}<polyline points="${pts.join(' ')}" fill="none" stroke="${sr.color}" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>`;
    }).join('');
    const grid = [0.25, 0.5, 0.75].map((f) => `<line x1="0" x2="${W}" y1="${y(max * f).toFixed(1)}" y2="${y(max * f).toFixed(1)}" stroke="${CH.grid}" stroke-width="1" vector-effect="non-scaling-stroke"/>`).join('');
    return `<div class="gl-area"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${esc(opts.title || '')}">${grid}${paths}</svg>
      <div class="gl-area-scale muted small"><span>${esc(opts.fmt ? opts.fmt(max) : String(max))}</span><span>${esc(opts.span || '')}</span></div>
      ${series.length > 1 ? `<div class="ch-legend">${series.map((sr) => `<span><i style="background:${sr.color}"></i>${esc(sr.label)}</span>`).join('')}</div>` : ''}</div>`;
  }
  function glTile(label, value, sub, pct) {
    return `<div class="gl-tile"><div class="stat-label">${esc(label)}</div><div class="gl-tile-val">${value}</div>${pct === undefined ? '' : meterHtml(pct, label)}<div class="stat-sub">${sub}</div></div>`;
  }

  async function loadDashSystem() {
    if (!DASH_WIDGETS.some((d) => d.id.startsWith('sys-') && glVisible(d.id))) return;
    let d;
    try { d = await API.get('/api/dashboard/system'); } catch { return; }
    if (state.currentRoute !== 'dashboard') return;
    state.sysInfo = d;
    const h = state.sysHist || (state.sysHist = []);
    h.push({ t: Date.now(), cpu: d.cpu_available ? d.cpu_percent : NaN, mem: d.mem_available ? d.mem_pct : NaN, rx: d.net_rx_rate, tx: d.net_tx_rate });
    while (h.length > 120) h.shift();
    renderGlanceWidgets();
  }

  // Fills every visible glance widget from the data the dashboard already loaded.
  function renderGlanceWidgets() {
    if (state.currentRoute !== 'dashboard') return;
    const fill = (id, fn) => { if (!glVisible(id)) return; const el = document.querySelector(`[data-g="${id}"]`); try { el.morphHTML = fn(); } catch (e) { el.morphHTML = `<p class="form-error small">${esc(e.message)}</p>`; } };
    const na = '<p class="muted small">Not available on this system.</p>';
    const d = state.sysInfo;
    const hist = state.sysHist || [];
    const span = hist.length > 1 ? `last ${durText((hist[hist.length - 1].t - hist[0].t) / 1000)}` : '';
    if (d) {
      const fullest = (d.disks || []).reduce((a, x) => (!a || x.pct > a.pct ? x : a), null);
      fill('sys-glance', () => [
        glTile('CPU', d.cpu_available ? pct1(d.cpu_percent) : '–', `${d.cpus} core${d.cpus === 1 ? '' : 's'}${d.load_available ? ` · load ${d.load[0].toFixed(2)}` : ''}`, d.cpu_available ? d.cpu_percent : undefined),
        glTile('Memory', d.mem_available ? pct1(d.mem_pct) : '–', d.mem_available ? `${esc(formatBytes(d.mem_used))} of ${esc(formatBytes(d.mem_total))}` : 'not available', d.mem_available ? d.mem_pct : undefined),
        glTile('Storage', fullest ? pct1(fullest.pct) : '–', fullest ? `${esc(formatBytes(fullest.free))} free on <span class="mono">${esc(fullest.path)}</span>` : 'not available', fullest ? fullest.pct : undefined),
        glTile('Uptime', d.uptime_available ? esc(durText(d.uptime_sec)) : '–', `${esc(d.hostname || '')} · ${esc(d.os)}/${esc(d.arch)}`),
      ].join(''));
      fill('sys-cpu', () => (d.cpu_available ? gaugeSvg(d.cpu_percent, pct1(d.cpu_percent), `${d.cpus} cores`) + (d.load_available ? `<p class="muted small">Load ${d.load.map((v) => v.toFixed(2)).join(' · ')}</p>` : '') : na));
      fill('sys-mem', () => (d.mem_available ? donutSvg([
        { label: 'Used', value: d.mem_used, color: glColor(d.mem_pct), fmt: formatBytes },
        { label: 'Available', value: d.mem_free, color: CH.grid, fmt: formatBytes },
      ], pct1(d.mem_pct), `of ${formatBytes(d.mem_total)}`) + (d.swap_total ? `<div class="gl-row"><span class="small">Swap ${esc(formatBytes(d.swap_used))} / ${esc(formatBytes(d.swap_total))}</span>${meterHtml(d.swap_used / d.swap_total * 100, 'Swap')}</div>` : '') : na));
      fill('sys-disk', () => ((d.disks || []).length ? (d.disks || []).map((x) => `<div class="gl-row">
          <div class="gl-row-head"><span class="mono small" title="${esc(x.path)}">${esc(x.path)}</span><span class="small">${pct1(x.pct)}</span></div>
          ${meterHtml(x.pct, x.path)}<div class="muted small">${esc(formatBytes(x.free))} free of ${esc(formatBytes(x.total))}</div></div>`).join('') : na));
      fill('sys-cpu-chart', () => (d.cpu_available ? areaSvg([{ label: 'CPU', color: CH.blue, values: hist.map((x) => x.cpu) }], { max: 100, fmt: (v) => `${v}%`, span, title: 'CPU usage' }) : na));
      fill('sys-mem-chart', () => (d.mem_available ? areaSvg([{ label: 'Memory', color: CH.aqua, values: hist.map((x) => x.mem) }], { max: 100, fmt: (v) => `${v}%`, span, title: 'Memory usage' }) : na));
      fill('sys-net', () => (d.net_available ? `<div class="gl-pair"><span>&darr; <strong>${esc(formatBytes(d.net_rx_rate))}/s</strong></span><span>&uarr; <strong>${esc(formatBytes(d.net_tx_rate))}/s</strong></span><span class="muted small">since boot ${esc(formatBytes(d.net_rx))} in · ${esc(formatBytes(d.net_tx))} out</span></div>`
        + areaSvg([{ label: 'Received', color: CH.blue, values: hist.map((x) => x.rx) }, { label: 'Sent', color: CH.warn, values: hist.map((x) => x.tx), fill: false }], { fmt: (v) => `${formatBytes(v)}/s`, span, title: 'Network throughput' }) : na));
      fill('sys-load', () => (d.load_available ? ['1 min', '5 min', '15 min'].map((l, i) => `<div class="gl-row"><div class="gl-row-head"><span class="small">${l}</span><span class="small"><strong>${d.load[i].toFixed(2)}</strong> <span class="muted">/ ${d.cpus} cores</span></span></div>${meterHtml(d.load[i] / d.cpus * 100, l)}</div>`).join('') : na));
      fill('sys-info', () => `<div class="kv-grid gl-kv">
          <span>Hostname</span><span class="mono">${esc(d.hostname || '–')}</span>
          <span>System</span><span>${esc(d.os)} / ${esc(d.arch)}</span>
          <span>CPU cores</span><span>${esc(d.cpus)}</span>
          <span>Memory</span><span>${d.mem_available ? esc(formatBytes(d.mem_total)) : '–'}</span>
          <span>Up</span><span>${d.uptime_available ? esc(durText(d.uptime_sec)) : '–'}</span>
          <span>Disks</span><span>${esc((d.disks || []).length)}</span></div>`);
      fill('sys-proc', () => `<div class="kv-grid gl-kv">
          <span>Running for</span><span>${esc(durText((Date.now() - new Date(d.process.started_at)) / 1000))}</span>
          <span>Goroutines</span><span>${esc(formatNum(d.process.goroutines))}</span>
          <span>Heap in use</span><span>${esc(formatBytes(d.process.heap_bytes))}</span>
          <span>From the OS</span><span>${esc(formatBytes(d.process.sys_bytes))}</span>
          <span>Go</span><span class="mono">${esc(d.process.go_version)}</span></div>`);
    }
    const g = (state.dashStats && state.dashStats.global) || {};
    const rq = g.requests || {};
    fill('g-req-donut', () => {
      if (rq.available === false) return '<p class="muted small">Request history is off.</p>';
      const total = rq.total || 0;
      const bad = (rq.blocked || 0) + (rq.client_errors || 0) + (rq.server_errors || 0);
      return donutSvg([
        { label: 'OK', value: Math.max(0, total - bad), color: CH.good },
        { label: 'Blocked', value: rq.blocked || 0, color: CH.crit },
        { label: '4xx', value: rq.client_errors || 0, color: CH.warn },
        { label: '5xx', value: rq.server_errors || 0, color: CH.alt },
      ], formatNum(total), 'requests');
    });
    fill('g-top-bars', () => {
      const top = (state.dashSites || []).filter((x) => x.accesses > 0).sort((a, b) => b.accesses - a.accesses).slice(0, 8);
      if (!top.length) return '<p class="muted small">No traffic recorded yet.</p>';
      const max = top[0].accesses;
      return `<div class="gl-bars">${top.map((x) => `<div class="gl-bar-row"><span class="gl-bar-name" title="${esc(x.hostnames)}">${esc(x.host_name)}</span>
        <span class="gl-bar"><span style="width:${(x.accesses / max * 100).toFixed(1)}%"></span></span><span class="gl-bar-val">${esc(formatNum(x.accesses))}</span></div>`).join('')}</div>`;
    });
    fill('g-health-donut', () => {
      const rows = (state.dashHealth && state.dashHealth.rows) || [];
      if (!rows.length) return '<p class="muted small">No health-checked backends.</p>';
      const n = (st) => rows.filter((r) => r.status.state === st).length;
      return donutSvg([{ label: 'Up', value: n('up'), color: CH.good }, { label: 'Down', value: n('down'), color: CH.crit }, { label: 'Unknown', value: rows.length - n('up') - n('down'), color: CH.ink }], `${n('up')}/${rows.length}`, 'up');
    });
    fill('g-certs', () => {
      const ce = g.certificates || {};
      if (ce.error) return `<p class="muted small">${esc(ce.error)}</p>`;
      const total = ce.total || 0;
      if (!total) return '<p class="muted small">No certificates stored yet.</p>';
      const ok = Math.max(0, total - (ce.expired || 0) - (ce.expiring || 0));
      const seg = (v, c, l) => (v ? `<span style="flex:${v};background:${c}" title="${esc(l)}: ${v}"></span>` : '');
      return `<div class="gl-big">${esc(formatNum(total))}</div><div class="gl-seg">${seg(ok, CH.good, 'Valid')}${seg(ce.expiring || 0, CH.warn, 'Expiring soon')}${seg(ce.expired || 0, CH.crit, 'Expired')}</div>
        <div class="ch-legend"><span><i style="background:${CH.good}"></i>Valid ${ok}</span><span><i style="background:${CH.warn}"></i>Expiring ${ce.expiring || 0}</span><span><i style="background:${CH.crit}"></i>Expired ${ce.expired || 0}</span></div>
        ${ce.next_expiry_days !== undefined ? `<p class="muted small">Next expiry in ${esc(ce.next_expiry_days)} day${ce.next_expiry_days === 1 ? '' : 's'}</p>` : ''}`;
    });
    const ph = state.perfHistory || [];
    const lastOf = (k) => { for (let i = ph.length - 1; i >= 0; i--) if (Number.isFinite(ph[i][k])) return ph[i][k]; return NaN; };
    fill('g-rps', () => {
      const v = lastOf('rps');
      return `<div class="gl-big">${Number.isFinite(v) ? v.toFixed(1) : '–'}<span class="gl-unit">req/s</span></div>${areaSvg([{ label: 'req/s', color: CH.blue, values: ph.map((x) => x.rps) }], { fmt: (m) => `${m} req/s`, height: 70, title: 'Requests per second' })}`;
    });
    fill('g-latency', () => {
      const v = lastOf('latency');
      return `<div class="gl-big">${esc(Number.isFinite(v) ? formatMs(v) : '–')}</div>${areaSvg([{ label: 'ms', color: CH.aqua, values: ph.map((x) => x.latency) }], { fmt: (m) => formatMs(m), height: 70, title: 'Average latency' })}`;
    });
    const st = state.dashStatus;
    fill('g-clock', () => {
      const t = st && st.server_time ? new Date(st.server_time) : new Date();
      return `<div class="gl-big">${esc(t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }))}</div><div class="muted small">${esc(t.toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' }))}</div><div class="muted small">${esc(Intl.DateTimeFormat().resolvedOptions().timeZone || '')}</div>`;
    });
    renderIntegrationWidgets(fill);
    fill('g-caddy-up', () => (st && st.running
      ? `<div class="gl-big gl-ok">${esc(st.uptime || '0s')}</div><div class="muted small">running · PID ${esc(st.pid)}</div>${st.supervisor && st.supervisor.total_restarts ? `<div class="muted small">${esc(st.supervisor.total_restarts)} automatic restarts</div>` : ''}`
      : '<div class="gl-big gl-bad">Stopped</div><div class="muted small">Caddy is not running</div>'));
  }

  async function updateDashboardData() {
    if (state.currentRoute !== 'dashboard') return;
    const [st, m, prof, stats] = await Promise.all([
      API.get('/api/status').catch(() => null),
      API.get('/api/metrics').catch(() => null),
      API.get('/api/profiling').catch(() => null),
      API.get('/api/stats/sites').catch(() => []),
    ]);
    if (state.currentRoute !== 'dashboard') return;

    renderSupervisorStatus(st);

    fillCaddyMetrics(m);

    renderPerf(prof, m);
    if (st && (st.pid !== state.binInfoPid || state.binInfoPending)) loadBinaryInfo(st.pid);

    const topEl = document.getElementById('dash-top-sites');
    if (topEl) topEl.morphHTML = topSitesHtml(stats || [], 5);
    state.dashStatus = st;
    state.dashSites = stats || [];
    loadDashThreats();
    loadDashHealth();
    loadDashIntegrations();
    loadDashCountryMap();
    loadDashExtra();
    loadDashSystem();
  }

  // Statistics that are not read live from Caddy: host counts, request history,
  // certificates and the SSH tunnel (the same numbers the statistics API serves).
  async function loadDashExtra() {
    let d;
    try { d = await API.get('/api/dashboard/stats'); } catch { return; }
    state.dashStats = d;
    renderGlanceWidgets();
    if (state.currentRoute !== 'dashboard' || !document.getElementById('dx-hosts')) return;
    const g = d.global || {};
    const set = (id, html) => { const el = document.getElementById(id); if (el) el.morphHTML = html; };
    const c = g.caddy || {};
    set('dx-hosts', `${formatNum(c.hosts_enabled || 0)}<span class="stat-of"> / ${formatNum(c.hosts_total || 0)}</span>`);
    set('dx-hosts-sub', c.pending_hosts ? `enabled / total · ${formatNum(c.pending_hosts)} with changes not applied` : (c.pending_changes ? 'enabled / total · global changes not applied' : 'enabled / total · all applied'));
    const rq = g.requests || {};
    if (rq.available === false) {
      set('dx-req', '–'); set('dx-req-sub', 'Request history is off'); set('dx-lat', '–'); set('dx-lat-sub', '&nbsp;');
    } else {
      set('dx-req', formatNum(rq.total || 0));
      set('dx-req-sub', `${formatNum(rq.permitted || 0)} permitted · ${formatNum(rq.blocked || 0)} blocked · ${formatNum(rq.client_errors || 0)} 4xx · ${formatNum(rq.server_errors || 0)} 5xx`);
      set('dx-lat', rq.total ? esc(formatMs(rq.avg_ms)) : '–');
      set('dx-lat-sub', rq.total ? `average · p95 ${esc(formatMs(rq.p95_ms))}` : 'no requests recorded');
    }
    const ce = g.certificates || {};
    if (ce.error) { set('dx-cert', '–'); set('dx-cert-sub', esc(ce.error.slice(0, 80))); } else {
      set('dx-cert', `${formatNum(ce.total || 0)}${ce.expired ? ` <span class="badge badge-danger">${ce.expired} expired</span>` : ''}${ce.expiring ? ` <span class="badge badge-warning">${ce.expiring} expiring</span>` : ''}`);
      set('dx-cert-sub', ce.next_expiry_days !== undefined ? `next expiry ${ce.next_expiry_days ? `in ${ce.next_expiry_days} day${ce.next_expiry_days === 1 ? '' : 's'}` : 'within a day'} <span class="muted" title="${esc(ce.next_expiry_names || '')}">(${esc(String(ce.next_expiry_names || '').slice(0, 40))})</span>` : 'none stored yet');
    }
    const card = document.getElementById('dash-tunnel-card');
    const t = g.tunnel;
    if (!card) return;
    card.classList.toggle('hidden', !t);
    if (card.closest('.dw')) card.closest('.dw').classList.toggle('dw-empty', !t);
    loadDashTunnelLog(t);
    if (!t) return;
    const tel = document.getElementById('dash-tunnel');
    if (!t.enabled) { tel.morphHTML = '<p class="muted">The tunnel is off. Turn it on in <a href="#/settings/tunnel">Settings &rarr; SSH tunnel</a> to publish your hosts through a public server without opening ports.</p>'; return; }
    const stateBadge = t.state === 'connected' ? '<span class="badge badge-accent">Connected</span>'
      : (t.state === 'connecting' || t.state === 'retrying' || t.state === 'waiting_for_caddy' ? `<span class="badge badge-warning">${t.state === 'retrying' ? 'Reconnecting' : (t.state === 'waiting_for_caddy' ? 'Waiting for Caddy' : 'Connecting')}</span>` : `<span class="badge badge-danger">${esc(t.state === 'forwarding_refused' ? 'Forward refused' : (t.state === 'error' ? 'Error' : (t.state || 'Down')))}</span>`);
    const tile = (label, value, sub) => `<div class="stat-card"><div class="stat-label">${esc(label)}</div><div class="stat-value">${value}</div><div class="stat-sub">${sub}</div></div>`;
    set('dash-tunnel-sub', `${esc(t.client === 'system' ? 'System ssh client' : 'Built-in client')} to <span class="mono">${esc(t.remote || '')}</span>`);
    tel.morphHTML = `<div class="stats-grid">
      ${tile('State', stateBadge, t.uptime_sec ? `up ${esc(durText(t.uptime_sec))} · ${formatNum(t.reconnects || 0)} reconnects` : `${formatNum(t.reconnects || 0)} reconnects`)}
      ${tile('Round trip', t.probe_avg_ms ? esc(formatMs(t.probe_avg_ms)) : (t.keepalive_ms ? esc(formatMs(t.keepalive_ms)) : '–'), `${t.probe_p95_ms ? `p95 ${esc(formatMs(t.probe_p95_ms))} · ` : ''}${t.probe_loss_pct ? `${t.probe_loss_pct}% loss` : 'no loss'}${t.keepalive_ms ? ` · keep-alive ${esc(formatMs(t.keepalive_ms))}` : ''}`)}
      ${tile('Connections', formatNum(t.open_connections || 0), `open now · ${formatNum(t.connections_total || 0)} since connect`)}
      ${tile('Traffic', esc(formatBytes((t.bytes_in || 0) + (t.bytes_out || 0))), `in ${esc(formatBytes(t.bytes_in || 0))} / out ${esc(formatBytes(t.bytes_out || 0))} · now ${esc(formatBytes(Math.round((t.rate_in_bps || 0) + (t.rate_out_bps || 0))))}/s`)}
      ${tile('Visitor addresses', t.passing_client_ips ? '<span class="badge badge-accent">Passed to Caddy</span>' : '<span class="badge badge-muted">Not passed</span>', t.passing_client_ips ? 'Caddy sees each visitor\'s real IP' : (t.client === 'system' ? 'the system ssh client can\'t pass them' : 'turned off in tunnel settings'))}
    </div>${t.last_error ? `<p class="form-error" style="margin-top:8px">${esc(t.last_error)}</p>` : ''}${t.hint ? `<p class="muted small">${esc(t.hint)}</p>` : ''}`;
  }

  // The SSH tunnel log widget: shown while a tunnel is set up, refreshed with the dashboard.
  async function loadDashTunnelLog(t) {
    const card = document.getElementById('dash-tunnel-log-card');
    if (!card) return;
    card.classList.toggle('hidden', !t);
    const dw = card.closest('.dw');
    if (dw) dw.classList.toggle('dw-empty', !t);
    if (!t || (dw && dw.classList.contains('dw-hidden'))) return;
    let st;
    try { st = await API.get('/api/settings/tunnel/status'); } catch { return; }
    const el = document.getElementById('dash-tunnel-log');
    if (!el) return;
    const follow = (document.getElementById('chk-tn-log-scroll') || {}).checked !== false;
    el.textContent = (st.logs || []).map((l) => `${formatTime(l.time)}  ${l.text}`).join('\n') || 'Nothing yet.';
    if (follow) el.scrollTop = el.scrollHeight;
  }

  // Backend Health table settings (gear): rows shown, sort column and order, down only.
  // Kept with the user's dashboard; the default is the 5 longest outages of the last 24 hours.
  const DH_ROWS = [['5', '5'], ['10', '10'], ['25', '25'], ['50', '50'], ['0', 'All']];
  const DH_SORTS = [['name', 'Name'], ['state', 'State'], ['response', 'Response'], ['outages', 'Outages (24h)'], ['down', 'Down time (24h)'], ['last', 'Last outage']];
  function dashHealthCfg() {
    const c = (state.dashCfg.settings || {}).health || {};
    return {
      rows: DH_ROWS.some(([k]) => k === c.rows) ? c.rows : '5',
      sort: DH_SORTS.some(([k]) => k === c.sort) ? c.sort : 'down',
      dir: c.dir === 'asc' ? 'asc' : 'desc',
      down_only: c.down_only === '1' ? '1' : '',
    };
  }
  function openDashHealthSettings() {
    const cfg = dashHealthCfg();
    const ov = openOverlay('Backend Health Settings', `<div class="form-row">
        <div class="form-group"><label for="dh-rows">Max Rows</label><select id="dh-rows">${DH_ROWS.map(([k, l]) => opt(k, l, cfg.rows)).join('')}</select></div>
        <div class="form-group"><label for="dh-sort">Sort By</label><select id="dh-sort">${DH_SORTS.map(([k, l]) => opt(k, l, cfg.sort)).join('')}</select></div>
        <div class="form-group"><label for="dh-dir">Order</label><select id="dh-dir">${opt('desc', 'Descending', cfg.dir)}${opt('asc', 'Ascending', cfg.dir)}</select></div></div>
      <label class="toggle-label"><input type="checkbox" id="dh-down" ${cfg.down_only ? 'checked' : ''}> Only Down Backends</label>
      <div class="modal-footer"><button type="button" class="btn btn-secondary dh-cancel">Cancel</button><button type="button" class="btn btn-primary dh-save">Save</button></div>`);
    ov.$('.dh-cancel').onclick = () => ov.close();
    ov.$('.dh-save').onclick = () => {
      saveDashCfg({ settings: { health: { rows: ov.$('#dh-rows').value, sort: ov.$('#dh-sort').value, dir: ov.$('#dh-dir').value, down_only: ov.$('#dh-down').checked ? '1' : '' } } });
      ov.close();
      loadDashHealth();
    };
  }
  function sortDashHealth(rows, cfg) {
    const rank = (r) => (r.status.state === 'down' ? 0 : (r.status.failures > 0 ? 1 : (r.status.state === 'unknown' ? 2 : 3)));
    const key = {
      name: (r) => r.name.toLowerCase(),
      state: (r) => -rank(r),
      response: (r) => (r.status.state === 'up' ? Number(r.status.last_ms) || 0 : Infinity),
      outages: (r) => r.outages || 0,
      down: (r) => r.down_seconds || 0,
      last: (r) => (r.last_outage ? Date.parse(r.last_outage) : 0),
    }[cfg.sort];
    const dir = cfg.dir === 'asc' ? 1 : -1;
    return rows.sort((a, b) => {
      const x = key(a), y = key(b);
      return (x < y ? -dir : (x > y ? dir : 0)) || rank(a) - rank(b) || a.name.localeCompare(b.name);
    });
  }

  async function loadDashHealth() {
    const el = document.getElementById('dash-health');
    if (!el) return;
    const gear = document.querySelector('#dash-health-card .dh-gear');
    if (gear && !gear.dhBound) { gear.dhBound = true; gear.onclick = openDashHealthSettings; }
    let d;
    try { d = await API.get('/api/health/summary?hours=24'); } catch (e) { el.morphHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    state.dashHealth = d;
    renderGlanceWidgets();
    if (!el.isConnected) return;
    const all = d.rows || [];
    if (!all.length) { el.morphHTML = '<p class="muted">No backends are health-checked. Turn checks on in <a href="#/monitoring/health">Monitoring &rarr; Health checks</a> or in a host\'s Health tab.</p>'; return; }
    const cfg = dashHealthCfg();
    const shown = sortDashHealth(all.filter((r) => !cfg.down_only || r.status.state === 'down'), cfg);
    const max = Number(cfg.rows);
    const rows = max ? shown.slice(0, max) : shown;
    const down = all.filter((r) => r.status.state === 'down').length;
    const up = all.filter((r) => r.status.state === 'up').length;
    const sumHtml = `<span class="health-sum-item"><span class="health-sum-num">${up}</span> up</span>
        <span class="health-sum-item ${down ? 'is-down' : ''}"><span class="health-sum-num">${down}</span> down</span>
        <span class="health-sum-item"><span class="health-sum-num">${all.reduce((n, r) => n + r.outages, 0)}</span> outages in 24h</span>
        ${rows.length < all.length ? `<span class="muted small dh-count">${rows.length ? `Showing ${rows.length} of ${all.length}` : 'No backends are down'}</span>` : ''}`;
    const cells = (r) => `<td>${r.kind === 'auth' ? '<span class="badge badge-muted" title="Forward auth server">Sign-in</span> ' : ''}${r.kind === 'host' ? `<a href="#/sites" class="dh-host" data-id="${r.id}">${esc(r.name)}</a>` : esc(r.name)}${r.enabled ? '' : ' <span class="muted small">(disabled)</span>'}</td>
          <td class="nowrap">${healthBadge(r.status, true, r.kind === 'auth' ? 'Server' : 'Backend')}</td>
          <td class="nowrap">${r.status.state === 'up' ? esc(formatMs(r.status.last_ms)) : `<span class="small muted" title="${esc(r.status.last_error || '')}">${esc((r.status.last_error || '').slice(0, 60))}</span>`}</td>
          <td>${r.outages ? `<strong>${formatNum(r.outages)}</strong>` : '<span class="muted">0</span>'}</td>
          <td class="nowrap">${r.down_seconds ? esc(durText(r.down_seconds)) : '<span class="muted">–</span>'}</td>
          <td class="nowrap small">${r.last_outage ? `<span title="${esc(formatTime(r.last_outage))}">${esc(relTime(r.last_outage))}</span>` : '<span class="muted">none</span>'}</td>
          <td>${r.kind === 'host' && siteUrl(r) ? `<a class="btn btn-secondary btn-sm dh-open" href="${esc(siteUrl(r))}" target="_blank" rel="noopener noreferrer" title="Open the site in a new tab">Open</a>` : ''}</td>`;
    // The table is built once; refreshes change values in place and only add, remove or
    // move the rows of backends that changed, so the page doesn't jump.
    let tbody = el.querySelector('tbody.dh-rows');
    if (!tbody) {
      el.innerHTML = `<div class="health-sum"></div>
      <div class="table-wrap"><table class="health-table">
        <thead><tr><th>Name</th><th>State</th><th>Response</th><th>Outages (24h)</th><th>Down time (24h)</th><th>Last outage</th><th></th></tr></thead>
        <tbody class="dh-rows"></tbody></table></div>`;
      tbody = el.querySelector('tbody.dh-rows');
    }
    el.querySelector('.health-sum').morphHTML = sumHtml;
    const keep = new Set();
    rows.forEach((r, i) => {
      const key = `${r.kind}-${r.id}`;
      keep.add(key);
      let tr = [...tbody.children].find((x) => x.dataset.key === key);
      if (!tr) { tr = document.createElement('tr'); tr.dataset.key = key; }
      tr.classList.toggle('row-down', r.status.state === 'down');
      tr.morphHTML = cells(r);
      if (tbody.children[i] !== tr) tbody.insertBefore(tr, tbody.children[i] || null);
    });
    [...tbody.children].forEach((tr) => { if (!keep.has(tr.dataset.key)) tr.remove(); });
    const table = tbody.closest('table');
    const bar = table.closest('.table-wrap').previousElementSibling;
    if (bar && bar.classList.contains('table-toolbar')) filterRows(table, bar);
    el.querySelectorAll('.dh-host').forEach((a) => {
      a.onclick = async (e) => {
        e.preventDefault();
        const hs = await API.get('/api/hosts').catch(() => []);
        const h = (hs || []).find((x) => x.id === Number(a.dataset.id));
        if (h) openHostStats(h);
      };
    });
  }

  // Access logs plus the admin API chatter caused by this dashboard's own polling.
  function isAccessLog(line) {
    const c = line.content || '';
    return c.includes('"logger":"http.log.access') ||
      (c.includes('"logger":"admin.api"') && c.includes('"msg":"received request"'));
  }

  function appendLogLine(line) {
    const viewer = document.getElementById('log-viewer');
    if (!viewer) return;
    if (state.hideAccessLogs && isAccessLog(line)) return;
    const row = document.createElement('div');
    row.className = 'log-line';
    const timeStr = line.time ? new Date(line.time).toLocaleTimeString() : '';
    // Colour by severity, not by stream (Caddy writes everything to stderr): info white, warn yellow, error/fatal red.
    const cls = `log-sev-${logSeverity(line)}`;
    row.innerHTML = `<span class="log-time">[${esc(timeStr)}]</span><span class="${cls}">${esc(line.content)}</span>`;
    viewer.appendChild(row);
    while (viewer.childElementCount > 1000) viewer.firstElementChild.remove();
    if (state.logAutoScroll) viewer.scrollTop = viewer.scrollHeight;
  }

  async function loadInitialLogs() {
    try {
      const logs = await API.get('/api/caddy/logs?last=300');
      const viewer = document.getElementById('log-viewer');
      if (!viewer) return;
      viewer.innerHTML = '';
      (logs || []).forEach(appendLogLine);
    } catch {
      // ignore
    }
  }

  function startLogStream() {
    closeLogStream();
    const es = new EventSource('/api/caddy/logs/stream');
    es.onmessage = (evt) => {
      try { appendLogLine(JSON.parse(evt.data)); } catch {}
    };
    state.logEventSource = es;
  }

  // ========== Sites & Routes ==========
  const COLOR_PRESETS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#14b8a6', '#64748b'];
  const DEFAULT_PROXY_HEADERS = {
    host: true, host_value: '{host}', x_real_ip: true, x_forwarded_for: true, x_forwarded_proto: true,
    x_forwarded_host: true, x_forwarded_port: true, x_forwarded_prefix: true, forwarded: true,
  };
  const TYPE_LABELS = { reverse_proxy: 'Reverse proxy', static: 'Static files', custom: 'Custom block', l4: 'Layer 4 (TCP/UDP)', status: 'Status page', portal: 'Sign-in portal', inherit: 'Inherit from host' };
  const L4_MATCHER_LABELS = {
    any: 'Any (all traffic on the port)', tls: 'TLS (SNI / ALPN)', quic: 'QUIC (SNI / ALPN)', http: 'HTTP (Host header)',
    ssh: 'SSH', rdp: 'RDP', postgres: 'PostgreSQL', openvpn: 'OpenVPN', wireguard: 'WireGuard', dns: 'DNS',
    socks4: 'SOCKS4', socks5: 'SOCKS5', xmpp: 'XMPP', winbox: 'Winbox (MikroTik)', proxy_protocol: 'PROXY protocol header',
    regexp: 'Regex byte matching', custom: 'Custom matcher (raw caddy-l4)',
  };

  // hostConflicts maps a host id to the names of the other enabled HTTP hosts that claim one
  // of its hostnames on a shared port (Caddy can't load two site blocks for the same address).
  function hostConflicts(hosts) {
    const owners = new Map();
    (hosts || []).filter((h) => h.enabled && h.type !== 'l4').forEach((h) => {
      const names = String(h.hostnames || '').split(/[\s,]+/).filter(Boolean).map((n) => n.replace(/^https?:\/\//i, '').replace(/[/].*$/, '').replace(/:\d+$/, '').toLowerCase());
      const ports = hostPorts(h).map((p) => String(p).replace(/^[a-z+]+:/i, '').replace(/^:/, ''));
      (names.length ? names : ['']).forEach((n) => ports.forEach((p) => {
        const k = `${n}|${p}`;
        if (!owners.has(k)) owners.set(k, new Set());
        owners.get(k).add(h);
      }));
    });
    const out = new Map();
    owners.forEach((set) => {
      if (set.size < 2) return;
      set.forEach((h) => {
        if (!out.has(h.id)) out.set(h.id, new Set());
        set.forEach((o) => { if (o !== h) out.get(h.id).add(o.name); });
      });
    });
    return out;
  }
  function conflictBadge(names) {
    if (!names || !names.size) return '';
    const tip = `Conflicts with ${[...names].join(', ')}: they use the same hostname on the same port.`;
    return ` <span class="badge badge-danger host-conflict" title="${esc(tip)}" aria-label="${esc(tip)}" tabindex="0">CONFLICT</span>`;
  }

  function hostPorts(h) {
    const ports = [];
    const mp = mainPorts();
    if (h.port_80) ports.push(String(mp.http));
    if (h.port_443) ports.push(String(mp.https));
    if (h.custom_ports) ports.push(...h.custom_ports.split(/[\s,]+/).filter(Boolean));
    return ports;
  }

  // With notes hidden in the Sites & Routes list, a "Notes" badge shows them on hover.
  function notesBadge(notes, show) {
    return notes && !show.notes ? `<span class="badge badge-muted site-notes-badge" title="${esc(notes)}">Notes</span>` : '';
  }

  // A nested route in the Sites & Routes list: the same parts as its host, by the list options.
  // A long path is replaced by the route's number.
  function siteRouteHtml(rt, show) {
    const path = rt.path_matcher || '(all paths)';
    const name = path.length > 24 ? `Route #${rt.id}` : path;
    const badges = [];
    if (show.badges) {
      if (rt.disabled) badges.push('<span class="badge badge-muted">Disabled</span>');
      if (rt.access_override) badges.push('<span class="badge badge-warning" title="This route has its own access control">Own access</span>');
    }
    if (show.type) badges.push(`<span class="badge badge-muted">${esc(rt.type === 'custom' ? 'Custom directives' : (TYPE_LABELS[rt.type] || rt.type))}</span>`);
    badges.push(notesBadge(rt.notes, show));
    const dest = rt.type === 'custom' ? 'Custom directives' : hostSummary(rt);
    return `<div class="site-route${rt.disabled ? ' disabled' : ''}" data-route-id="${rt.id}" title="${esc(path)}">
      <div class="site-title"><span class="route-arrow" aria-hidden="true">&#8627;</span><span class="site-name mono">${esc(name)}</span>${badges.join('')}</div>
      ${show.destination ? `<div class="site-meta"><span class="mono site-dest">${esc(dest)}</span></div>` : ''}
      ${rt.notes && show.notes ? `<div class="site-notes">${esc(rt.notes)}</div>` : ''}
    </div>`;
  }

  // The address that opens a host's site in a browser, or '' (Layer 4, wildcard-only).
  function siteUrl(h) {
    if (!h || h.type === 'l4') return '';
    const name = String(h.hostnames || '').split(/[\s,]+/).find((x) => x && !x.includes('*'));
    if (!name) return '';
    if (/^https?:\/\//i.test(name)) return name;
    return `${h.tls_mode === 'off' ? 'http' : 'https'}://${name}`;
  }
  function siteLinkHtml(h, text) {
    const u = siteUrl(h);
    return u ? `<a class="site-link" href="${esc(u)}" target="_blank" rel="noopener noreferrer" title="${esc(t('Open the site in a new tab'))}">${text}</a>` : text;
  }

  function hostSummary(h) {
    if (h.type === 'reverse_proxy') {
      const on = (h.upstreams || []).filter((u) => u.enabled && u.host);
      if (on.length > 1) return `→ ${on[0].scheme}://${on.map((u) => `${u.host}${u.port ? ':' + u.port : ''}`).join(', ')}${h.load_balance && h.load_balance.policy ? ` (${h.load_balance.policy.replace(/_/g, ' ')})` : ''}`;
      return `→ ${h.dest_scheme || 'http'}://${h.dest_host || '?'}${h.dest_port ? ':' + h.dest_port : ''}`;
    }
    if (h.type === 'static') return `Root: ${h.root_dir || '(unset)'}${h.browse_enabled ? ' (browse)' : ''}`;
    if (h.type === 'l4') {
      const m = h.l4_matcher || 'any';
      const crit = [h.l4_sni && `SNI ${h.l4_sni}`, h.l4_alpn && `ALPN ${h.l4_alpn}`].filter(Boolean).join(', ');
      return `${(h.l4_protocol || 'tcp').toUpperCase()} ${m}${crit ? ' (' + crit + ')' : ''} → ${h.dest_host || '(routes only)'}${h.dest_port ? ':' + h.dest_port : ''}`;
    }
    return 'Custom Caddyfile block';
  }

  // ---- Maintenance mode ----
  function maintActive(h, now = Date.now()) {
    const m = h.maintenance || {};
    if (!h.enabled || h.type === 'l4') return false;
    if (m.end && now >= new Date(m.end).getTime()) return false;
    if (m.on) return true;
    return Boolean(m.start) && now >= new Date(m.start).getTime();
  }
  const toLocalInput = (iso) => {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const p2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}T${p2(d.getHours())}:${p2(d.getMinutes())}`;
  };
  const fromLocalInput = (v) => (v ? new Date(v).toISOString() : '');
  function maintenanceHtml(h) {
    const m = h.maintenance || {};
    return `<fieldset class="fieldset" id="h-maint-box"><legend>Maintenance mode</legend>
      <p class="muted small">Visitors get a "down for maintenance" page (503) instead of the site, and backend alerts for this host are muted. Addresses in the bypass list still reach the site, so you can test. Every host's Caddyfile already holds the page, so switching it on and off takes effect within seconds, with no reload. There's also a quick switch on the host card.</p>
      <label class="toggle-label block"><input type="checkbox" id="h-maint-on" ${checked(m.on)}> In maintenance now</label>
      <div class="form-row">
        <div class="form-group"><label>Or start at <span class="muted small">(optional, your local time)</span></label><input type="datetime-local" id="h-maint-start" value="${esc(toLocalInput(m.start))}"></div>
        <div class="form-group"><label>End at <span class="muted small">(optional; maintenance switches itself off)</span></label><input type="datetime-local" id="h-maint-end" value="${esc(toLocalInput(m.end))}"></div>
      </div>
      <div class="form-group"><label>Message for visitors</label><textarea id="h-maint-msg" rows="2" placeholder="${esc(h.name || 'This site')} is down for scheduled maintenance. Please check back soon.">${esc(m.message || '')}</textarea></div>
      <div class="form-group"><label>Bypass addresses <span class="muted small">(IP, CIDR or private_ranges, one per line)</span></label><textarea id="h-maint-bypass" rows="2" class="lines-input" placeholder="192.168.1.0/24">${esc(m.bypass || '')}</textarea></div>
    </fieldset>`;
  }

  // Host editor > Monitoring: this host's line on the public status page.
  function statusPageHostHtml(h) {
    const sp = h.status_page || {};
    return `<fieldset class="fieldset" id="h-sp-box"><legend>Status page</legend>
      <p class="muted small">How this host appears on the public status page (Monitoring &rarr; Status page). Only the public name, description and state are shown, never hostnames or addresses.</p>
      <div class="form-row">
        <div class="form-group"><label>Show on the status page</label>
          <select id="h-sp-include">${opt('', 'Status page default', sp.include || '')}${opt('show', 'Always show this host', sp.include)}${opt('hide', 'Never show this host', sp.include)}</select></div>
        <div class="form-group"><label>Public name <span class="muted small">(blank = host name)</span></label>
          <input type="text" id="h-sp-name" maxlength="100" value="${esc(sp.name || '')}" placeholder="${esc(h.name || '')}"></div>
      </div>
      <div class="form-group"><label>Public description <span class="muted small">(optional, one line)</span></label>
        <input type="text" id="h-sp-desc" maxlength="200" value="${esc(sp.description || '')}" placeholder="e.g. Media streaming"></div>
    </fieldset>`;
  }

  // opts.badges / opts.type (default true) come from Settings > Web UI > Sites & Routes list.
  // Feature badges shared by hosts and routes: {k (filter key), label, cls, title}. A badge
  // marks a feature the host turns on itself: inherited ("global default"), global-only and
  // switched-off settings get none.
  const HOST_FEATURES = { forward_auth: 'Forward auth', basic_auth: 'Basic auth', security_policy: 'caddy-security', access_list: 'IP access list', rate_limit: 'Rate limited', lan_only: 'LAN only', ip_list: 'IP list', geoip: 'GeoIP filter', waf: 'WAF' };
  function accessFeatures(x) {
    const f = [];
    const add = (k, label, cls = 'badge-warning', title = '') => f.push({ k, label, cls, title });
    if (x.type !== 'l4') {
      if (x.forward_auth_id) add('forward_auth', 'Forward auth');
      if (x.basic_auth_group_id) add('basic_auth', 'Basic auth');
      if (x.security_policy_id) add('security_policy', 'caddy-security');
      if (x.access_list_id) add('access_list', 'IP access list');
      if (x.rate_limit && ['custom', 'both'].includes(x.rate_limit.mode)) add('rate_limit', 'Rate limited', 'badge-muted');
    }
    if (x.lan_only) add('lan_only', 'LAN only');
    if (x.ip_match_type && x.ip_match_values) add('ip_list', `IP ${x.ip_match_not ? 'block' : 'allow'} list`);
    if (x.geoip_mode && x.geoip_mode !== 'none') add('geoip', `GeoIP ${x.geoip_mode}`);
    if (x.waf && ['detect', 'block'].includes(x.waf.mode)) add('waf', x.waf.mode === 'detect' ? 'WAF (log only)' : 'WAF', x.waf.mode === 'detect' ? 'badge-muted' : 'badge-warning');
    return f;
  }

  // Feature keys of a host for the Features filter: its own, its routes', and 'routes'.
  function hostFeatureKeys(h) {
    const k = new Set(accessFeatures(h).map((f) => f.k).concat(h.route_features || []));
    if (h.route_count) k.add('routes');
    return [...k];
  }

  // Backend status filter of Sites & Routes. A partial outage or a down sign-in server
  // counts as down; a backend still being checked matches neither up nor down.
  const SITE_HEALTH_FILTERS = [['', 'Any Backend Status'], ['up', 'Up'], ['down', 'Down'], ['none', 'Not Monitored']];
  function siteHealthKey(st) {
    if (!st || !st.state || st.state === 'off') return 'none';
    if (st.state === 'down' || st.overall === 'auth_down' || st.overall === 'partial') return 'down';
    return st.state === 'up' ? 'up' : 'checking';
  }

  function hostBadges(h, opts = {}) {
    if (opts.badges === false) return opts.type === false ? '' : `<span class="badge badge-muted">${esc(TYPE_LABELS[h.type] || h.type)}</span>`;
    const b = [];
    b.push(`<span class="badge ${h.enabled ? 'badge-accent' : 'badge-muted'}">${h.enabled ? 'Enabled' : 'Disabled'}</span>`);
    if (h.pending) b.push('<span class="badge badge-pending" title="Saved, but not applied to Caddy yet">Pending</span>');
    if (maintActive(h)) b.push(`<span class="badge badge-warning" title="${esc(h.maintenance.end ? `Until ${formatTime(h.maintenance.end)}` : 'Until switched off')}">Maintenance</span>`);
    if (opts.type !== false) b.push(`<span class="badge badge-muted">${esc(TYPE_LABELS[h.type] || h.type)}</span>`);
    if (h.type === 'l4' && h.enabled && state.caps && !state.caps.l4) b.push(`<span class="badge badge-danger l4-cant-start" title="The Caddy executable in use lacks ${esc(pluginShort('l4'))}, so this host is left out of the Caddyfile. Build Caddy with it in the Build Center.">Can't start: needs ${esc(pluginShort('l4'))}</span>`);
    tagsOf(h.security_tag).forEach((t) => b.push(`<span class="badge badge-tag" title="Security tag">#${esc(t)}</span>`));
    if (h.type !== 'l4') {
      if (h.tls_mode === 'internal') b.push('<span class="badge badge-warning">TLS internal</span>');
      if (h.tls_mode === 'custom') b.push('<span class="badge badge-muted">Custom cert</span>');
      // Most hosts force HTTPS and send HSTS, so only the exceptions get a badge.
      if (h.tls_mode !== 'off' && !h.force_https && !(state.lastStatus || {}).global_force_https) b.push('<span class="badge badge-muted" title="Plain HTTP requests are not redirected to HTTPS">Not Force HTTPS</span>');
      if (h.tls_mode !== 'off' && !h.hsts_enabled) b.push('<span class="badge badge-muted" title="No Strict-Transport-Security header">Not HSTS</span>');
    }
    // Access features: once each, in the host's colour when the host has it, otherwise in
    // the route colour when only an enabled route has it.
    const own = accessFeatures(h);
    own.forEach((f) => b.push(`<span class="badge ${f.cls}" data-feat="${f.k}"${f.title ? ` title="${esc(f.title)}"` : ''}>${esc(f.label)}</span>`));
    (h.route_features || []).filter((k) => !own.some((o) => o.k === k)).forEach((k) => b.push(`<span class="badge badge-route" data-feat="${k}" title="${esc(t('Set on a route of this host'))}">${esc(HOST_FEATURES[k] || k)}</span>`));
    if (h.route_count) b.push(`<span class="badge badge-info" title="This host has nested routes">${h.route_count} route${h.route_count === 1 ? '' : 's'}</span>`);
    return b.join('');
  }

  // A "⋯" button that opens a small menu. items: {id|cls, label, title, danger, disabled,
  // href} or {sep: true}; false entries are skipped. Bind with bindMenus(container).
  function menuHtml(id, items, label = 'More') {
    // Destructive items always go last, red, after a divider.
    const plain = items.filter((x) => x && !x.danger);
    const danger = items.filter((x) => x && x.danger);
    const list = danger.length ? plain.concat([{ sep: true }], danger) : plain;
    while (list.length && list[0].sep) list.shift();
    while (list.length && list[list.length - 1].sep) list.pop();
    const rows = list.filter((x, i) => !(x.sep && list[i - 1] && list[i - 1].sep));
    if (!rows.length) return '';
    return `<div class="menu-wrap"><button type="button" class="btn btn-secondary btn-sm menu-btn" aria-haspopup="true" aria-expanded="false" aria-controls="${esc(id)}" title="${esc(label)}">&#8943;</button>
      <div class="menu-pop hidden" role="menu" id="${esc(id)}">${rows.map((x) => {
        if (x.sep) return '<div class="menu-sep" role="separator"></div>';
        if (x.href) return `<a class="menu-item" role="menuitem" href="${esc(x.href)}">${x.label}</a>`;
        return `<button type="button" role="menuitem" class="menu-item ${x.cls || ''} ${x.danger ? 'menu-danger' : ''}" ${x.id ? `id="${esc(x.id)}"` : ''} ${x.part ? `data-part="${esc(x.part)}"` : ''} ${x.title ? `title="${esc(x.title)}"` : ''} ${x.disabled ? 'disabled' : ''}>${x.label}</button>`;
      }).join('')}</div></div>`;
  }

  function closeMenus(except) {
    document.querySelectorAll('.menu-pop:not(.hidden)').forEach((p) => {
      if (p === except) return;
      p.classList.add('hidden');
      const b = p.parentElement.querySelector('.menu-btn');
      if (b) b.setAttribute('aria-expanded', 'false');
    });
  }

  function bindMenus(root) {
    root.querySelectorAll('.menu-wrap').forEach((w) => {
      const btn = w.querySelector('.menu-btn');
      const pop = w.querySelector('.menu-pop');
      // A JS property, not a data attribute: morphHTML keeps the node but drops attributes.
      if (!btn || btn.menuBound) return;
      btn.menuBound = true;
      btn.onclick = (e) => {
        e.stopPropagation();
        const open = pop.classList.contains('hidden');
        closeMenus(pop);
        pop.classList.toggle('hidden', !open);
        btn.setAttribute('aria-expanded', String(open));
        if (open) {
          // Float above the page (scrolling tables can't clip it); open upwards when
          // there is no room below.
          pop.classList.remove('menu-up');
          pop.classList.add('menu-fixed');
          pop.style.zIndex = String(overlayZ + 50);
          const br = btn.getBoundingClientRect();
          const pw = pop.offsetWidth;
          const ph = pop.offsetHeight;
          pop.style.left = `${Math.max(8, Math.min(br.right - pw, window.innerWidth - pw - 8))}px`;
          pop.style.top = `${br.bottom + 4 + ph > window.innerHeight - 8 ? Math.max(8, br.top - ph - 4) : br.bottom + 4}px`;
          const first = pop.querySelector('.menu-item:not([disabled])');
          if (first) first.focus();
        }
      };
      pop.addEventListener('click', (e) => { if (e.target.closest('.menu-item')) closeMenus(); });
      pop.addEventListener('keydown', (e) => {
        const items = [...pop.querySelectorAll('.menu-item:not([disabled])')];
        const i = items.indexOf(document.activeElement);
        if (e.key === 'Escape') { closeMenus(); btn.focus(); }
        if (e.key === 'ArrowDown') { e.preventDefault(); (items[i + 1] || items[0]).focus(); }
        if (e.key === 'ArrowUp') { e.preventDefault(); (items[i - 1] || items[items.length - 1]).focus(); }
      });
    });
    if (!document.body.dataset.menusBound) {
      document.body.dataset.menusBound = '1';
      document.addEventListener('click', (e) => { if (!e.target.closest('.menu-wrap')) closeMenus(); });
      // Open menus follow their button when the page or a table scrolls.
      window.addEventListener('scroll', (e) => {
        if (e.target.closest && e.target.closest('.menu-pop')) return;
        document.querySelectorAll('.menu-pop.menu-fixed:not(.hidden)').forEach((p) => {
          const b = p.parentElement.querySelector('.menu-btn');
          if (!b || !b.isConnected) return;
          const br = b.getBoundingClientRect();
          p.style.left = `${Math.max(8, Math.min(br.right - p.offsetWidth, window.innerWidth - p.offsetWidth - 8))}px`;
          p.style.top = `${br.bottom + 4 + p.offsetHeight > window.innerHeight - 8 ? Math.max(8, br.top - p.offsetHeight - 4) : br.bottom + 4}px`;
        });
      }, true);
      window.addEventListener('resize', () => closeMenus());
    }
  }

  async function renderSites() {
    const main = document.getElementById('main-content');
    const editable = canEditAnyHost();
    main.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3>Configured hosts</h3>
            <p class="muted">Caddy applies hosts in this order. Drag a card (or use the arrows) to change it.</p>
          </div>
          <div class="btn-row">
            <a class="cat-help" href="#/help/docs/sites-and-hosts.md" title="Help: Sites &amp; Routes">&#10067; Help</a>
            <input type="search" id="sites-filter" class="input-sm" placeholder="Filter hosts...">
            <div class="menu-wrap feat-filter"><button type="button" class="btn btn-secondary btn-sm menu-btn" id="sites-feat-btn" aria-haspopup="true" aria-expanded="false" aria-controls="sites-feat" title="Show only hosts with all the checked features (on the host or one of its routes)">Features &#9662;</button>
              <div class="menu-pop hidden" id="sites-feat">${[['routes', 'Has routes']].concat(Object.entries(HOST_FEATURES)).map(([k, l]) => `<label class="menu-check"><input type="checkbox" value="${k}" ${checked(state.siteFeatFilter.has(k))}> ${esc(l)}</label>`).join('')}</div></div>
            <select id="sites-health" class="input-sm" aria-label="Backend status" title="Show only hosts whose backend is in this state">${SITE_HEALTH_FILTERS.map(([k, l]) => opt(k, l, state.siteHealthFilter)).join('')}</select>
            <button type="button" class="btn btn-ghost btn-sm btn-icon" id="sites-clear-filters" title="Clear all filters" aria-label="Clear all filters">&#10005;</button>
            ${editable ? '<button id="btn-add-site" class="btn btn-primary btn-sm">+ Add Host</button>' : ''}
            ${menuHtml('sites-menu', [
              editable && { id: 'btn-add-from-tpl', label: 'New host from a template...' },
              editable && { id: 'btn-validate', label: 'Validate configuration' },
              editable && { id: 'btn-apply-reload', label: 'Apply &amp; reload' },
              editable && { sep: true },
              editable && { id: 'btn-import-hosts', label: 'Import hosts...', title: 'Import host files exported from CMDdy' },
              editable && { id: 'btn-import-migrate', label: 'Import from Caddyfile / NPM...', title: 'Bring sites over from a Caddyfile or Nginx Proxy Manager' },
              canEditGlobal() && { id: 'btn-export-all', label: 'Export full Caddyfile', title: 'Download the complete generated Caddyfile' },
              { sep: true },
              { href: '#/templates', label: 'Template library' },
            ])}
          </div>
        </div>
        <div id="sites-pending" class="pending-banner hidden"></div>
        ${editable ? `<div class="bulk-bar" id="bulk-bar">
          <label class="toggle-label"><input type="checkbox" id="bulk-all"> <span id="bulk-count">Select hosts for bulk actions</span></label>
          <span class="bulk-actions hidden" id="bulk-actions">
            <div class="menu-wrap bulk-menu"><button type="button" class="btn btn-primary btn-sm menu-btn" id="bulk-menu-btn" aria-haspopup="true" aria-expanded="false" aria-controls="bulk-menu">Bulk Actions &#9662;</button>
              <div class="menu-pop hidden" role="menu" id="bulk-menu">
                <button type="button" role="menuitem" class="menu-item" data-bulk="enable">Enable</button>
                <button type="button" role="menuitem" class="menu-item" data-bulk="disable">Disable</button>
                <div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item" data-bulk="maint_on" title="Show visitors a maintenance page">Maintenance on</button>
                <button type="button" role="menuitem" class="menu-item" data-bulk="maint_off">Maintenance off</button>
                <div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item" data-bulk="add_tag">Add tag...</button>
                <button type="button" role="menuitem" class="menu-item" data-bulk="remove_tag">Remove tag...</button>
                <div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item" data-bulk="export">Export (as one file)</button>
                <button type="button" role="menuitem" class="menu-item" data-bulk="export_zip">Export (as zip)</button>
                <button type="button" role="menuitem" class="menu-item" data-bulk="color">Colour...</button>
                <div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item menu-danger" data-bulk="delete">Delete</button>
              </div></div>
            <button type="button" class="btn btn-ghost btn-sm" id="bulk-clear">Clear selection</button>
          </span>
        </div>` : ''}
        <div id="sites-list" class="site-list"><p class="muted">Loading hosts...</p></div>
      </div>
    `;

    bindMenus(main);
    const exportAll = document.getElementById('btn-export-all');
    if (exportAll) exportAll.onclick = async () => {
      try { await API.download('/api/caddyfile/export', 'Caddyfile'); } catch (e) { Toast.show(e.message, 'error'); }
    };
    document.getElementById('sites-filter').oninput = applySiteFilter;
    const featBtn = document.getElementById('sites-feat-btn');
    const syncFeatBtn = () => { const n = state.siteFeatFilter.size; featBtn.innerHTML = `${n ? `Features (${n})` : 'Features'} &#9662;`; featBtn.classList.toggle('is-active', n > 0); };
    document.querySelectorAll('#sites-feat input').forEach((cb) => {
      cb.onchange = () => { if (cb.checked) state.siteFeatFilter.add(cb.value); else state.siteFeatFilter.delete(cb.value); syncFeatBtn(); applySiteFilter(); };
    });
    syncFeatBtn();
    document.getElementById('sites-health').onchange = (e) => { state.siteHealthFilter = e.target.value; applySiteFilter(); };
    document.getElementById('sites-clear-filters').onclick = () => {
      document.getElementById('sites-filter').value = '';
      state.siteFeatFilter.clear();
      state.siteHealthFilter = '';
      document.getElementById('sites-health').value = '';
      document.querySelectorAll('#sites-feat input').forEach((cb) => { cb.checked = false; });
      syncFeatBtn();
      applySiteFilter();
    };
    if (editable) {
      document.getElementById('btn-add-site').onclick = () => openSiteModal(null);
      document.getElementById('btn-add-from-tpl').onclick = pickHostTemplate;
      document.getElementById('btn-import-hosts').onclick = importHostFiles;
      document.getElementById('btn-import-migrate').onclick = openMigrationImport;
      document.getElementById('btn-apply-reload').onclick = () => applyConfig(document.getElementById('btn-add-site'));
      document.getElementById('btn-validate').onclick = () => validateConfig(document.getElementById('btn-add-site'));
    }

    if (editable) bindBulkBar();
    await loadSitesList();
    // Keep stats and pending markers fresh, but never re-render under an open editor or a drag.
    startPageTimer('sites', () => { if (!anyOverlayOpen() && !state.dragging) loadSitesList(); });
  }

  // A selected host that the filter would hide stays listed, shrunk to its name, so the
  // selection (and where "Insert before" moves it) stays visible. Unselected, it hides.
  function siteGroupFolded(g) {
    try { return localStorage.getItem(`cmddy_fold_sites_${g}`) === '0'; } catch { return false; }
  }
  function applySiteFilter() {
    document.querySelectorAll('#sites-list .site-group-head').forEach((head) => {
      const folded = siteGroupFolded(head.dataset.group);
      head.classList.toggle('is-folded', folded);
      head.querySelector('.group-fold').setAttribute('aria-expanded', String(!folded));
    });
    const q = (document.getElementById('sites-filter')?.value || '').trim().toLowerCase();
    const clr = document.getElementById('sites-clear-filters');
    const hf = state.siteHealthFilter;
    if (clr) clr.disabled = q === '' && state.siteFeatFilter.size === 0 && !hf;
    document.querySelectorAll('#sites-list .site-card').forEach((c) => {
      const feats = (c.dataset.feats || '').split(' ');
      const miss = (q !== '' && !c.dataset.search.includes(q)) || [...state.siteFeatFilter].some((k) => !feats.includes(k)) || (hf !== '' && c.dataset.health !== hf);
      const keep = miss && state.selectedHosts.has(Number(c.dataset.id));
      const folded = document.querySelector(`#sites-list .site-group-head[data-group="${c.dataset.group}"]`) && siteGroupFolded(c.dataset.group);
      c.classList.toggle('hidden', (miss && !keep) || Boolean(folded));
      c.classList.toggle('filtered-selected', keep);
    });
    if (document.getElementById('bulk-all')) syncBulkBar();
  }

  async function loadSitesList() {
    const listEl = document.getElementById('sites-list');
    if (!listEl) return;
    let hosts;
    let healthMap = {};
    try {
      const prefs = await API.get('/api/site-list').catch(() => null);
      state.siteListPrefs = { notes: true, badges: true, ports: true, type: true, destination: true, stats: true, routes: false, ...(prefs || {}) };
      [hosts, healthMap] = await Promise.all([API.get(`/api/hosts${state.siteListPrefs.routes ? '?routes=1' : ''}`), API.get('/api/health').catch(() => ({}))]);
    } catch (e) {
      listEl.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
      return;
    }
    if (state.currentRoute !== 'sites') return;
    // Layer 4 hosts always see connections before the HTTP(S) hosts, so they are listed
    // (and ordered) as a group of their own above them.
    hosts = sortHostGroups(hosts || []);

    const pendingCount = hosts.filter((h) => h.pending).length;
    const banner = document.getElementById('sites-pending');
    const st = state.lastStatus;
    const globalPending = st && st.pending_reload && pendingCount === 0;
    if (banner) {
      banner.classList.toggle('hidden', pendingCount === 0 && !globalPending);
      banner.innerHTML = `<span><strong>${pendingCount || 'Some'} change${pendingCount === 1 ? '' : 's'} not applied yet.</strong> Highlighted hosts have saved edits that Caddy is not running.</span>
        ${canEditAnyHost() ? '<button class="btn btn-warning btn-sm" id="btn-banner-apply">Apply now</button>' : ''}`;
      const b = document.getElementById('btn-banner-apply');
      if (b) b.onclick = (e) => applyConfig(e.target);
    }

    if (hosts.length === 0) {
      listEl.innerHTML = `<p class="muted">No hosts configured yet.${canEditAnyHost() ? ' Click "+ Add Host" to create one.' : ''}</p>`;
      return;
    }

    const grouped = hosts.some(isL4Host) && hosts.some((x) => !isL4Host(x));
    const show = state.siteListPrefs;
    // Live values (health badge, traffic stats) sit in their own wrappers so a refresh
    // updates them in place. The rest of a card only changes with the host itself: while
    // it stays the same (same signature), cards, their buttons and any open row menu are
    // kept, so polling never closes a menu the user is about to click.
    const liveHealth = (h) => healthBadge((healthMap || {})[h.id], false);
    const liveStats = (h) => {
      const s = h.stats;
      return !show.stats ? '' : s && h.type !== 'l4' ? `<div class="site-stats">
              <span title="Requests">&#8645; ${formatNum(s.accesses)} req</span>
              <span title="Bandwidth sent">&#8681; ${formatBytes(s.bandwidth)}</span>
              <span title="Server errors (5xx)" class="${s.errors ? 'warn' : ''}">&#9888; ${formatNum(s.errors)} err</span>
              <span title="Average latency">&#9201; ${formatMs(s.avg_latency_ms)}</span>
              <span title="Last request">${esc(relTime(s.last_access))}</span>
            </div>` : (h.type === 'l4' ? '' : '<div class="site-stats muted">No traffic recorded yet</div>');
    };
    // Group heads fold their hosts away (remembered per group, like fold cards).
    const groupHead = (g, title, sub) => `<div class="site-group-head" data-group="${g}"><button type="button" class="group-fold" aria-expanded="true"><span class="fold-chev" aria-hidden="true">&#9662;</span> <strong>${title}</strong> <span class="badge badge-muted group-count"></span></button> ${sub}</div>`;
    const conflicts = hostConflicts(hosts);
    const cardHtml = (h, idx, live) => {
      const head = !grouped || (idx > 0 && isL4Host(hosts[idx - 1]) === isL4Host(h)) ? '' : (isL4Host(h)
        ? groupHead('l4', 'Layer 4 (TCP/UDP)', '<span class="muted small">Matched first on every port they share with HTTP sites; unmatched connections continue to the HTTP(S) hosts below.</span>')
        : groupHead('http', 'HTTP(S)', ''));
      const search = [h.name, h.hostnames, h.notes, h.security_tag, h.dest_host, h.type].join(' ').toLowerCase();
      return `${head}
        <div data-group="${isL4Host(h) ? 'l4' : 'http'}" class="site-card ${h.pending ? 'pending' : ''} ${h.enabled ? '' : 'disabled'} ${h.color ? 'has-color' : ''}" data-id="${h.id}"
             data-search="${esc(search)}" data-feats="${esc(hostFeatureKeys(h).join(' '))}" data-health="${live ? siteHealthKey((healthMap || {})[h.id]) : ''}" style="${h.color ? `--host-color:${esc(h.color)}` : ''}" ${h.can_edit ? 'draggable="true"' : ''}>
          ${h.can_edit ? `<input type="checkbox" class="bulk-sel" data-id="${h.id}" title="Select for bulk actions" ${live ? checked(state.selectedHosts.has(h.id)) : ''}><span class="drag-handle" title="Drag to reorder">&#8942;&#8942;</span>` : '<span class="drag-spacer"></span>'}
          <div class="site-info">
            <div class="site-title"><span class="order-num">${idx + 1}</span><span class="site-name">${esc(h.name)}</span>${conflictBadge(conflicts.get(h.id))}${hostBadges(h, show)}${notesBadge(h.notes, show)}<span class="site-live-health">${live ? liveHealth(h) : ''}</span></div>
            <div class="site-meta">
              <span class="mono site-hosts">${h.type !== 'l4' && h.hostnames ? String(h.hostnames).split(/[\s,]+/).filter(Boolean).map((n) => (n.includes('*') ? esc(n) : siteLinkHtml({ ...h, hostnames: n }, esc(n)))).join(', ') : esc(h.hostnames || (h.type === 'l4' ? '(any)' : ':80'))}</span>
              ${show.ports ? `<span class="site-ports">Ports: ${esc(hostPorts(h).join(', ') || 'default')}</span>` : ''}
              ${show.destination ? `<span class="mono site-dest">${esc(hostSummary(h))}</span>` : ''}
            </div>
            ${h.notes && show.notes ? `<div class="site-notes">${esc(h.notes)}</div>` : ''}
            ${show.routes && (h.routes || []).length ? `<div class="site-routes">${h.routes.map((rt) => siteRouteHtml(rt, show)).join('')}</div>` : ''}
            <div class="site-live-stats">${live ? liveStats(h) : ''}</div>
          </div>
          <div class="site-actions">
            ${h.can_edit ? '<button type="button" class="btn btn-warning btn-sm btn-insert-before hidden" title="Move the selected hosts to just above this one">Insert before</button>' : ''}
            <button class="btn btn-secondary btn-sm btn-stats-host" title="Traffic, errors, bandwidth and backend health history">Stats</button>
            <button class="btn btn-primary btn-sm btn-edit-host">${h.can_edit ? 'Edit' : 'View'}</button>
            ${menuHtml(`host-menu-${h.id}`, [
              h.can_edit && hostSec(h, 'general') && { cls: 'btn-toggle-host', label: h.enabled ? 'Disable' : 'Enable' },
              h.can_edit && hostSec(h, 'health') && h.type !== 'l4' && h.enabled && { cls: 'btn-maint-host', label: maintActive(h) ? 'End maintenance' : 'Start maintenance', title: 'Show visitors a maintenance page instead of the site' },
              h.can_edit && { cls: 'btn-move-up', label: 'Move up', disabled: idx === 0 },
              h.can_edit && { cls: 'btn-move-down', label: 'Move down', disabled: idx === hosts.length - 1 },
              h.can_edit && { sep: true },
              { cls: 'btn-export-host', label: 'Download Caddyfile', title: "Download this host's generated Caddyfile" },
              h.can_edit && { cls: 'btn-bundle-host', label: 'Export host', title: "Download this host's full configuration (routes, custom code, auth, threat rules) to import into another CMDdy" },
              h.can_edit && { cls: 'btn-tpl-host', label: 'Save as template', title: 'Save this host and its routes as a reusable template' },
              h.can_edit && hostFull(h) && { cls: 'btn-dup-host', label: 'Duplicate' },
              h.revertable && hostFull(h) && { cls: 'btn-revert-host', label: 'Revert changes', title: 'Undo this host\'s unapplied changes: it and its routes go back to the applied settings' },
              h.can_edit && hostFull(h) && { sep: true },
              h.can_edit && hostFull(h) && { cls: 'btn-delete-host', label: 'Delete', danger: true },
            ], 'Actions')}
          </div>
        </div>`;
    };
    const sig = hosts.map((h, idx) => cardHtml(h, idx, false)).join('');
    if (listEl.dataset.sig === sig && listEl.querySelector('.site-card')) {
      hosts.forEach((h) => {
        const card = listEl.querySelector(`.site-card[data-id="${h.id}"]`);
        if (!card) return;
        const hEl = card.querySelector('.site-live-health');
        const sEl = card.querySelector('.site-live-stats');
        const hv = liveHealth(h);
        const sv = liveStats(h);
        if (hEl && hEl.innerHTML !== hv) hEl.innerHTML = hv;
        if (sEl && sEl.innerHTML !== sv) sEl.innerHTML = sv;
        card.dataset.health = siteHealthKey((healthMap || {})[h.id]);
      });
      applySiteFilter();
      return;
    }
    // The host list changed: re-render, reopening the row menu that was open.
    const openMenu = listEl.querySelector('.menu-pop:not(.hidden)');
    const openMenuId = openMenu ? openMenu.id : '';
    listEl.innerHTML = hosts.map((h, idx) => cardHtml(h, idx, true)).join('');
    listEl.dataset.sig = sig;

    hosts.forEach((h, idx) => {
      const card = listEl.querySelector(`.site-card[data-id="${h.id}"]`);
      card.querySelector('.btn-edit-host').onclick = () => openSiteModal(h);
      card.querySelector('.btn-stats-host').onclick = () => openHostStats(h);
      card.querySelector('.btn-export-host').onclick = async () => {
        try { await API.download(`/api/hosts/${h.id}/export`, `${h.name}.Caddyfile`); } catch (e) { Toast.show(e.message, 'error'); }
      };
      if (!h.can_edit) return;
      card.querySelector('.btn-insert-before').onclick = () => insertSelectedBefore(h.id);
      card.querySelector('.btn-bundle-host').onclick = async () => {
        try { await API.download(`/api/hosts/${h.id}/bundle`, `${h.name}.host.json`); } catch (e) { Toast.show(e.message, 'error'); }
      };
      if (card.querySelector('.btn-toggle-host')) card.querySelector('.btn-toggle-host').onclick = async () => {
        try {
          await API.put(`/api/hosts/${h.id}`, { enabled: !h.enabled });
          Toast.show(`Host ${h.enabled ? 'disabled' : 'enabled'} (pending apply)`, 'info');
          afterHostChange();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      if (card.querySelector('.btn-maint-host')) card.querySelector('.btn-maint-host').onclick = async () => {
        const on = !maintActive(h);
        if (on && !await confirmAction(`Put ${h.name} into maintenance? Visitors see a maintenance page until you end it.`)) return;
        try {
          const r = await API.post(`/api/hosts/${h.id}/maintenance`, { on });
          Toast.show(on ? (r.needs_apply ? `${h.name}: maintenance page added. Apply to start showing it.` : `${h.name} is in maintenance`) : `${h.name} is out of maintenance`, on && r.needs_apply ? 'info' : 'success', 6000);
          afterHostChange();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      card.querySelector('.btn-tpl-host').onclick = () => saveAsTemplate({ from_host_id: h.id }, h.name);
      if (card.querySelector('.btn-revert-host')) card.querySelector('.btn-revert-host').onclick = async () => {
        if (!await confirmAction(`Revert the unapplied changes of "${h.name}"? The host and its routes go back to the settings Caddy runs now.`, { target: h.name, ok: 'Revert' })) return;
        try {
          await API.post(`/api/hosts/${h.id}/revert`);
          Toast.show('Host reverted to the applied settings', 'success');
          afterHostChange();
          refreshTopbarStatus();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      if (card.querySelector('.btn-dup-host')) card.querySelector('.btn-dup-host').onclick = async () => {
        try {
          await API.post(`/api/hosts/${h.id}/duplicate`);
          Toast.show('Host duplicated (disabled until you enable it)', 'success');
          afterHostChange();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      if (card.querySelector('.btn-delete-host')) card.querySelector('.btn-delete-host').onclick = async () => {
        if (!await confirmAction(`Delete host "${h.name}" and its routes?`)) return;
        try {
          await API.del(`/api/hosts/${h.id}`);
          Toast.show('Host deleted (pending apply)', 'success');
          afterHostChange();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      card.querySelector('.btn-move-up').onclick = () => moveHost(hosts, idx, -1);
      card.querySelector('.btn-move-down').onclick = () => moveHost(hosts, idx, 1);
    });

    bindMenus(listEl);
    if (openMenuId) {
      const pop = document.getElementById(openMenuId);
      if (pop && listEl.contains(pop)) {
        pop.classList.remove('hidden');
        const b = pop.parentElement.querySelector('.menu-btn');
        if (b) b.setAttribute('aria-expanded', 'true');
      }
    }
    bindHostDrag(listEl, hosts);
    listEl.querySelectorAll('.site-group-head').forEach((head) => {
      const g = head.dataset.group;
      head.querySelector('.group-count').textContent = String(hosts.filter((x) => (isL4Host(x) ? 'l4' : 'http') === g).length);
      head.querySelector('.group-fold').onclick = () => {
        const folded = !siteGroupFolded(g);
        try { localStorage.setItem(`cmddy_fold_sites_${g}`, folded ? '0' : '1'); } catch { /* ignore */ }
        applySiteFilter();
      };
    });
    // Drop selections of hosts that no longer exist.
    const ids = new Set(hosts.map((h) => h.id));
    [...state.selectedHosts].forEach((id) => { if (!ids.has(id)) state.selectedHosts.delete(id); });
    listEl.querySelectorAll('.bulk-sel').forEach((cb) => {
      cb.onchange = () => { const id = Number(cb.dataset.id); if (cb.checked) state.selectedHosts.add(id); else state.selectedHosts.delete(id); applySiteFilter(); };
      cb.addEventListener('mousedown', (e) => e.stopPropagation());
    });
    state.siteHosts = hosts;
    syncBulkBar();
    applySiteFilter();
  }

  function syncBulkBar() {
    const n = state.selectedHosts.size;
    const cnt = document.getElementById('bulk-count');
    if (!cnt) return;
    cnt.textContent = n ? `${n} host${n === 1 ? '' : 's'} selected` : 'Select hosts for bulk actions';
    document.getElementById('bulk-actions').classList.toggle('hidden', n === 0);
    // Layer 4 and HTTP hosts are ordered in separate groups, so "Insert before" is only
    // offered on hosts of the selection's group, and nowhere when the selection spans both.
    const byId = new Map((state.siteHosts || []).map((h) => [h.id, h]));
    const groups = new Set([...state.selectedHosts].map((id) => isL4Host(byId.get(id))));
    document.querySelectorAll('#sites-list .site-card').forEach((card) => {
      const id = Number(card.dataset.id);
      const sel = state.selectedHosts.has(id);
      card.classList.toggle('selected', sel);
      const b = card.querySelector('.btn-insert-before');
      if (b) b.classList.toggle('hidden', n === 0 || sel || groups.size !== 1 || !groups.has(isL4Host(byId.get(id))));
    });
    const visible = [...document.querySelectorAll('#sites-list .site-card:not(.hidden):not(.filtered-selected) .bulk-sel')];
    const all = document.getElementById('bulk-all');
    all.checked = visible.length > 0 && visible.every((c) => c.checked);
    all.indeterminate = !all.checked && visible.some((c) => c.checked);
  }

  function bindBulkBar() {
    document.getElementById('bulk-all').onchange = (e) => {
      document.querySelectorAll('#sites-list .site-card:not(.hidden):not(.filtered-selected) .bulk-sel').forEach((cb) => {
        cb.checked = e.target.checked;
        const id = Number(cb.dataset.id);
        if (cb.checked) state.selectedHosts.add(id); else state.selectedHosts.delete(id);
      });
      syncBulkBar();
    };
    document.getElementById('bulk-clear').onclick = () => {
      state.selectedHosts.clear();
      document.querySelectorAll('#sites-list .bulk-sel').forEach((cb) => { cb.checked = false; });
      applySiteFilter();
    };
    bindMenus(document.getElementById('bulk-bar'));
    document.querySelectorAll('#bulk-actions [data-bulk]').forEach((b) => { b.onclick = () => { closeMenus(); runBulk(b.dataset.bulk); }; });
  }

  async function runBulk(action, extra = {}) {
    const ids = [...state.selectedHosts];
    if (!ids.length) return;
    const names = (state.siteHosts || []).filter((h) => state.selectedHosts.has(h.id)).map((h) => h.name);
    const list = names.slice(0, 8).join(', ') + (names.length > 8 ? ` and ${names.length - 8} more` : '');
    const body = { ids, action, ...extra };
    if (action === 'add_tag' || action === 'remove_tag') {
      const tag = await promptText(`${action === 'add_tag' ? 'Add' : 'Remove'} which security tag on ${ids.length} host(s)?`, '', { title: action === 'add_tag' ? 'Add security tag' : 'Remove security tag', ok: action === 'add_tag' ? 'Add tag' : 'Remove tag' });
      if (!tag || !tag.trim()) return;
      body.tag = tag.trim();
    }
    if (action === 'color' && !('color' in extra)) { openBulkColour(); return; }
    if (action === 'maint_on' && !await confirmAction(`Put ${ids.length} host(s) into maintenance? Visitors see a maintenance page until you end it.

${list}`)) return;
    if (action === 'delete' && !await confirmAction(`Delete ${ids.length} host(s) and their routes?

${list}

A snapshot of the current settings is kept in Settings → History & backup after your last apply.`)) return;
    if (action === 'export' || action === 'export_zip') {
      try {
        const res = await fetch('/api/hosts/bulk', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        if (!res.ok) { const d = await res.json().catch(() => ({})); throw new Error(d.error || `Export failed (${res.status})`); }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const day = new Date().toISOString().slice(0, 10);
        const a = document.createElement('a'); a.href = url; a.download = action === 'export_zip' ? `hosts-${day}.zip` : `hosts-${day}.hosts.json`;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
        Toast.show(action === 'export_zip' ? `Exported ${ids.length} host(s), one file each. Import a file with "Import hosts".` : `Exported ${ids.length} host(s). Import the file with "Import hosts".`, 'success');
      } catch (e) { Toast.show(e.message, 'error'); }
      return;
    }
    try {
      const r = await API.post('/api/hosts/bulk', body);
      const failed = (r.results || []).filter((x) => x.error);
      if (failed.length) Toast.show(`${r.changed} changed; ${failed.length} skipped: ${failed.map((x) => `${x.name || x.id} (${x.error})`).join(', ')}`, 'error', 9000);
      else if (action === 'maint_on' || action === 'maint_off') Toast.show(`${r.changed} host(s) ${action === 'maint_on' ? 'in' : 'out of'} maintenance${r.needs_apply ? `. ${r.needs_apply} need an Apply before the page shows` : ''}`, r.needs_apply ? 'info' : 'success', 6000);
      else Toast.show(`${r.changed} host(s) updated (pending apply)`, 'success');
      if (action === 'delete') state.selectedHosts.clear();
      afterHostChange();
      validateSoon();
    } catch (e) { Toast.show(e.message, 'error'); }
  }

  function afterHostChange() {
    loadSitesList();
    refreshTopbarStatus();
  }

  const isL4Host = (h) => Boolean(h) && h.type === 'l4';

  // sortHostGroups puts Layer 4 hosts first, keeping the order within each group.
  function sortHostGroups(hosts) {
    return [...hosts.filter(isL4Host), ...hosts.filter((h) => !isL4Host(h))];
  }

  async function saveHostOrder(ids) {
    // Hosts can only be reordered within their group: Layer 4 hosts stay above HTTP(S) ones.
    const byId = new Map((state.siteHosts || []).map((h) => [h.id, h]));
    ids = [...ids.filter((id) => isL4Host(byId.get(id))), ...ids.filter((id) => !isL4Host(byId.get(id)))];
    try {
      await API.put('/api/hosts/reorder', { ids });
      Toast.show('Order updated (pending apply)', 'info');
    } catch (e) { Toast.show(e.message, 'error'); }
    afterHostChange();
  }

  // hostOrderInsertBefore moves the selected ids (keeping their order) to just above target.
  function hostOrderInsertBefore(ids, selected, target) {
    const moving = ids.filter((id) => selected.has(id));
    const rest = ids.filter((id) => !selected.has(id));
    const at = rest.indexOf(target);
    if (!moving.length || at < 0) return ids;
    return [...rest.slice(0, at), ...moving, ...rest.slice(at)];
  }

  function insertSelectedBefore(targetId) {
    const ids = (state.siteHosts || []).map((h) => h.id);
    const next = hostOrderInsertBefore(ids, state.selectedHosts, targetId);
    if (next.join() !== ids.join()) saveHostOrder(next);
  }

  function openBulkColour() {
    const n = state.selectedHosts.size;
    const ov = openOverlay(`Colour for ${n} host${n === 1 ? '' : 's'}`, `
      <div class="color-swatches" id="bc-swatches">
        <button type="button" class="swatch swatch-none" data-color="" title="No colour">&#8856;</button>
        ${COLOR_PRESETS.map((c) => `<button type="button" class="swatch" data-color="${c}" style="background:${c}" title="${c}"></button>`).join('')}
        <input type="color" id="bc-picker" value="#3b82f6" title="Custom colour">
      </div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="bc-cancel">Cancel</button></div>`);
    const go = (color) => { ov.close(); runBulk('color', { color }); };
    ov.$$('#bc-swatches .swatch').forEach((b) => { b.onclick = () => go(b.dataset.color); });
    ov.$('#bc-picker').onchange = (e) => go(e.target.value);
    ov.$('#bc-cancel').onclick = ov.close;
  }

  function moveHost(hosts, idx, delta) {
    const target = idx + delta;
    if (target < 0 || target >= hosts.length) return;
    if (isL4Host(hosts[idx]) !== isL4Host(hosts[target])) return; // not across the Layer 4 / HTTP(S) groups
    const ids = hosts.map((h) => h.id);
    [ids[idx], ids[target]] = [ids[target], ids[idx]];
    saveHostOrder(ids);
  }

  function bindHostDrag(listEl, hosts) {
    let dragEl = null;
    listEl.querySelectorAll('.site-card[draggable="true"]').forEach((card) => {
      card.addEventListener('dragstart', (e) => {
        dragEl = card;
        state.dragging = true;
        card.classList.add('dragging');
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', card.dataset.id);
      });
      card.addEventListener('dragend', () => {
        card.classList.remove('dragging');
        state.dragging = false;
        listEl.querySelectorAll('.drop-before,.drop-after').forEach((c) => c.classList.remove('drop-before', 'drop-after'));
        dragEl = null;
      });
    });
    listEl.querySelectorAll('.site-card').forEach((card) => {
      card.addEventListener('dragover', (e) => {
        if (!dragEl || card === dragEl) return;
        const byId = (id) => hosts.find((h) => String(h.id) === String(id));
        if (isL4Host(byId(dragEl.dataset.id)) !== isL4Host(byId(card.dataset.id))) return; // other group: no drop
        e.preventDefault();
        const r = card.getBoundingClientRect();
        const after = e.clientY > r.top + r.height / 2;
        card.classList.toggle('drop-after', after);
        card.classList.toggle('drop-before', !after);
      });
      card.addEventListener('dragleave', () => card.classList.remove('drop-before', 'drop-after'));
      card.addEventListener('drop', (e) => {
        if (!dragEl || card === dragEl || (!card.classList.contains('drop-before') && !card.classList.contains('drop-after'))) return;
        e.preventDefault();
        const after = card.classList.contains('drop-after');
        card.classList.remove('drop-before', 'drop-after');
        const ids = hosts.map((h) => h.id).filter((id) => id !== Number(dragEl.dataset.id));
        let pos = ids.indexOf(Number(card.dataset.id));
        if (after) pos += 1;
        ids.splice(pos, 0, Number(dragEl.dataset.id));
        state.dragging = false;
        saveHostOrder(ids);
      });
    });
  }

  // ---------- Shared form fragments ----------
  function proxyHeadersHtml(prefix, ph, opts = {}) {
    ph = ph || {};
    const cb = (key, label, hint) => `
      <label class="toggle-label" title="${esc(hint)}"><input type="checkbox" id="${prefix}-ph-${key}" ${checked(ph[key])}> ${label}</label>`;
    return `
      <fieldset class="fieldset">
        <legend>Upstream request headers</legend>
        <p class="muted small">New hosts start with all of these on. Host <span class="mono">{host}</span> passes the client's hostname through; use <span class="mono">{upstream_hostport}</span> for upstreams that expect their own name. X-Forwarded-Prefix is only sent when a path prefix is stripped.</p>
        <div class="check-grid">
          ${cb('host', 'Host', 'Rewrite the Host header sent upstream')}
          ${cb('x_real_ip', 'X-Real-IP', 'Client IP address')}
          ${cb('x_forwarded_for', 'X-Forwarded-For', 'Client IP (Caddy always sends it)')}
          ${cb('x_forwarded_proto', 'X-Forwarded-Proto', 'http or https (Caddy always sends it)')}
          ${cb('x_forwarded_host', 'X-Forwarded-Host', 'Original Host requested by the client (Caddy always sends it)')}
          ${cb('x_forwarded_port', 'X-Forwarded-Port', 'Port the client connected to')}
          ${cb('x_forwarded_prefix', 'X-Forwarded-Prefix', 'Stripped path prefix, for apps behind a sub-path')}
          ${cb('forwarded', 'Forwarded (RFC 7239)', 'Standard combined for/host/proto header')}
        </div>
        <div class="form-group ${ph.host ? '' : 'hidden'}" id="${prefix}-ph-host-wrap">
          <label>Host header value</label>
          <input type="text" id="${prefix}-ph-host_value" value="${esc(ph.host_value || '')}" placeholder="{host} (original) or {upstream_hostport}">
        </div>
        <div class="form-row">
          <div class="form-group">
            <label>Extra request headers (one per line: <span class="mono">Name value</span>)</label>
            <textarea id="${prefix}-ph-custom" class="code-input" rows="2" placeholder="X-Custom-Header value">${esc(ph.custom || '')}</textarea>
          </div>
          <div class="form-group">
            <label>Response headers to clients (one per line)</label>
            <textarea id="${prefix}-ph-custom_down" class="code-input" rows="2" placeholder="-Server&#10;X-Frame-Options SAMEORIGIN">${esc(ph.custom_down || '')}</textarea>
          </div>
        </div>
        <div class="checkbox-row">
          <label class="toggle-label" title="Disables response buffering so WebSockets, SSE and streams flush immediately"><input type="checkbox" id="${prefix}-websocket" ${checked(opts.websocket)}> WebSocket / streaming (no buffering)</label>
          <label class="toggle-label" title="Only used when the upstream scheme is https"><input type="checkbox" id="${prefix}-ph-tls_insecure_skip_verify" ${checked(ph.tls_insecure_skip_verify)}> Skip upstream TLS verification</label>
        </div>
        <div class="form-group"><label>Keep open connections through an Apply for <span class="muted small">(optional)</span></label>
          <input type="text" id="${prefix}-ph-stream_close_delay" value="${esc(ph.stream_close_delay || '')}" placeholder="e.g. 30m" style="max-width:10rem">
          <p class="muted small">Applying the configuration normally closes WebSockets and other long connections at once, so every client reconnects together. With a delay they stay open on the old configuration until they end or the time runs out (remote-access agents, chat, streams).</p></div>
      </fieldset>`;
  }

  function bindProxyHeaders(root, prefix) {
    const hostCb = root.querySelector(`#${prefix}-ph-host`);
    if (hostCb) hostCb.onchange = () => root.querySelector(`#${prefix}-ph-host-wrap`).classList.toggle('hidden', !hostCb.checked);
  }

  function readProxyHeaders(root, prefix) {
    const c = (k) => Boolean(root.querySelector(`#${prefix}-ph-${k}`)?.checked);
    const v = (k) => (root.querySelector(`#${prefix}-ph-${k}`)?.value || '').trim();
    return {
      host: c('host'), host_value: v('host_value'), x_real_ip: c('x_real_ip'), x_forwarded_for: c('x_forwarded_for'),
      x_forwarded_proto: c('x_forwarded_proto'), x_forwarded_host: c('x_forwarded_host'), x_forwarded_port: c('x_forwarded_port'),
      x_forwarded_prefix: c('x_forwarded_prefix'), forwarded: c('forwarded'), custom: v('custom'), custom_down: v('custom_down'),
      tls_insecure_skip_verify: c('tls_insecure_skip_verify'), stream_close_delay: v('stream_close_delay'),
    };
  }

  function l4Matchers() {
    return (state.caps.l4_matchers && state.caps.l4_matchers.length) ? state.caps.l4_matchers : Object.keys(L4_MATCHER_LABELS);
  }

  function l4MatcherHtml(prefix, o, opts = {}) {
    return `
      <div class="form-row">
        ${opts.noSelect ? '' : `<div class="form-group">
          <label>Protocol matcher</label>
          <select id="${prefix}-l4-matcher">${l4Matchers().map((m) => opt(m, L4_MATCHER_LABELS[m] || m, o.l4_matcher || 'any')).join('')}</select>
        </div>`}
        <div class="form-group">
          <label>Send PROXY protocol header upstream</label>
          <select id="${prefix}-l4-pp">${opt('', 'No', o.l4_proxy_protocol)}${opt('v1', 'v1 (text)', o.l4_proxy_protocol)}${opt('v2', 'v2 (binary)', o.l4_proxy_protocol)}</select>
        </div>
      </div>
      <div class="l4-crit" data-for="tls quic">
        <div class="form-row">
          <div class="form-group"><label>SNI server names (comma-separated, wildcards allowed)</label>
            <input type="text" id="${prefix}-l4-sni" value="${esc(o.l4_sni || '')}" placeholder="vpn.example.com, *.lab.example.com"></div>
          <div class="form-group"><label>ALPN protocols (comma-separated)</label>
            <input type="text" id="${prefix}-l4-alpn" value="${esc(o.l4_alpn || '')}" placeholder="h2, http/1.1"></div>
        </div>
      </div>
      <div class="l4-crit" data-for="http">
        <div class="form-group"><label>HTTP Host names (comma-separated)</label>
          <input type="text" id="${prefix}-l4-httphost" value="${esc(o.l4_matcher === 'http' ? (o.l4_sni || '') : '')}" placeholder="app.example.com"></div>
      </div>
      <div class="l4-crit" data-for="regexp">
        <div class="form-row">
          <div class="form-group"><label>Regular expression (matched against the first bytes)</label>
            <input type="text" id="${prefix}-l4-regex" class="mono" value="${esc(o.l4_regex_pattern || '')}" placeholder="^\\x16\\x03"></div>
          <div class="form-group"><label>Bytes to read before matching</label>
            <input type="number" id="${prefix}-l4-regexcount" min="0" value="${esc(o.l4_regex_count || '')}" placeholder="auto"></div>
        </div>
      </div>
      <div class="l4-crit" data-for="custom">
        <div class="form-group"><label>Raw caddy-l4 matcher lines (inside the named matcher)</label>
          <textarea id="${prefix}-l4-custom" class="code-input" rows="4" placeholder="ssh&#10;remote_ip 10.0.0.0/8" ${isAdmin() ? '' : 'disabled'}>${esc(o.l4_matcher === 'custom' ? (o.custom_config || '') : '')}</textarea></div>
      </div>
      <p class="muted small l4-crit" data-for="any">Every connection on this host's listen ports is proxied. Put more specific hosts or routes first.</p>`;
  }

  function bindL4Matcher(root, prefix) {
    const sel = root.querySelector(`#${prefix}-l4-matcher`);
    if (!sel) return;
    const sync = () => root.querySelectorAll('.l4-crit').forEach((el) => {
      el.classList.toggle('hidden', !el.dataset.for.split(' ').includes(sel.value));
    });
    sel.onchange = sync;
    sync();
  }

  function readL4Matcher(root, prefix) {
    const v = (id) => (root.querySelector(`#${prefix}-${id}`)?.value || '').trim();
    const m = v('l4-matcher') || 'any';
    const out = {
      l4_matcher: m, l4_proxy_protocol: v('l4-pp'), l4_sni: '', l4_alpn: '', l4_regex_pattern: '', l4_regex_count: 0,
    };
    if (m === 'tls' || m === 'quic') { out.l4_sni = v('l4-sni'); out.l4_alpn = v('l4-alpn'); }
    if (m === 'http') out.l4_sni = v('l4-httphost');
    if (m === 'regexp') { out.l4_regex_pattern = root.querySelector(`#${prefix}-l4-regex`).value; out.l4_regex_count = Number(v('l4-regexcount')) || 0; }
    if (m === 'custom') out.custom_config = root.querySelector(`#${prefix}-l4-custom`).value;
    return out;
  }

  // ---------- Host editor ----------
  // ---------- Host editor: listening ports and upstreams tables ----------
  // Rows: { enabled, scheme, port } and { enabled, scheme, host, port }. HTTP hosts use
  // http/https, L4 hosts tcp/udp (and tcp+udp for listeners). Hosts saved before the
  // tables existed get rows built from their port and upstream fields.
  function hostListenRows(h) {
    if (Array.isArray(h.listeners) && h.listeners.length) return h.listeners.map((x) => ({ ...x }));
    const mp = mainPorts();
    const isL4 = h.type === 'l4';
    const def = isL4 ? ({ both: 'tcp+udp' }[h.l4_protocol] || h.l4_protocol || 'tcp') : '';
    const rows = [];
    if (h.port_80) rows.push({ enabled: true, scheme: isL4 ? def : 'http', port: String(mp.http) });
    if (h.port_443) rows.push({ enabled: true, scheme: isL4 ? def : 'https', port: String(mp.https) });
    String(h.custom_ports || '').split(/[\s,]+/).filter(Boolean).forEach((f) => {
      const m = f.match(/^(https?|tcp|udp|tcp\+udp):(\d+)$/i);
      rows.push(m ? { enabled: true, scheme: m[1].toLowerCase(), port: m[2] } : { enabled: true, scheme: isL4 ? def : 'https', port: f.replace(/^:/, '') });
    });
    return rows;
  }

  // Load balancer fields of a host (p = 'h') or a route (p = 'rl').
  function lbFieldsHtml(p, lb) {
    lb = lb || {};
    return `
              <div class="form-row">
                <div class="form-group"><label>Load balancing policy <span class="muted small">(used with more than one upstream)</span></label>
                  <select id="${p}-lb-policy">
                    ${opt('', 'Caddy default (random)', lb.policy || '')}
                    ${opt('round_robin', 'Round robin', lb.policy)}
                    ${opt('least_conn', 'Least connections', lb.policy)}
                    ${opt('first', 'First available (failover)', lb.policy)}
                    ${opt('ip_hash', 'Client IP hash (sticky)', lb.policy)}
                    ${opt('client_ip_hash', 'Real client IP hash (sticky, behind proxies)', lb.policy)}
                    ${opt('uri_hash', 'URI hash', lb.policy)}
                    ${opt('cookie', 'Cookie (sticky sessions)', lb.policy)}
                    ${opt('header', 'Request header hash', lb.policy)}
                    ${opt('query', 'Query parameter hash', lb.policy)}
                    ${opt('random_choose', 'Random, pick the less busy of two', lb.policy)}
                    ${opt('random', 'Random', lb.policy)}
                  </select></div>
                <div class="form-group" id="${p}-lb-arg-wrap"><label id="${p}-lb-arg-label">Name</label>
                  <input type="text" id="${p}-lb-arg" value="${esc(lb.policy_arg || '')}" placeholder="lb"></div>
              </div>
              <div class="form-row">
                <div class="form-group"><label>Retry for up to <span class="muted small">(lb_try_duration)</span></label>
                  <input type="text" id="${p}-lb-try" value="${esc(lb.try_duration || '')}" placeholder="e.g. 5s (off)"></div>
                <div class="form-group"><label>Wait between tries</label>
                  <input type="text" id="${p}-lb-interval" value="${esc(lb.try_interval || '')}" placeholder="250ms"></div>
                <div class="form-group"><label>Retries</label>
                  <input type="number" id="${p}-lb-retries" min="0" max="100" value="${lb.retries || ''}" placeholder="0"></div>
              </div>
              <div class="form-row">
                <div class="form-group"><label>Mark an upstream down after <span class="muted small">(failed requests)</span></label>
                  <input type="number" id="${p}-lb-maxfails" min="0" max="1000" value="${lb.max_fails || ''}" placeholder="1"></div>
                <div class="form-group"><label>For <span class="muted small">(fail_duration; blank = off)</span></label>
                  <input type="text" id="${p}-lb-faildur" value="${esc(lb.fail_duration || '')}" placeholder="e.g. 30s"></div>
              </div>
`;
  }
  function bindLB(root, p) {
    const sel = root.querySelector(`#${p}-lb-policy`);
    const sync = () => {
      const arg = { cookie: 'Cookie name', header: 'Header name', query: 'Query parameter' }[sel.value];
      root.querySelector(`#${p}-lb-arg-wrap`).classList.toggle('hidden', !arg);
      if (arg) root.querySelector(`#${p}-lb-arg-label`).textContent = arg;
    };
    sel.addEventListener('change', sync);
    sync();
    return sync;
  }
  function readLB(root, p) {
    const v = (id) => (root.querySelector(`#${p}-lb-${id}`)?.value || '').trim();
    return {
      policy: v('policy'), policy_arg: v('arg'), try_duration: v('try'), try_interval: v('interval'),
      retries: Number(v('retries')) || 0, max_fails: Number(v('maxfails')) || 0, fail_duration: v('faildur'),
    };
  }

  function hostUpstreamRows(h) {
    if (Array.isArray(h.upstreams) && h.upstreams.length) return h.upstreams.map((x) => ({ ...x }));
    const isL4 = h.type === 'l4';
    const rows = String(h.dest_host || '').split(/[\s,]+/).filter(Boolean).map((d) => {
      let scheme = isL4 ? (h.l4_protocol === 'udp' ? 'udp' : 'tcp') : (h.dest_scheme || 'http');
      if (d.startsWith('udp/')) { scheme = 'udp'; d = d.slice(4); }
      let host = d;
      let port = h.dest_port || '';
      const v6 = d.match(/^\[(.+)\](?::(\d+))?$/);
      if (v6) { host = v6[1]; port = v6[2] || port; } else if ((d.match(/:/g) || []).length === 1) { [host, port] = d.split(':'); }
      return { enabled: true, scheme, host, port };
    });
    return rows;
  }

  function bindEndpointTables(ov, h, isNew) {
    const $ = ov.$;
    const mp = mainPorts();
    let isL4 = h.type === 'l4';
    let listen = isNew ? [{ enabled: true, scheme: 'http', port: String(mp.http) }, { enabled: true, scheme: 'https', port: String(mp.https) }] : hostListenRows(h);
    let ups = hostUpstreamRows(h);
    if (!ups.length && h.type !== 'static' && h.type !== 'custom') ups = [{ enabled: true, scheme: isL4 ? 'tcp' : 'http', host: '', port: '' }];
    const listenSchemes = () => (isL4 ? [['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP + UDP']] : [['http', 'HTTP'], ['https', 'HTTPS']]);
    const upSchemes = () => (isL4 ? [['tcp', 'TCP'], ['udp', 'UDP']] : [['http', 'http'], ['https', 'https']]);
    // L4 hosts use one transport for every row, picked next to Match protocol.
    const l4Sel = $('#h-l4-transport');
    const l4t = () => ({ both: 'tcp+udp' }[l4Sel ? l4Sel.value : 'tcp'] || (l4Sel ? l4Sel.value : 'tcp'));
    const l4up = () => (l4t() === 'udp' ? 'udp' : 'tcp');
    const note = (r) => {
      if (isL4) return l4t() === 'tcp+udp' ? 'TCP and UDP' : l4t().toUpperCase();
      if (r.scheme === 'http' && String(r.port) === String(mp.http)) return 'Caddy\'s HTTP port';
      if (r.scheme === 'https' && String(r.port) === String(mp.https)) return 'Caddy\'s HTTPS port';
      return r.scheme === 'https' ? 'HTTPS on its own port' : 'plain HTTP';
    };
    const readRows = () => {
      const sc = (tr, def) => (isL4 ? def : tr.querySelector('.ep-sc').value);
      const nt = (tr) => tr.querySelector('.ep-nt').value.replace(/\s+/g, ' ').trim().slice(0, 128);
      listen = [...$('#h-listeners tbody').querySelectorAll('tr[data-i]')].map((tr) => ({
        enabled: tr.querySelector('.ep-en').checked, scheme: sc(tr, l4t()), port: tr.querySelector('.ep-pt').value.trim(), note: nt(tr),
      }));
      ups = [...$('#h-upstreams tbody').querySelectorAll('tr[data-i]')].map((tr) => ({
        enabled: tr.querySelector('.ep-en').checked, scheme: sc(tr, l4up()), host: tr.querySelector('.ep-host').value.trim(), port: tr.querySelector('.ep-pt').value.trim(), note: nt(tr),
      }));
    };
    const rowHtml = (r, i, kind) => `<tr data-i="${i}" class="${r.enabled ? '' : 'ep-off'}">
        <td class="ep-on"><input type="checkbox" class="ep-en" ${checked(r.enabled)} aria-label="Enabled" title="Enabled"></td>
        ${isL4 ? '' : `<td class="ep-scheme"><select class="ep-sc" aria-label="Scheme">${(kind === 'l' ? listenSchemes() : upSchemes()).map(([val, lab]) => opt(val, lab, r.scheme)).join('')}</select></td>`}
        ${kind === 'u' ? `<td><input type="text" class="ep-host" value="${esc(r.host || '')}" placeholder="127.0.0.1" aria-label="Host name or IP"></td>` : ''}
        <td class="ep-port"><input type="text" class="ep-pt" inputmode="numeric" value="${esc(r.port || '')}" placeholder="${kind === 'u' ? '8080' : '8443'}" aria-label="Port"></td>
        <td class="ep-notecol"><input type="text" class="ep-nt" maxlength="128" value="${esc(r.note || '')}" placeholder="${esc(kind === 'l' && !isL4 ? note(r) : 'Note')}" aria-label="Note (up to 128 characters)" title="Optional note, up to 128 characters"></td>
        <td class="ep-x"><button type="button" class="btn btn-ghost btn-sm btn-icon ep-del" title="Remove" aria-label="Remove">&#10005;</button></td>
      </tr>`;
    const render = () => {
      const lb = $('#h-listeners tbody');
      lb.innerHTML = listen.length ? listen.map((r, i) => rowHtml(r, i, 'l')).join('') : `<tr class="ep-empty"><td colspan="6">No listening ports. ${isL4 ? 'An L4 host needs at least one.' : `The host answers on HTTPS port ${mp.https}.`}</td></tr>`;
      const ub = $('#h-upstreams tbody');
      ub.innerHTML = ups.length ? ups.map((r, i) => rowHtml(r, i, 'u')).join('') : '<tr class="ep-empty"><td colspan="6">No upstreams.</td></tr>';
      $('#h-listen-scheme-head').classList.toggle('hidden', isL4);
      $('#h-up-scheme-head').classList.toggle('hidden', isL4);
      $('#h-listen-help').textContent = isL4
        ? `Ports this host listens on (${note({})} connections, set by Transport above).`
        : `Ports Caddy serves this host on. HTTP ${mp.http} and HTTPS ${mp.https} are Caddy's main ports; other HTTPS ports redirect plain HTTP to HTTPS on the same port when Force HTTPS is on.`;
      [lb, ub].forEach((tb) => {
        tb.querySelectorAll('.ep-del').forEach((b) => {
          b.onclick = () => {
            readRows();
            const i = Number(b.closest('tr').dataset.i);
            if (tb === lb) listen.splice(i, 1); else ups.splice(i, 1);
            render();
          };
        });
        tb.querySelectorAll('.ep-en').forEach((c) => { c.onchange = () => c.closest('tr').classList.toggle('ep-off', !c.checked); });
        tb.querySelectorAll('.ep-sc, .ep-pt').forEach((el) => {
          el.addEventListener('change', () => { if (tb === lb) { readRows(); const tr = el.closest('tr'); const n = tr.querySelector('.ep-nt'); if (n && !isL4) n.placeholder = note(listen[Number(tr.dataset.i)]); } });
        });
      });
    };
    $('#h-listen-add').onclick = () => {
      readRows();
      const used = new Set(listen.map((r) => String(r.port)));
      let p = isL4 ? '' : (used.has(String(mp.https)) ? '8443' : String(mp.https));
      if (!isL4 && used.has(p)) p = '';
      listen.push({ enabled: true, scheme: isL4 ? l4t() : 'https', port: p });
      render();
      const inputs = $('#h-listeners').querySelectorAll('.ep-pt');
      if (inputs.length) inputs[inputs.length - 1].focus();
    };
    $('#h-up-add').onclick = () => {
      readRows();
      const last = ups[ups.length - 1];
      ups.push({ enabled: true, scheme: isL4 ? l4up() : (last ? last.scheme : 'http'), host: '', port: last ? last.port : '' });
      render();
      const inputs = $('#h-upstreams').querySelectorAll('.ep-host');
      if (inputs.length) inputs[inputs.length - 1].focus();
    };
    if (l4Sel) l4Sel.addEventListener('change', () => { readRows(); render(); });
    render();
    const dest = () => {
      readRows();
      const on = ups.filter((u) => u.enabled && u.host);
      if (!on.length) return { dest_scheme: isL4 ? 'http' : 'http', dest_host: '', dest_port: '' };
      const port = on[0].port;
      const hosts = on.map((u, i) => {
        let a = u.host.includes(':') && !u.host.startsWith('[') ? `[${u.host}]` : u.host;
        if (isL4 && u.scheme === 'udp') a = `udp/${a}`;
        if (u.port && (i > 0 && u.port !== port || (isL4 && u.scheme === 'udp'))) a += `:${u.port}`;
        return a;
      });
      return { dest_scheme: isL4 ? 'http' : on[0].scheme, dest_host: hosts.join(','), dest_port: port };
    };
    return {
      retype(l4) {
        if (l4 === isL4) return;
        readRows();
        isL4 = l4;
        listen = listen.map((r) => ({ ...r, scheme: l4 ? l4t() : (String(r.port) === String(mp.http) ? 'http' : 'https') }));
        ups = ups.map((r) => ({ ...r, scheme: l4 ? l4up() : 'http' }));
        render();
      },
      dest,
      read() {
        const d = dest();
        const first = listen.find((l) => l.enabled);
        const out = {
          listeners: listen.filter((l) => l.port !== '' || l.enabled), upstreams: ups.filter((u) => u.host || u.port),
          port_80: false, port_443: false, custom_ports: '', ...d,
        };
        if (isL4) out.l4_protocol = l4Sel ? l4Sel.value : (first && first.scheme === 'tcp+udp' ? 'both' : (first ? first.scheme : 'tcp'));
        return out;
      },
    };
  }

  // "Why was this blocked?": runs the current rules of a host against an IP / path / method / country.
  // withHost adds a hostname box (the host is looked up by name, as on the Dashboard).
  function requestTesterHtml(prefix, withHost) {
    return `<div class="form-row tester-row">
        ${withHost ? `<div class="form-group"><label>Host</label><input type="text" id="${prefix}-host" class="mono" placeholder="shop.example.com"></div>` : ''}
        <div class="form-group"><label>Client IP</label><input type="text" id="${prefix}-ip" class="mono" placeholder="203.0.113.7"></div>
        <div class="form-group"><label>Path</label><input type="text" id="${prefix}-path" class="mono" placeholder="/" value="/"></div>
        <div class="form-group"><label>Method</label><select id="${prefix}-method">${['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => opt(m, m, 'GET')).join('')}</select></div>
        <div class="form-group"><label>Country <span class="muted small">(blank = look it up)</span></label><input type="text" id="${prefix}-cc" class="mono" maxlength="2" placeholder="CA"></div>
        <div class="form-group ban-btn"><label>&nbsp;</label><button type="button" id="${prefix}-go" class="btn btn-secondary">Test</button></div>
      </div>
      <div id="${prefix}-out"></div>`;
  }
  // testerResultHtml shows a test-request result as the verdict and its decision steps.
  function testerResultHtml(r) {
    const icon = { pass: '&#10003;', block: '&#10007;', skip: '&ndash;', info: 'i', final: '&#8594;' };
    const vcls = /^(Blocked|Rejected|Backend unreachable)/.test(r.verdict) ? 'block' : (/^Shows|^No route|^Connection/.test(r.verdict) ? 'info' : 'pass');
    const what = `${r.method ? `${esc(r.method)} ` : ''}${esc(r.path)} from ${esc(r.ip)}${r.host_name ? ` on ${esc(r.host_name)}` : ''}${r.historical && r.status !== undefined ? ` (recorded status ${esc(String(r.status || 'none'))})` : ''}`;
    return `${r.drift ? '<div class="info-banner tester-drift"><strong>Configuration may have changed.</strong> No active rule blocks this request now; the configuration, GeoIP database or ban lists may have changed since it happened.</div>' : ''}
      <div class="tester-verdict tester-${vcls}"><strong>${esc(r.verdict)}</strong> <span class="muted small">for ${what}</span></div>
      <ol class="tester-steps">${(r.steps || []).map((st) => `<li class="tester-${esc(st.result)}"><span class="tester-icon">${icon[st.result] || ''}</span>
        <span class="tester-rule">${esc(st.rule)}</span><span class="tester-detail">${esc(st.detail)}</span>${st.section ? `<span class="muted small"> (${esc(st.section)})</span>` : ''}</li>`).join('')}</ol>
      ${r.note ? `<p class="muted small">${esc(r.note)}</p>` : ''}`;
  }
  // hostIdFn returns the host to test; when it is null the #prefix-host box names it instead.
  function bindRequestTester(root, prefix, hostIdFn) {
    const $ = (q) => root.querySelector(q);
    const go = $(`#${prefix}-go`);
    if (!go) return;
    const run = async () => {
      const out = $(`#${prefix}-out`);
      const body = { ip: $(`#${prefix}-ip`).value.trim(), path: $(`#${prefix}-path`).value.trim() || '/', method: $(`#${prefix}-method`).value, country: $(`#${prefix}-cc`).value.trim().toUpperCase() };
      let url;
      if (hostIdFn) {
        const id = hostIdFn();
        if (!id) { out.innerHTML = '<p class="form-error">Pick a host first.</p>'; return; }
        url = `/api/hosts/${id}/test-request`;
      } else {
        body.host = $(`#${prefix}-host`).value.trim();
        if (!body.host) { out.innerHTML = '<p class="form-error">Enter a hostname.</p>'; return; }
        url = '/api/test-request';
      }
      go.disabled = true;
      try {
        out.innerHTML = testerResultHtml(await API.post(url, body));
      } catch (e) { out.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
      go.disabled = false;
    };
    go.onclick = run;
    [`#${prefix}-host`, `#${prefix}-ip`, `#${prefix}-path`, `#${prefix}-cc`].forEach((q) => { const el = $(q); if (el) el.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); run(); } }); });
  }

  // Options for a host's custom certificate: the imported certificates, plus the host's
  // current files when they aren't one of them (set before imports existed).
  function customCertOptions(list, h) {
    const cur = h.tls_cert_file || '';
    const known = list.some((c) => c.cert_file === cur);
    return `<option value="">${list.length ? 'Pick an imported certificate...' : 'No imported certificates yet'}</option>${list.map((c) => `<option value="${c.id}" data-cert="${esc(c.cert_file)}" data-key="${esc(c.key_file)}" ${c.cert_file === cur ? 'selected' : ''}>${esc(c.name)} (${esc((c.names || []).slice(0, 3).join(', ') || c.subject)}, expires ${esc(String(c.not_after || '').slice(0, 10))})</option>`).join('')}${cur && !known ? `<option value="files" data-cert="${esc(cur)}" data-key="${esc(h.tls_key_file || '')}" selected>Files: ${esc(cur)}</option>` : ''}`;
  }

  async function openSiteModal(host, initialTab = 'general') {
    const isNew = !host;
    const [faProviders, groups, tags, fresh, wildcards, accessLists, secData, rlGlobal, rqGlobal] = await Promise.all([
      API.get('/api/forward-auth').catch(() => []),
      API.get('/api/basic-auth').catch(() => []),
      API.get('/api/security-tags').catch(() => []),
      host ? API.get(`/api/hosts/${host.id}`).catch(() => null) : Promise.resolve(null),
      API.get('/api/wildcards').catch(() => []),
      API.get('/api/access-lists').catch(() => []),
      API.get('/api/security').catch(() => ({ config: { portals: [], policies: [] } })),
      API.get('/api/ratelimit').catch(() => ({ zones: [] })),
      API.get('/api/requests/settings').catch(() => ({ settings: {} })),
    ]);
    const customCerts = await API.get('/api/custom-certs').catch(() => []);
    const secPolicies = ((secData && secData.config) || {}).policies || [];
    const editable = isNew ? canEditAnyHost() : Boolean(host.can_edit);
    // A tag permission can limit editing to some sections of the host (empty means all).
    const editSections = (!isNew && fresh && Array.isArray(fresh.edit_sections)) ? fresh.edit_sections : [];
    const secEdit = (sec) => editable && (editSections.length === 0 || editSections.includes(sec));
    const h = fresh ? { ...host, ...fresh } : (host ? { ...host } : {
      name: '', hostnames: '', type: 'reverse_proxy', enabled: true, port_80: true, port_443: true, custom_ports: '',
      dest_scheme: 'http', dest_host: '', dest_port: '', strip_prefix: '', prepend_prefix: '', websocket: false,
      proxy_headers: { ...DEFAULT_PROXY_HEADERS }, root_dir: '', browse_enabled: false, custom_config: '', tls_mode: 'global',
      tls_protocols: '', tls_on_demand: '', force_https: true, hsts_enabled: false, forward_auth_id: null, auth_bypass_paths: '',
      basic_auth_group_id: null, lan_only: false, ip_match_type: '', ip_match_not: false, ip_match_values: '',
      geoip_mode: '', geoip_countries: '', color: '', notes: '', security_tag: '', l4_protocol: 'tcp', l4_matcher: 'any',
    });
    const hlb = h.load_balance || {};
    const authMode = h.forward_auth_id ? 'forward' : (h.security_policy_id ? 'security' : (h.basic_auth_group_id ? 'basic' : 'none'));
    const hrl = h.rate_limit || { mode: '', zones: [] };
    const hrq = h.request_log || { mode: '', categories: [] };
    const rlZonesText = (rlGlobal.zones || []).map((z) => `${z.name}: ${z.events}/${durStr(z.window_sec)}`).join(', ') || 'none set';
    const [gsThreat, gsAll, geoDB, gsHealth] = await Promise.all([
      API.get('/api/threat/settings').catch(() => ({})),
      API.get('/api/settings').catch(() => ({})),
      API.get('/api/geoip/status').catch(() => (state.caps.geoip_db || { exists: false })),
      API.get('/api/health/settings').catch(() => ({})),
    ]);
    state.globalGeo = { mode: (gsAll && gsAll.geoip_mode) || '', countries: (gsAll && gsAll.geoip_countries) || '' };
    const gsFail2BanFile = (gsAll && gsAll.fail2ban_file) || '';
    const ht = h.threat || {};
    const crowdOk = (x) => x.crowdsec_enabled || (x.type === 'l4' ? state.caps.crowdsec_l4 : state.caps.crowdsec) || state.caps.crowdsec || state.caps.crowdsec_l4;
    const l4Allowed = state.caps.l4 || h.type === 'l4';

    const html = `
      ${!editable ? '<div class="readonly-banner">You have view access to this host. Changes cannot be saved.</div>' : ''}
      <div class="tabs" id="site-modal-tabs">
        <button type="button" class="tab-btn" data-tab="general">General</button>
        <button type="button" class="tab-btn ${isNew ? 'tab-locked' : ''}" data-tab="routes" ${isNew ? 'aria-disabled="true" title="Create the host first, then you can add routes"' : ''}>Routes</button>
        <button type="button" class="tab-btn http-only" data-tab="tls">Certificates &amp; TLS</button>
        <button type="button" class="tab-btn" data-tab="access">Access Control</button>
        <button type="button" class="tab-btn" data-tab="threats">Threat Blocking</button>
        <button type="button" class="tab-btn" data-tab="health">Monitoring</button>
        <button type="button" class="tab-btn" data-tab="org">Notes &amp; Tags</button>
        <button type="button" class="tab-btn ${isNew ? 'tab-locked' : ''}" data-tab="advanced" ${isNew ? 'aria-disabled="true" title="Create the host first, then you can add custom code"' : ''}>Advanced (Code)</button>
      </div>
      ${isNew ? '<p class="muted small new-host-hint" id="h-locked-hint">Routes and Advanced (Code) open once the host is created: fill in General, then click Create host.</p>' : ''}

      <form id="site-form" autocomplete="off">
        <fieldset ${editable ? '' : 'disabled'} class="plain-fieldset">
        <!-- GENERAL -->
        <div class="tab-pane" data-pane="general">
          <fieldset class="fieldset">
            <legend>General</legend>
            <div class="form-row">
              <div class="form-group"><label>Display name</label>
                <input type="text" id="h-name" value="${esc(h.name)}" required placeholder="My App"></div>
              <div class="form-group"><label>Host type</label>
                <select id="h-type" ${h.type === 'status' || h.type === 'portal' ? 'disabled' : ''}>
                  ${h.type === 'status' || h.type === 'portal' ? opt(h.type, TYPE_LABELS[h.type], h.type) : ''}
                  ${opt('reverse_proxy', TYPE_LABELS.reverse_proxy, h.type)}
                  ${opt('static', TYPE_LABELS.static, h.type)}
                  ${opt('custom', TYPE_LABELS.custom, h.type)}
                  ${l4Allowed ? opt('l4', TYPE_LABELS.l4, h.type) : `<option value="l4" disabled ${needsAttr('l4', false)}>Layer 4 (needs ${esc(pluginShort('l4'))})</option>`}
                </select></div>
            </div>
            <label class="toggle-label block"><input type="checkbox" id="h-enabled" ${checked(h.enabled)}> Enabled <span class="muted small">(disabled hosts stay saved but are left out of the Caddyfile)</span></label>
            <div class="form-group http-only"><label>Hostnames (one per line)</label>
              <textarea id="h-hostnames" rows="2" class="lines-input" placeholder="app.example.com&#10;www.example.com">${esc(toLines(h.hostnames))}</textarea></div>
            <div class="l4-only">
              ${!state.caps.l4 ? pluginMissingBanner('l4', 'Layer 4 hosts are left out of the Caddyfile until Caddy is built with it.') : ''}
              <div class="form-row">
                <div class="form-group"><label>Match protocol</label>
                  <select id="h-l4-matcher">${l4Matchers().map((m) => opt(m, L4_MATCHER_LABELS[m] || m, h.l4_matcher || 'any')).join('')}</select></div>
                <div class="form-group"><label>Transport <span class="muted small">(all ports and upstreams)</span></label>
                  <select id="h-l4-transport">${[['tcp', 'TCP'], ['udp', 'UDP'], ['both', 'TCP + UDP']].map(([val, lab]) => opt(val, lab, ({ 'tcp+udp': 'both' }[h.l4_protocol] || h.l4_protocol || 'tcp'))).join('')}</select></div>
              </div>
              <p class="muted small">Connections on the listening ports are matched by protocol before they are proxied. Every listening port and upstream of an L4 host uses the transport above (TCP + UDP listens on both and dials upstreams over TCP). Several L4 hosts can share a port (for example SNI routing on 443); they are tried in list order.</p>
            </div>
          </fieldset>

          <fieldset class="fieldset">
            <legend>Listeners</legend>
            <div class="ep-head"><p class="muted small" id="h-listen-help"></p>
              <button type="button" class="btn btn-secondary btn-sm btn-icon" id="h-listen-add" title="Add a listening port">+ Add</button></div>
            <table class="ep-table" id="h-listeners"><thead><tr><th class="ep-on" title="Enabled">On</th><th class="ep-scheme" id="h-listen-scheme-head">Scheme</th><th class="ep-port">Port</th><th class="ep-notecol">Note</th><th class="ep-x"></th></tr></thead><tbody></tbody></table>
          </fieldset>

          <fieldset class="fieldset type-section" data-type="reverse_proxy l4">
            <legend>Load balancer</legend>
            <div class="type-section" data-type="reverse_proxy">${lbFieldsHtml('h', hlb)}</div>
            <div class="ep-head"><h4>Upstreams</h4>
              <button type="button" class="btn btn-secondary btn-sm btn-icon" id="h-up-add" title="Add an upstream">+ Add</button></div>
            <table class="ep-table" id="h-upstreams"><thead><tr><th class="ep-on" title="Enabled">On</th><th class="ep-scheme" id="h-up-scheme-head">Scheme</th><th>Host name or IP</th><th class="ep-port">Port</th><th class="ep-notecol">Note</th><th class="ep-x"></th></tr></thead><tbody></tbody></table>
            <div class="btn-row upstream-test"><button type="button" id="h-test-upstream" class="btn btn-secondary btn-sm" title="Connects to the enabled upstreams as entered (no need to save first)">Test upstreams</button><span id="h-test-upstream-out" class="small"></span></div>
            <p class="muted small l4-only">Leave the upstreams empty if this host only uses its routes.</p>
          </fieldset>

          <fieldset class="fieldset type-section" data-type="reverse_proxy">
            <legend>Path handling</legend>
            <div class="form-row">
              <div class="form-group"><label>Strip path prefix (optional)</label>
                <input type="text" id="h-strip-prefix" value="${esc(h.strip_prefix)}" placeholder="/app"></div>
              <div class="form-group"><label>Prepend path prefix (optional)</label>
                <input type="text" id="h-prepend-prefix" value="${esc(h.prepend_prefix)}" placeholder="/v1"></div>
            </div>
          </fieldset>
          <div class="type-section" data-type="reverse_proxy">${proxyHeadersHtml('h', h.proxy_headers, { websocket: h.websocket })}</div>

          <fieldset class="fieldset type-section" data-type="static">
            <legend>Static files</legend>
            <div class="form-row">
              <div class="form-group"><label>Root directory</label>
                <input type="text" id="h-root-dir" value="${esc(h.root_dir)}" placeholder="/var/www/html"></div>
              <div class="form-group"><label>&nbsp;</label>
                <label class="toggle-label"><input type="checkbox" id="h-browse" ${checked(h.browse_enabled)}> Enable directory browsing</label></div>
            </div>
          </fieldset>

          <fieldset class="fieldset type-section" data-type="custom">
            <legend>Custom directives</legend>
            <div class="form-group"><label>Directives inside the site block</label>
              <textarea id="h-custom-config" class="code-input" rows="8" placeholder="respond &quot;Hello&quot; 200" ${isAdmin() ? '' : 'disabled'}>${esc(h.type === 'custom' ? h.custom_config : '')}</textarea>
              ${isAdmin() ? '' : '<p class="muted small">Only admins can change custom code.</p>'}</div>
          </fieldset>

          <fieldset class="fieldset type-section" data-type="status">
            <legend>Status Page</legend>
            <p class="muted small">This host publishes the public status page (Monitoring &amp; Alerts &rarr; Status Page). Set its hostnames and listeners here; access control, threat blocking and monitoring work like on any host. Disabling this host disables the status page, and the other way round.</p>
          </fieldset>

          <fieldset class="fieldset type-section" data-type="l4">
            <legend>L4 matching and upstream options</legend>
            ${l4MatcherHtml('h', h, { noSelect: true })}
          </fieldset>
        </div>

        <!-- ROUTES -->
        <div class="tab-pane" data-pane="routes">
          <div class="pane-head">
            <p class="muted">Routes are evaluated top to bottom, before the host's default upstream.</p>
            ${secEdit('routes') && !isNew ? '<button type="button" id="btn-add-route" class="btn btn-primary btn-sm">+ Add route</button>' : ''}
          </div>
          <input type="hidden" id="h-routes-state" value="">
          <div id="routes-wrap"><p class="muted">Loading routes...</p></div>
        </div>

        <!-- TLS -->
        <div class="tab-pane" data-pane="tls">
          <fieldset class="fieldset">
          <legend>Certificate</legend>
          <div id="h-wildcard-note"></div>
          <div class="form-row">
            <div class="form-group"><label>Certificate source</label>
              <select id="h-tls-mode">
                ${opt('global', 'Automatic (global ACME / DNS-01 settings)', h.tls_mode || 'global')}
                ${opt('internal', 'Internal CA (self-signed)', h.tls_mode)}
                ${opt('custom', 'Custom certificate files', h.tls_mode)}
                ${opt('off', 'Off (HTTP only, no certificate)', h.tls_mode)}
              </select></div>
            <div class="form-group tls-on"><label>Allowed TLS versions</label>
              <select id="h-tls-protocols">
                ${opt('', 'Inherit global (ACME & DNS-01 page)', h.tls_protocols)}
                ${opt('default', 'Caddy default (TLS 1.2 and 1.3)', h.tls_protocols)}
                ${opt('tls1.2-tls1.3', 'TLS 1.2 and 1.3 (explicit)', h.tls_protocols)}
                ${opt('tls1.3', 'TLS 1.3 only', h.tls_protocols)}
                ${opt('tls1.2', 'TLS 1.2 only', h.tls_protocols)}
              </select></div>
            <div class="form-group tls-ondemand"><label for="h-tls-ondemand">On-Demand Issuance${infoHtml('Obtain the certificate during the first TLS handshake instead of at startup. Inherit follows the ACME & DNS-01 page, which also sets the rate limit. Not used with custom certificate files.')}</label>
              <select id="h-tls-ondemand">
                ${opt('', 'Inherit global', h.tls_on_demand || '')}
                ${opt('on', 'Enabled', h.tls_on_demand || '')}
                ${opt('off', 'Disabled', h.tls_on_demand || '')}
              </select></div>
          </div>
          <div class="form-group tls-custom"><label for="h-tls-custom">Custom certificate</label>
            <select id="h-tls-custom">${customCertOptions(customCerts, h)}</select>
            <input type="hidden" id="h-tls-cert" value="${esc(h.tls_cert_file || '')}"><input type="hidden" id="h-tls-key" value="${esc(h.tls_key_file || '')}">
            <p class="muted small">Import certificates in <a href="#/certs/certs">Certificates &amp; TLS &rarr; Certificates</a>. CMDdy warns before the chosen certificate expires.</p></div>
          </fieldset>
          <fieldset class="fieldset">
          <legend>HTTPS redirect and HSTS</legend>
          <div class="tls-on">
            ${(state.lastStatus || {}).global_force_https
    ? '<label class="toggle-label block is-disabled" title="Settings → HTTPS &amp; unknown hosts forces the upgrade for every host"><input type="checkbox" id="h-force-https" checked disabled data-nodirty> Force HTTPS: redirect HTTP to HTTPS <span class="badge badge-accent" id="h-force-https-global">Forced globally</span></label>'
    : `<label class="toggle-label block"><input type="checkbox" id="h-force-https" ${checked(h.force_https)}> Force HTTPS: redirect HTTP to HTTPS</label>`}
            <p class="muted small indent">Port ${mainPorts().http} redirects to ${mainPorts().https}. On a custom port, plain-HTTP requests are redirected to HTTPS on the same port.</p>
            <label class="toggle-label block"><input type="checkbox" id="h-hsts" ${checked(h.hsts_enabled)}> Send HSTS header for this host only (no includeSubDomains)</label>
            <p class="muted small indent">Browsers will refuse plain HTTP for this hostname for one year. Only enable once HTTPS works.</p>
          </div>
          <p class="muted small tls-off-note">TLS is off, so HTTPS redirect and HSTS are not available.</p>
          </fieldset>
        </div>

        <!-- ACCESS -->
        <div class="tab-pane" data-pane="access">
          <fieldset class="fieldset http-only">
            <legend>IP access list</legend>
            <div class="form-row">
              <div class="form-group"><label>Reusable allow / deny list</label>
                <select id="h-acl">${opt('', 'None', '')}${(accessLists || []).map((a) => opt(a.id, `${a.name} (${a.rules.length} rule${a.rules.length === 1 ? '' : 's'}, otherwise ${a.default_action})`, h.access_list_id)).join('')}</select>
                <p class="muted small">Ordered allow / deny rules with IPs, list files, the LAN and hostnames. Manage lists under <a href="#/access/ip">Access Control &rarr; IP access lists</a>. Checked after the options below.</p></div>
              ${!isNew ? `<div class="form-group"><label>&nbsp;</label><button type="button" class="btn btn-secondary btn-sm" id="h-acl-convert" title="Turns this host's LAN-only and IP matcher settings into a reusable access list and links it">Convert the rules below into an access list</button></div>` : ''}
            </div>
          </fieldset>
          <fieldset class="fieldset">
            <legend>Client IP restrictions</legend>
            <label class="toggle-label block"><input type="checkbox" id="h-lan-only" ${checked(h.lan_only)}> Only allow connections from LAN / private IP addresses</label>
            <div class="form-row">
              <div class="form-group"><label>IP matcher</label>
                <select id="h-ip-type">
                  ${opt('', 'None', h.ip_match_type)}
                  ${opt('remote_ip', 'remote_ip (IPs / CIDRs)', h.ip_match_type)}
                  ${opt('remote_ip_list', 'remote_ip_list (list file in data dir)', h.ip_match_type)}
                </select></div>
              <div class="form-group ip-on"><label>Mode</label>
                <select id="h-ip-not">
                  ${opt('0', 'Allow only these addresses', h.ip_match_not ? '1' : '0')}
                  ${opt('1', 'NOT: block these addresses', h.ip_match_not ? '1' : '0')}
                </select></div>
            </div>
            <div class="form-group ip-on">
              <label id="h-ip-values-label">Addresses</label>
              <textarea id="h-ip-values" class="code-input lines-input" rows="3">${esc(toLines(h.ip_match_values, true))}</textarea>
            </div>
          </fieldset>

          <fieldset class="fieldset http-only">
            <legend>Authentication</legend>
            <div class="radio-row">
              <label class="toggle-label"><input type="radio" name="h-auth" value="none" ${checked(authMode === 'none')}> None</label>
              <label class="toggle-label"><input type="radio" name="h-auth" value="forward" ${checked(authMode === 'forward')}> Forward auth</label>
              <label class="toggle-label"><input type="radio" name="h-auth" value="basic" ${checked(authMode === 'basic')}> Basic auth group</label>
              <label class="toggle-label" ${needsAttr('security', state.caps.security)}><input type="radio" name="h-auth" value="security" ${checked(authMode === 'security')} ${state.caps.security || authMode === 'security' ? '' : 'disabled'}> caddy-security policy ${state.caps.security ? '' : needsBadge('security', false)}</label>
            </div>
            <div class="auth-security">
              <div class="form-row">
                <div class="form-group"><label>Authorization policy</label>
                  <select id="h-secpol">${opt('', 'Select a policy...', '')}${secPolicies.map((p) => opt(p.id, p.name, h.security_policy_id)).join('')}</select></div>
              </div>
              ${secPolicies.length === 0 ? '<p class="muted small">No policies yet. Add a portal and a policy under <a href="#/access/security">Access Control &rarr; caddy-security</a>.</p>' : ''}
            </div>
            <div class="auth-forward">
              <div class="form-row">
                <div class="form-group"><label>Forward auth provider</label>
                  <select id="h-fa">${opt('', 'Select a provider...', '')}${faProviders.map((p) => opt(p.id, `${p.name} (${p.url})`, h.forward_auth_id)).join('')}</select></div>
              </div>
              ${faProviders.length === 0 ? '<p class="muted small">No providers yet. Add one under <a href="#/access">Access Control</a>.</p>' : ''}
            </div>
            <div class="auth-basic">
              <div class="form-row">
                <div class="form-group"><label>Basic auth group (reusable snippet)</label>
                  <select id="h-ba">${opt('', 'Select a group...', '')}${groups.map((g) => opt(g.id, `${g.name} (${g.source_type === 'file' ? g.file_name : (g.users || []).length + ' users'})`, h.basic_auth_group_id)).join('')}</select></div>
              </div>
              ${groups.length === 0 ? '<p class="muted small">No groups yet. Create one under <a href="#/access">Access Control</a>.</p>' : ''}
            </div>
          </fieldset>

          <fieldset class="fieldset http-only" ${needsAttr('ratelimit', state.caps.ratelimit)}>
            <legend>Rate limits ${state.caps.ratelimit ? '' : needsBadge('ratelimit', false)}</legend>
            <fieldset class="plain-fieldset" ${pluginGate('ratelimit', ['global', 'custom', 'both'].includes(hrl.mode))}>
            <div class="form-group"><label>Limits for this host</label>
              <select id="h-rl-mode">
                ${opt('', `Global default (${rlGlobal.apply_to_all ? 'global limits' : 'none'})`, hrl.mode)}
                ${opt('off', 'Off', hrl.mode)}
                ${opt('global', 'Global limits', hrl.mode)}
                ${opt('custom', 'This host\'s own limits only', hrl.mode)}
                ${opt('both', 'Global limits plus this host\'s own', hrl.mode)}
              </select>
              <p class="muted small">Global limits: ${esc(rlZonesText)} (<a href="#/access/ratelimit">change</a>).</p></div>
            <div class="h-rl-custom">${zonesEditorHtml('h-rl-zones', hrl.zones || [], false)}</div>
            </fieldset>
          </fieldset>

        </div>


        <!-- THREAT BLOCKING -->
        <div class="tab-pane" data-pane="threats">
          <fieldset class="fieldset">
            <legend>Threat blocking</legend>
            <div class="http-only">
              <label class="toggle-label block" ${needsAttr('fail2ban', state.caps.fail2ban)}>
                <input type="checkbox" id="h-fail2ban" ${checked(h.fail2ban_enabled)} ${state.caps.fail2ban || h.fail2ban_enabled ? '' : 'disabled'}> fail2ban: ban IPs that keep failing on this host${needsInline('fail2ban')}</label>
              <div class="f2b-on indent-block">
                <p class="muted small">Uses the rules on the Threat Blocking fail2ban tab: ${esc(gsThreat.policy ? `${gsThreat.policy.max_retry} failures in ${durText(gsThreat.policy.find_time)} bans for ${gsThreat.policy.ban_time ? durText(gsThreat.policy.ban_time) : 'ever'}` : '')}${gsThreat.engine_enabled === false ? ' (the ban engine is turned off on the fail2ban tab)' : ''}.</p>
                <label class="toggle-label block"><input type="checkbox" id="h-thr-override" ${checked(ht.override_policy)}> Use different rules for this host <span class="src-chip" id="h-thr-src"></span></label>
                <div class="thr-override">${policyFieldsHtml('hp', ht.override_policy ? ht.policy : gsThreat.policy)}</div>
                <div class="form-row">
                  <div class="form-group"><label>Never ban these IPs on this host (one per line)</label>
                    <textarea id="h-thr-ignore" rows="2" class="lines-input code-input" placeholder="198.51.100.4&#10;10.0.0.0/8">${esc(ht.ignore_ips || '')}</textarea>
                    <p class="muted small">Added to the global whitelist${gsThreat.ignore_lan ? ', which already covers LAN addresses' : ''}.</p></div>
                  <div class="form-group"><label>External fail2ban ban file <span class="muted small">(optional)</span></label>
                    <input type="text" id="h-fail2ban-file" value="${esc(h.fail2ban_file || '')}" placeholder="${esc(gsFail2BanFile || 'none')}" data-global="${esc(gsFail2BanFile || 'none')}">
                    <p class="muted small">Also drop IPs listed by a separate fail2ban server (blank = the default from the Threat Blocking fail2ban tab).</p></div>
                </div>
              </div>
            </div>
            <label class="toggle-label block" ${crowdOk(h) ? '' : needsAttr(h.type === 'l4' ? 'crowdsec_l4' : 'crowdsec', false)}>
              <input type="checkbox" id="h-crowdsec" ${checked(h.crowdsec_enabled)} ${crowdOk(h) ? '' : 'disabled'}> CrowdSec: block clients with a CrowdSec ban decision${needsInline('crowdsec')}</label>
            <div class="cs-on indent-block">
              <div class="form-group"><label>Never block these IPs with CrowdSec on this host (one per line)</label>
                <textarea id="h-cs-ignore" rows="2" class="lines-input code-input" placeholder="198.51.100.4">${esc(ht.crowdsec_ignore_ips || '')}</textarea>
                <p class="muted small">Added to the CrowdSec whitelist on the Threat Blocking CrowdSec tab.</p></div>
              <p class="muted small crowd-note">CrowdSec needs the Local API URL and bouncer API key on the Threat Blocking CrowdSec tab. Manage decisions on the <a href="#/threats">Threat Blocking</a> page.</p>
            </div>
            ${!isNew ? `<div class="http-only f2b-on host-bans">
              <h4 class="sub-head">Bans on this host</h4>
              ${editable ? banFormHtml('hb', [], h.id) : ''}
              <div id="h-bans"><p class="muted small">Loading...</p></div>
            </div>` : ''}
          </fieldset>

          <fieldset class="fieldset http-only" ${needsAttr('geoip', state.caps.geoip)}>
            <legend>GeoIP country filter ${state.caps.geoip ? '' : needsBadge('geoip', false)}</legend>
            ${state.caps.geoip && !geoDB.exists ? `<div class="pending-banner"><span>The country database is missing (<span class="mono">${esc(geoDB.path || '')}</span>). Download it in <a href="#/threats/geoip">Threat Blocking → GeoIP</a> before applying a country filter.</span></div>` : ''}
            <fieldset class="plain-fieldset" ${state.caps.geoip ? '' : 'disabled'}>
              <div class="form-row">
                <div class="form-group"><label>Mode</label>
                  <select id="h-geoip-mode">
                    ${geoModeOpts(h.geoip_mode)}
                  </select></div>
                <div class="form-group"><label>Countries</label>
                  ${countryPickerHtml('h-geoip-countries', h.geoip_countries)}</div>
              </div>
              <p class="muted small">LAN and private addresses are always let through by the country filter. Use the client IP restrictions on the Access Control tab to block them.</p>
            </fieldset>
          </fieldset>
          ${wafFieldsetHtml('h', h.waf, wafGlobalLabel())}
        </div>

        <!-- HEALTH -->
        <div class="tab-pane" data-pane="health">${healthTabHtml(h, gsHealth)}${h.type === 'l4' ? '' : maintenanceHtml(h)}${statusPageHostHtml(h)}
          <fieldset class="fieldset http-only">
            <legend>Request history</legend>
            <div class="form-group"><label>Record requests to this host</label>
              <select id="h-rq-mode">
                ${opt('', `Global setting (${rqGlobal.settings && rqGlobal.settings.enabled === false ? 'off' : 'on'})`, hrq.mode)}
                ${opt('off', 'Off: never record this host', hrq.mode)}
                ${opt('custom', 'Only these outcomes', hrq.mode)}
              </select></div>
            <div class="h-rq-custom">${reqCatChecks('hrq', hrq.mode === 'custom' ? hrq.categories : (rqGlobal.settings || {}).categories)}</div>
            ${!isNew ? `<p class="muted small"><a href="#/requests/${h.id}">See this host's requests</a></p>` : ''}
          </fieldset>
        </div>

        <!-- ORGANIZE -->
        <div class="tab-pane" data-pane="org">
          <fieldset class="fieldset"><legend>Colour</legend>
          <div class="form-group">
            <div class="color-row">
              <button type="button" class="swatch swatch-none ${h.color ? '' : 'selected'}" data-color="" title="No colour">&#8856;</button>
              ${COLOR_PRESETS.map((c) => `<button type="button" class="swatch ${h.color === c ? 'selected' : ''}" data-color="${c}" style="background:${c}" title="${c}"></button>`).join('')}
              <input type="color" id="h-color-picker" value="${esc(h.color || '#3b82f6')}" title="Custom colour">
              <input type="hidden" id="h-color" value="${esc(h.color || '')}">
            </div>
            <p class="muted small">Marks the host's card on the Sites &amp; Routes page.</p></div>
          </fieldset>
          <fieldset class="fieldset"><legend>Notes</legend>
          <div class="form-group"><label>Notes <span class="muted small">(also written as a comment in the generated Caddyfile)</span></label>
            <textarea id="h-notes" rows="4" placeholder="Who owns this, what it is for...">${esc(h.notes)}</textarea></div>
          </fieldset>
          <fieldset class="fieldset"><legend>Security tags</legend>
          <div class="form-group"><label>Security tags, one per line <span class="muted small">(non-admin users get view/edit access when any of the host's tags is granted to them)</span></label>
            <textarea id="h-tag" rows="2" class="lines-input" placeholder="media&#10;internal">${esc(tagsOf(h.security_tag).join('\n'))}</textarea>
            ${(tags || []).length ? `<div class="tag-suggest"><span class="muted small">Existing tags:</span> ${(tags || []).map((t) => `<button type="button" class="chip chip-btn tag-add" data-tag="${esc(t)}">+ ${esc(t)}</button>`).join('')}</div>` : ''}</div>
          </fieldset>
          <fieldset class="fieldset"><legend>Statistics API</legend>
          <div class="form-group"><label>Statistics API <span class="muted small">(what this host shares through the read-only statistics address in Settings → Statistics API)</span></label>
            <select id="h-sapi-mode">
              <option value="" ${(h.stats_api || {}).mode ? '' : 'selected'}>Follow the global setting</option>
              <option value="custom" ${(h.stats_api || {}).mode === 'custom' ? 'selected' : ''}>Share only the groups ticked below</option>
              <option value="off" ${(h.stats_api || {}).mode === 'off' ? 'selected' : ''}>Leave this host out</option>
            </select>
            <div id="h-sapi-types" class="${(h.stats_api || {}).mode === 'custom' ? '' : 'hidden'}">
              ${['traffic', 'performance', 'health', 'requests', 'threats'].map((t) => `<label class="toggle-label block"><input type="checkbox" class="h-sapi-t" value="${t}" ${((h.stats_api || {}).types || []).includes(t) ? 'checked' : ''}> ${esc(statsTypeLabel(t))}</label>`).join('')}
            </div></div>
          </fieldset>
          ${(h.import_notes || '').trim() ? `<fieldset class="fieldset" id="h-import-box"><legend>Record Import Information</legend>
          <p class="muted small">What the import could not convert. Not written to the Caddyfile; clear it once dealt with.</p>
          <div class="form-group"><textarea id="h-import-notes" rows="6" class="code-input">${esc(h.import_notes)}</textarea></div>
          </fieldset>` : ''}
        </div>

        <!-- ADVANCED -->
        <div class="tab-pane" data-pane="advanced">
          <div class="pane-head">
            <p class="muted">Generated Caddyfile for this host. ${editable ? 'Click a gap to inject your own directives at that line.' : ''}</p>
            <div class="btn-row">
              <button type="button" id="btn-copy-preview" class="btn btn-secondary btn-sm">Copy</button>
              <button type="button" id="btn-export-preview" class="btn btn-secondary btn-sm">Download</button>
            </div>
          </div>
          <div id="advanced-lines-wrap"><p class="muted">Loading...</p></div>
        </div>
        </fieldset>

        <div class="modal-footer">
          <span class="muted small" id="h-save-note">${isNew ? '' : 'Saved changes are marked Pending until you apply them.'}</span>
          <button type="button" class="btn btn-secondary" id="h-cancel">${editable ? 'Cancel' : 'Close'}</button>
          ${editable ? `<button type="submit" class="btn btn-primary">${isNew ? 'Create host' : 'Save host'}</button>` : ''}
        </div>
      </form>`;

    const ov = openOverlay(isNew ? 'Add host' : `${editable ? 'Edit' : 'View'} host: ${esc(h.name)}`, html, { xl: true, sticky: true });
    const $ = ov.$;

    const tabs = ov.$$('.tab-btn');
    const activate = (tab) => {
      tabs.forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
      ov.$$('.tab-pane').forEach((p) => p.classList.toggle('active', p.dataset.pane === tab));
      if (tab === 'routes' && !isNew) loadHostRoutes(h, ov, secEdit('routes'), faProviders);
      if (tab === 'advanced' && !isNew) {
        // Custom code is placed by line number in the generated config: save other edits first.
        const unsaved = ov.isDirty();
        loadHostLines(h.id, secEdit('general') && !unsaved, unsaved);
      }
    };
    tabs.forEach((b) => {
      b.onclick = () => {
        if (b.classList.contains('tab-locked')) {
          const hint = $('#h-locked-hint');
          if (hint) { hint.classList.remove('flash-hint'); void hint.offsetWidth; hint.classList.add('flash-hint'); }
          Toast.show(`${b.textContent.trim()} opens after the host is created. Click Create host first.`, 'info');
          return;
        }
        if (!b.disabled) activate(b.dataset.tab);
      };
    });
    if (editable && editSections.length) {
      const names = { general: 'General', routes: 'Routes', tls: 'Certificates & TLS', l4: 'L4 matching', access: 'Access Control and Threat Blocking', health: 'Monitoring', org: 'Notes & Tags' };
      // The Threat Blocking tab is part of the access section of the permissions.
      const paneSec = (k) => ({ advanced: 'general', threats: 'access' }[k] || k);
      ov.$$('.tab-pane').forEach((pane) => {
        const sec = paneSec(pane.dataset.pane);
        if (secEdit(sec)) return;
        pane.querySelectorAll('input, select, textarea, button').forEach((el) => { el.disabled = true; });
        pane.insertAdjacentHTML('afterbegin', `<div class="readonly-banner">View only: you can edit ${editSections.map((x) => esc(names[x] || x)).join(', ')} on this host.</div>`);
      });
      tabs.forEach((b) => {
        const sec = paneSec(b.dataset.tab);
        if (!secEdit(sec)) b.insertAdjacentHTML('beforeend', ' <span class="tab-lock" title="View only">&#128274;</span>');
      });
    }

    const ep = bindEndpointTables(ov, h, isNew);
    const syncType = () => {
      const t = $('#h-type').value;
      const isL4 = t === 'l4';
      ov.$$('.type-section').forEach((s) => s.classList.toggle('hidden', !s.dataset.type.split(' ').includes(t)));
      ov.$$('.http-only').forEach((el) => el.classList.toggle('hidden', isL4));
      ov.$$('.l4-only').forEach((el) => el.classList.toggle('hidden', !isL4));
      ep.retype(isL4);
      syncLB();
      const active = ov.el.querySelector('.tab-btn.active');
      if (active && active.classList.contains('hidden')) activate('general');
    };
    $('#h-type').onchange = syncType;
    const syncLB = bindLB(ov.el, 'h');

    const syncTLS = () => {
      const m = $('#h-tls-mode').value;
      ov.$$('.tls-custom').forEach((el) => el.classList.toggle('hidden', m !== 'custom'));
      ov.$$('.tls-on').forEach((el) => el.classList.toggle('hidden', m === 'off'));
      ov.$$('.tls-ondemand').forEach((el) => el.classList.toggle('hidden', m === 'off' || m === 'custom'));
      ov.$$('.tls-off-note').forEach((el) => el.classList.toggle('hidden', m !== 'off'));
    };
    $('#h-tls-mode').onchange = syncTLS;
    $('#h-tls-custom').onchange = () => {
      const o = $('#h-tls-custom').selectedOptions[0];
      $('#h-tls-cert').value = (o && o.dataset.cert) || '';
      $('#h-tls-key').value = (o && o.dataset.key) || '';
    };

    const syncIP = () => {
      const t = $('#h-ip-type').value;
      ov.$$('.ip-on').forEach((el) => el.classList.toggle('hidden', !t));
      $('#h-ip-values-label').textContent = t === 'remote_ip_list'
        ? 'List file path(s), one per line (relative paths are in the data directory; one IP/CIDR per line inside the file)'
        : 'IP addresses or CIDR ranges (one per line)';
      $('#h-ip-values').placeholder = t === 'remote_ip_list' ? 'allowed-ips.txt' : '192.168.1.0/24\n203.0.113.7';
    };
    $('#h-ip-type').onchange = syncIP;

    const syncAuth = () => {
      const mode = (ov.el.querySelector('input[name="h-auth"]:checked') || {}).value || 'none';
      $('.auth-forward').classList.toggle('hidden', mode !== 'forward');
      $('.auth-basic').classList.toggle('hidden', mode !== 'basic');
      $('.auth-security').classList.toggle('hidden', mode !== 'security');
    };
    ov.$$('input[name="h-auth"]').forEach((r) => { r.onchange = syncAuth; });
    const syncRL = () => $('.h-rl-custom').classList.toggle('hidden', !['custom', 'both'].includes($('#h-rl-mode').value));
    $('#h-rl-mode').onchange = syncRL;
    bindWAF(ov.el, 'h');
    syncRL();
    const syncRQ = () => $('.h-rq-custom').classList.toggle('hidden', $('#h-rq-mode').value !== 'custom');
    $('#h-rq-mode').onchange = syncRQ;
    syncRQ();
    bindZonesEditor(ov.el, 'h-rl-zones', false);
    if ($('#h-acl-convert')) {
      $('#h-acl-convert').onclick = async () => {
        if (!await confirmAction('Create an access list from this host\'s saved LAN-only and IP matcher settings and link it? The inline settings are cleared (save your other edits first).')) return;
        try {
          const a = await API.post(`/api/hosts/${h.id}/access-list`, {});
          Toast.show(`Access list "${a.name}" created and linked`, 'success');
          ov.close();
          openSiteModal(h, 'access');
          refreshTopbarStatus();
        } catch (err) { Toast.show(err.message, 'error', 7000); }
      };
    }

    ov.$$('.swatch').forEach((sw) => {
      sw.onclick = () => {
        ov.$$('.swatch').forEach((s) => s.classList.remove('selected'));
        sw.classList.add('selected');
        $('#h-color').value = sw.dataset.color;
        if (sw.dataset.color) $('#h-color-picker').value = sw.dataset.color;
      };
    });
    $('#h-color-picker').oninput = (e) => {
      ov.$$('.swatch').forEach((s) => s.classList.remove('selected'));
      $('#h-color').value = e.target.value;
    };

    bindProxyHeaders(ov.el, 'h');
    bindL4Matcher(ov.el, 'h');
    bindCountryPicker(ov.el, 'h-geoip-countries');
    const c0 = (id) => Boolean($(id) && $(id).checked);
    const syncF2B = () => {
      ov.$$('.f2b-on').forEach((el) => el.classList.toggle('hidden', !c0('#h-fail2ban')));
      ov.$$('.cs-on').forEach((el) => el.classList.toggle('hidden', !c0('#h-crowdsec')));
      ov.$$('.thr-override').forEach((el) => el.classList.toggle('hidden', !c0('#h-thr-override')));
    };
    ['#h-fail2ban', '#h-crowdsec', '#h-thr-override'].forEach((id) => { if ($(id)) $(id).addEventListener('change', syncF2B); });
    const syncHealth = () => syncHealthFields(ov.el, 'hh', healthKind($('#h-type').value, $('#h-l4-transport') ? $('#h-l4-transport').value : h.l4_protocol), gsHealth);
    $('#hh-mode').addEventListener('change', syncHealth);
    $('#h-type').addEventListener('change', syncHealth);
    if ($('#h-l4-transport')) $('#h-l4-transport').addEventListener('change', syncHealth);
    syncHealth();
    if (!isNew) {
      API.get('/api/health').then((all) => { const el = $('#hh-status-now'); if (el) el.innerHTML = healthBadge((all || {})[h.id]); }).catch(() => {});
      $('#hh-check').onclick = async () => {
        try { const st = await API.post(`/api/hosts/${h.id}/health/check`); $('#hh-status-now').innerHTML = healthBadge(st); } catch (e) { Toast.show(e.message, 'error'); }
      };
    }
    if (!isNew) {
      const hb = $('#h-bans');
      const loadHB = async () => {
        const bans = await API.get(`/api/threat/bans?host_id=${h.id}`).catch(() => []);
        if (!hb.isConnected) return;
        hb.innerHTML = bansTableHtml(bans, { canEdit: editable, empty: 'No active bans for this host.' });
        bindBansTable(hb, bans, loadHB);
      };
      if (hb) { loadHB(); bindBanForm(ov.el, 'hb', h.id, loadHB); }
    }
    const sapiMode = $('#h-sapi-mode');
    if (sapiMode) sapiMode.onchange = () => $('#h-sapi-types').classList.toggle('hidden', sapiMode.value !== 'custom');
    ov.$$('.tag-add').forEach((b) => {
      b.onclick = () => {
        const ta = $('#h-tag');
        const cur = tagsOf(ta.value);
        if (!cur.some((t) => t.toLowerCase() === b.dataset.tag.toLowerCase())) cur.push(b.dataset.tag);
        ta.value = cur.join('\n');
      };
    });
    const syncWildcard = () => {
      const el = $('#h-wildcard-note');
      if (!el) return;
      const names = tagsOf($('#h-hostnames').value).map((n) => n.replace(/^https?:\/\//, '').replace(/[:/].*$/, '').toLowerCase());
      const hits = (wildcards || []).filter((w) => w.enabled && names.some((n) => n.endsWith(`.${w.domain}`) && !n.slice(0, -(w.domain.length + 1)).includes('.')));
      el.innerHTML = hits.length && $('#h-tls-mode').value === 'global'
        ? `<div class="info-banner">&#128274; Covered by the wildcard certificate <strong class="mono">${hits.map((w) => `*.${esc(w.domain)}`).join(', ')}</strong>. With automatic TLS this host uses it instead of getting its own certificate. <a href="#/certs">Certificate Center</a></div>`
        : '';
    };
    $('#h-hostnames').addEventListener('input', syncWildcard);
    $('#h-tls-mode').addEventListener('change', syncWildcard);
    syncType(); syncTLS(); syncIP(); syncAuth(); syncF2B(); syncWildcard();
    bindDurInputs(ov.el);
    bindSourceChips(ov.el);
    const thrSrc = $('#h-thr-src');
    const syncThrSrc = () => { if (thrSrc) { const own = c0('#h-thr-override'); thrSrc.classList.toggle('src-own', own); thrSrc.textContent = own ? 'This host' : 'Global rules'; } };
    if ($('#h-thr-override')) $('#h-thr-override').addEventListener('change', syncThrSrc);
    syncThrSrc();
    const tu = $('#h-test-upstream');
    if (tu) tu.onclick = async () => {
      const outEl = $('#h-test-upstream-out');
      let hh;
      try { hh = readHealthTab(ov.el); } catch (err) { outEl.innerHTML = `<span class="form-error">${esc(err.message)}</span>`; return; }
      tu.disabled = true;
      outEl.innerHTML = '<span class="muted">Testing...</span>';
      try {
        const r = await API.post('/api/test-upstream', {
          type: $('#h-type').value, ...ep.dest(),
          health: hh,
        });
        outEl.innerHTML = (r.results || []).map((x) => `<span class="badge ${x.ok ? 'badge-accent' : 'badge-danger'}" title="${esc(x.error || '')}">${x.ok ? '&#10003;' : '&#10007;'} ${esc(x.kind.toUpperCase())} ${esc(x.target)}${x.ok ? ` ${esc(formatMs(x.ms))}` : ''}</span>${x.ok ? '' : ` <span class="form-error small">${esc(x.error)}</span>`}`).join(' ');
      } catch (err) { outEl.innerHTML = `<span class="form-error">${esc(err.message)}</span>`; }
      tu.disabled = false;
    };
    activate(initialTab);

    $('#h-cancel').onclick = ov.close;
    if (!isNew) {
      $('#btn-copy-preview').onclick = async () => {
        try {
          const res = await API.get(`/api/hosts/${h.id}/preview`);
          await navigator.clipboard.writeText(res.preview || '');
          Toast.show('Copied to clipboard', 'success');
        } catch (e) { Toast.show(e.message || 'Copy failed', 'error'); }
      };
      $('#btn-export-preview').onclick = async () => {
        try { await API.download(`/api/hosts/${h.id}/export`, `${h.name}.Caddyfile`); } catch (e) { Toast.show(e.message, 'error'); }
      };
    }

    if (!editable) return;
    $('#site-form').onsubmit = async (e) => {
      e.preventDefault();
      const v = (id) => ($(id)?.value || '').trim();
      const c = (id) => Boolean($(id)?.checked);
      const type = v('#h-type');
      const mode = (ov.el.querySelector('input[name="h-auth"]:checked') || {}).value || 'none';
      let healthIn;
      let policyIn;
      try {
        healthIn = readHealthTab(ov.el);
      } catch (err) { Toast.show(err.message, 'error', 7000); activate('health'); return; }
      try {
        policyIn = c('#h-thr-override') ? readPolicy(ov.el, 'hp') : (ht.policy || {});
      } catch (err) { Toast.show(err.message, 'error', 7000); activate('threats'); return; }
      const payload = {
        name: v('#h-name'), hostnames: v('#h-hostnames'), type, enabled: c('#h-enabled'),
        ...ep.read(),
        load_balance: readLB(ov.el, 'h'),
        strip_prefix: v('#h-strip-prefix'), prepend_prefix: v('#h-prepend-prefix'),
        websocket: c('#h-websocket'), proxy_headers: readProxyHeaders(ov.el, 'h'),
        root_dir: v('#h-root-dir'), browse_enabled: c('#h-browse'),
        tls_mode: v('#h-tls-mode'), tls_protocols: v('#h-tls-protocols'), tls_on_demand: v('#h-tls-ondemand'), tls_cert_file: v('#h-tls-cert'), tls_key_file: v('#h-tls-key'),
        force_https: (state.lastStatus || {}).global_force_https ? Boolean(h.force_https) : c('#h-force-https'), hsts_enabled: c('#h-hsts'),
        access_list_id: type === 'l4' ? null : idOrNull(v('#h-acl')), security_policy_id: null,
        rate_limit: { mode: v('#h-rl-mode'), zones: [] },
        waf: readWAF(ov.el, 'h'),
        request_log: { mode: v('#h-rq-mode'), categories: readCats(ov.el, 'hrq') },
        lan_only: c('#h-lan-only'), ip_match_type: v('#h-ip-type'), ip_match_not: v('#h-ip-not') === '1', ip_match_values: $('#h-ip-values').value.trim(),
        forward_auth_id: null, basic_auth_group_id: null, auth_bypass_paths: '',
        color: v('#h-color'), notes: $('#h-notes').value.trim(), import_notes: $('#h-import-notes') ? $('#h-import-notes').value.trim() : (h.import_notes || ''), security_tag: tagsOf(v('#h-tag')).join('\n'),
        stats_api: { mode: v('#h-sapi-mode'), types: [...ov.$$('.h-sapi-t')].filter((x) => x.checked).map((x) => x.value) },
        status_page: { include: v('#h-sp-include'), name: v('#h-sp-name'), description: v('#h-sp-desc') },
        crowdsec_enabled: c('#h-crowdsec'), fail2ban_enabled: type !== 'l4' && c('#h-fail2ban'), fail2ban_file: v('#h-fail2ban-file'),
        health: healthIn,
        maintenance: $('#h-maint-box') ? {
          on: c('#h-maint-on'), start: fromLocalInput(v('#h-maint-start')), end: fromLocalInput(v('#h-maint-end')),
          message: $('#h-maint-msg').value.trim(), bypass: $('#h-maint-bypass').value.trim(),
        } : (h.maintenance || {}),
        threat: {
          override_policy: c('#h-thr-override'),
          policy: policyIn,
          ignore_ips: v('#h-thr-ignore'), crowdsec_ignore_ips: v('#h-cs-ignore'),
        },
      };
      try { payload.rate_limit.zones = readZones(ov.el, 'h-rl-zones'); } catch (err) { Toast.show(err.message, 'error', 7000); activate('access'); return; }
      if (type === 'custom') payload.custom_config = $('#h-custom-config').value;
      if (type !== 'l4') {
        if (mode === 'forward') {
          payload.forward_auth_id = idOrNull(v('#h-fa'));
          if (!payload.forward_auth_id) { Toast.show('Pick a forward auth provider (Access Control tab)', 'error'); activate('access'); return; }
        } else if (mode === 'security') {
          payload.security_policy_id = idOrNull(v('#h-secpol'));
          if (!payload.security_policy_id) { Toast.show('Pick a caddy-security policy (Access Control tab)', 'error'); activate('access'); return; }
        } else if (mode === 'basic') {
          payload.basic_auth_group_id = idOrNull(v('#h-ba'));
          if (!payload.basic_auth_group_id) { Toast.show('Pick a basic auth group (Access Control tab)', 'error'); activate('access'); return; }
        }
        if (state.caps.geoip) {
          payload.geoip_mode = v('#h-geoip-mode');
          payload.geoip_countries = v('#h-geoip-countries');
        }
      } else {
        Object.assign(payload, readL4Matcher(ov.el, 'h'));
        if (payload.l4_matcher !== 'custom') payload.custom_config = '';
      }
      if (payload.tls_mode === 'off') { payload.force_https = false; payload.hsts_enabled = false; }
      if (!payload.listeners.some((l) => l.enabled) && type === 'l4') {
        Toast.show('An L4 host needs at least one listen port', 'error'); activate('general'); return;
      }
      try {
        if (isNew) {
          await API.post('/api/hosts', payload);
          Toast.show('Host created (pending apply). Edit it to add routes or custom code.', 'success', 6000);
          ov.close();
          afterHostChange();
          validateSoon();
        } else {
          await API.put(`/api/hosts/${h.id}`, payload);
          await saveRouteDraft(h.id, ov);
          Toast.show('Host saved (pending apply)', 'success');
          ov.close();
          afterHostChange();
          validateSoon();
        }
      } catch (err) {
        Toast.show(err.message, 'error', 7000);
      }
    };
  }

  // ---------- Routes ----------
  // Routes in the host dialog are a draft: adding, editing, reordering, enabling or deleting
  // one only changes ov.routeDraft (and the hidden #h-routes-state, so Save host lights up).
  // saveRouteDraft writes them when the host itself is saved; Cancel throws them away.
  async function loadHostRoutes(host, ov, editable, faProviders) {
    const wrap = ov.$('#routes-wrap');
    if (!wrap) return;
    if (!ov.routeDraft) {
      let loaded;
      try {
        loaded = (await API.get(`/api/hosts/${host.id}/routes`)) || [];
      } catch (e) {
        wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
        return;
      }
      ov.routeDraft = { list: loaded.map((r) => ({ ...r })), deleted: [], seq: 0 };
      ov.routeDraftOrder = loaded.map((r) => r.id).join(',');
    }
    const draft = ov.routeDraft;
    const reload = () => loadHostRoutes(host, ov, editable, faProviders);
    const stash = (r) => (payload) => {
      if (!r) draft.list.push({ ...payload, id: null, _key: `new-${++draft.seq}`, _payload: payload });
      else Object.assign(r, payload, { _payload: { ...(r._payload || {}), ...payload } });
      reload();
    };
    const addBtn = ov.$('#btn-add-route');
    if (addBtn) addBtn.onclick = () => openRouteModal(host, null, faProviders, null, stash(null));
    const stateEl = ov.$('#h-routes-state');
    if (stateEl) {
      stateEl.value = draft.list.map((r) => `${r.id || r._key}:${r._payload ? JSON.stringify(r._payload) : ''}`).join(';') + `|${draft.deleted.join(',')}`;
      if (!ov.routeDraftBase) ov.routeDraftBase = stateEl.value;
      if (stateEl.value === ov.routeDraftBase) stateEl.value = ''; // untouched draft: not a change
    }
    const routes = draft.list;
    if (routes.length === 0) {
      wrap.innerHTML = '<p class="muted">No routes. All traffic goes to the host\'s default target.</p>';
      return;
    }
    const isL4 = host.type === 'l4';
    const target = (r) => {
      if (r.type === 'static') return `Static: ${r.root_dir}`;
      if (r.type === 'custom' && !isL4) return 'Custom directives';
      const scheme = isL4 ? '' : `${r.dest_scheme || 'http'}://`;
      return `${scheme}${r.dest_host}${r.dest_port ? ':' + r.dest_port : ''}`;
    };
    const match = (r) => {
      if (!isL4) return r.path_matcher || '(all paths)';
      const crit = [r.l4_sni && `SNI ${r.l4_sni}`, r.l4_alpn && `ALPN ${r.l4_alpn}`, r.l4_regex_pattern && `/${r.l4_regex_pattern}/`].filter(Boolean).join(', ');
      return `${L4_MATCHER_LABELS[r.l4_matcher] || r.l4_matcher || 'any'}${crit ? ': ' + crit : ''}`;
    };
    const unsaved = (r) => (r.id ? (r._payload ? ' <span class="badge badge-warning" title="Saved with the host">changed</span>' : '') : ' <span class="badge badge-accent" title="Saved with the host">new</span>');
    wrap.innerHTML = `
      <div class="table-wrap"><table>
        <thead><tr><th>#</th><th>${isL4 ? 'Matcher' : 'Path'}</th><th>Type</th><th>Target</th><th></th></tr></thead>
        <tbody>${routes.map((r, i) => `
          <tr data-i="${i}" ${r.id ? `data-id="${r.id}"` : ''} class="${r.disabled ? 'route-off' : ''}">
            <td>${i + 1}</td>
            <td class="mono">${esc(match(r))}${r.disabled ? ' <span class="badge badge-muted" title="Saved but left out of the Caddyfile">disabled</span>' : ''}${unsaved(r)}</td>
            <td>${esc(isL4 ? 'L4 proxy' : (TYPE_LABELS[r.type] || r.type))}${r.access_override ? ' <span class="badge badge-warning" title="This route has its own access control">own access</span>' : ''}${r.notes ? ` <span class="badge badge-muted" title="${esc(r.notes)}">notes</span>` : ''}</td>
            <td class="mono">${esc(target(r))}</td>
            <td class="nowrap">${editable ? `
              <button type="button" class="btn btn-ghost btn-sm r-up" ${i === 0 ? 'disabled' : ''}>&#8593;</button>
              <button type="button" class="btn btn-ghost btn-sm r-down" ${i === routes.length - 1 ? 'disabled' : ''}>&#8595;</button>
              <button type="button" class="btn btn-secondary btn-sm r-toggle">${r.disabled ? 'Enable' : 'Disable'}</button>
              <button type="button" class="btn btn-secondary btn-sm r-edit">Edit</button>
              <button type="button" class="btn btn-danger btn-sm r-del">Delete</button>` : ''}</td>
          </tr>`).join('')}
        </tbody></table></div>`;
    if (!editable) return;
    routes.forEach((r, i) => {
      const row = wrap.querySelector(`tr[data-i="${i}"]`);
      const move = (d) => { [routes[i], routes[i + d]] = [routes[i + d], routes[i]]; reload(); };
      row.querySelector('.r-up').onclick = () => move(-1);
      row.querySelector('.r-down').onclick = () => move(1);
      row.querySelector('.r-edit').onclick = () => openRouteModal(host, r, faProviders, null, stash(r));
      row.querySelector('.r-toggle').onclick = () => stash(r)({ disabled: !r.disabled });
      row.querySelector('.r-del').onclick = async () => {
        if (!await confirmAction('Delete this route? It is removed when you save the host.')) return;
        routes.splice(i, 1);
        if (r.id) draft.deleted.push(r.id);
        reload();
      };
    });
  }

  // Writes the host dialog's route draft: deletes, then edits and new routes, then the order.
  async function saveRouteDraft(hostID, ov) {
    const draft = ov.routeDraft;
    if (!draft) return;
    for (const id of draft.deleted) await API.del(`/api/routes/${id}`);
    draft.deleted = [];
    for (const r of draft.list) {
      if (!r._payload) continue;
      if (r.id) await API.put(`/api/routes/${r.id}`, r._payload);
      else r.id = (await API.post(`/api/hosts/${hostID}/routes`, r._payload)).id;
      delete r._payload;
    }
    const ids = draft.list.map((r) => r.id);
    if (ids.join(',') !== ov.routeDraftOrder) await API.put(`/api/hosts/${hostID}/routes/reorder`, { ids });
  }

  // Short description of a host's (or route's) access control, for "inherited from the host".
  function accessSummary(a, names) {
    const parts = [];
    if (a.access_list_id) parts.push(`IP access list ${names.acl[a.access_list_id] || '#' + a.access_list_id}`);
    if (a.lan_only) parts.push('LAN only');
    if (a.ip_match_type && String(a.ip_match_values || '').trim()) parts.push(a.ip_match_not ? 'blocks listed IPs' : 'only listed IPs');
    if (a.forward_auth_id) parts.push(`forward auth ${names.fa[a.forward_auth_id] || ''}`.trim());
    else if (a.security_policy_id) parts.push(`caddy-security policy ${names.sec[a.security_policy_id] || ''}`.trim());
    else if (a.basic_auth_group_id) parts.push(`basic auth ${names.ba[a.basic_auth_group_id] || ''}`.trim());
    if (a.geoip_mode === 'none') parts.push('no GeoIP filter');
    else if (a.geoip_mode && a.geoip_countries) parts.push(`${a.geoip_mode === 'whitelist' || a.geoip_mode === 'allow' ? 'allows' : 'blocks'} ${a.geoip_countries}`);
    if (a.fail2ban_enabled) parts.push('fail2ban');
    if (a.crowdsec_enabled) parts.push('CrowdSec');
    const rl = (a.rate_limit || {}).mode;
    if (rl && rl !== 'off') parts.push(`rate limits (${rl})`);
    return parts.length ? parts.join(', ') : 'no restrictions';
  }
  const ACCESS_KEYS = ['forward_auth_id', 'auth_bypass_paths', 'basic_auth_group_id', 'security_policy_id', 'lan_only', 'ip_match_type', 'ip_match_not',
    'ip_match_values', 'geoip_mode', 'geoip_countries', 'fail2ban_enabled', 'fail2ban_file', 'crowdsec_enabled', 'threat', 'access_list_id', 'rate_limit'];
  const accessOf = (x) => { const o = {}; ACCESS_KEYS.forEach((k) => { o[k] = x[k]; }); return o; };

  // The Access Control fields for a route, laid out like the host's Access Control tab.
  function routeAccessHtml(p, a, ctx) {
    const authMode = a.forward_auth_id ? 'forward' : (a.security_policy_id ? 'security' : (a.basic_auth_group_id ? 'basic' : 'none'));
    const rl = a.rate_limit || { mode: '', zones: [] };
    const th = a.threat || {};
    return `
      <fieldset class="fieldset">
        <legend>IP access list</legend>
        <div class="form-group"><label>Reusable allow / deny list</label>
          <select id="${p}-acl">${opt('', 'None', '')}${(ctx.accessLists || []).map((x) => opt(x.id, `${x.name} (${x.rules.length} rule${x.rules.length === 1 ? '' : 's'}, otherwise ${x.default_action})`, a.access_list_id)).join('')}</select></div>
      </fieldset>
      <fieldset class="fieldset">
        <legend>Client IP restrictions</legend>
        <label class="toggle-label block"><input type="checkbox" id="${p}-lan-only" ${checked(a.lan_only)}> Only allow connections from LAN / private IP addresses</label>
        <div class="form-row">
          <div class="form-group"><label>IP matcher</label>
            <select id="${p}-ip-type">${opt('', 'None', a.ip_match_type || '')}${opt('remote_ip', 'remote_ip (IPs / CIDRs)', a.ip_match_type)}${opt('remote_ip_list', 'remote_ip_list (list file in data dir)', a.ip_match_type)}</select></div>
          <div class="form-group ${p}-ip-on"><label>Mode</label>
            <select id="${p}-ip-not">${opt('0', 'Allow only these addresses', a.ip_match_not ? '1' : '0')}${opt('1', 'NOT: block these addresses', a.ip_match_not ? '1' : '0')}</select></div>
        </div>
        <div class="form-group ${p}-ip-on"><label id="${p}-ip-values-label">Addresses</label>
          <textarea id="${p}-ip-values" class="code-input lines-input" rows="3">${esc(toLines(a.ip_match_values, true))}</textarea></div>
      </fieldset>
      <fieldset class="fieldset">
        <legend>Authentication</legend>
        <div class="radio-row">
          <label class="toggle-label"><input type="radio" name="${p}-auth" value="none" ${checked(authMode === 'none')}> None</label>
          <label class="toggle-label"><input type="radio" name="${p}-auth" value="forward" ${checked(authMode === 'forward')}> Forward auth</label>
          <label class="toggle-label"><input type="radio" name="${p}-auth" value="basic" ${checked(authMode === 'basic')}> Basic auth group</label>
          <label class="toggle-label" ${needsAttr('security', state.caps.security)}><input type="radio" name="${p}-auth" value="security" ${checked(authMode === 'security')} ${state.caps.security || authMode === 'security' ? '' : 'disabled'}> caddy-security policy ${state.caps.security ? '' : needsBadge('security', false)}</label>
        </div>
        <div class="form-row ${p}-auth-pick">
          <div class="form-group ${p}-auth-forward"><label>Forward auth provider</label>
            <select id="${p}-fa">${opt('', 'Select a provider...', '')}${(ctx.faProviders || []).map((x) => opt(x.id, `${x.name} (${x.url})`, a.forward_auth_id)).join('')}</select></div>
          <div class="form-group ${p}-auth-basic"><label>Basic auth group</label>
            <select id="${p}-ba">${opt('', 'Select a group...', '')}${(ctx.groups || []).map((g) => opt(g.id, g.name, a.basic_auth_group_id)).join('')}</select></div>
          <div class="form-group ${p}-auth-security"><label>Authorization policy</label>
            <select id="${p}-secpol">${opt('', 'Select a policy...', '')}${(ctx.secPolicies || []).map((x) => opt(x.id, x.name, a.security_policy_id)).join('')}</select></div>
        </div>
      </fieldset>
      <fieldset class="fieldset" ${needsAttr('ratelimit', state.caps.ratelimit)}>
        <legend>Rate limits ${state.caps.ratelimit ? '' : needsBadge('ratelimit', false)}</legend>
        <fieldset class="plain-fieldset" ${pluginGate('ratelimit', ['global', 'custom', 'both'].includes(rl.mode))}>
        <div class="form-group"><label>Limits for this route</label>
          <select id="${p}-rl-mode">
            ${opt('', `Global default (${(ctx.rlGlobal || {}).apply_to_all ? 'global limits' : 'none'})`, rl.mode)}
            ${opt('off', 'Off', rl.mode)}${opt('global', 'Global limits', rl.mode)}
            ${opt('custom', 'This route\'s own limits only', rl.mode)}${opt('both', 'Global limits plus this route\'s own', rl.mode)}
          </select></div>
        <div class="${p}-rl-custom">${zonesEditorHtml(`${p}-rl-zones`, rl.zones || [], false)}</div>
        </fieldset>
      </fieldset>
      <fieldset class="fieldset ra-threats">
        <legend>Threat blocking</legend>
        <label class="toggle-label block" ${needsAttr('fail2ban', state.caps.fail2ban)}>
          <input type="checkbox" id="${p}-fail2ban" ${checked(a.fail2ban_enabled)} ${state.caps.fail2ban || a.fail2ban_enabled ? '' : 'disabled'}> fail2ban: drop IPs banned on this host${needsInline('fail2ban')}</label>
        <div class="${p}-f2b-on indent-block form-row">
          <div class="form-group"><label>Never ban these IPs here (one per line)</label>
            <textarea id="${p}-thr-ignore" rows="2" class="lines-input code-input">${esc(th.ignore_ips || '')}</textarea></div>
          <div class="form-group"><label>External fail2ban ban file <span class="muted small">(optional)</span></label>
            <input type="text" id="${p}-fail2ban-file" value="${esc(a.fail2ban_file || '')}"></div>
        </div>
        <label class="toggle-label block" ${state.caps.crowdsec || a.crowdsec_enabled ? '' : needsAttr('crowdsec', false)}>
          <input type="checkbox" id="${p}-crowdsec" ${checked(a.crowdsec_enabled)} ${state.caps.crowdsec || a.crowdsec_enabled ? '' : 'disabled'}> CrowdSec: block clients with a CrowdSec ban decision${needsInline('crowdsec')}</label>
        <div class="${p}-cs-on indent-block form-group"><label>Never block these IPs with CrowdSec here (one per line)</label>
          <textarea id="${p}-cs-ignore" rows="2" class="lines-input code-input">${esc(th.crowdsec_ignore_ips || '')}</textarea></div>
        <p class="muted small">Bans and the ban rules are the host's (Threat Blocking page and the host's Threat Blocking tab).</p>
      </fieldset>
      <fieldset class="fieldset ra-threats" ${needsAttr('geoip', state.caps.geoip)}>
        <legend>GeoIP country filter ${state.caps.geoip ? '' : needsBadge('geoip', false)}</legend>
        <fieldset class="plain-fieldset" ${state.caps.geoip ? '' : 'disabled'}>
          <div class="form-row">
            <div class="form-group"><label>Mode</label>
              <select id="${p}-geoip-mode">${geoModeOpts(a.geoip_mode)}</select></div>
            <div class="form-group"><label>Countries</label>${countryPickerHtml(`${p}-geoip-countries`, a.geoip_countries)}</div>
          </div>
        </fieldset>
      </fieldset>`;
  }

  function bindRouteAccess(root, p) {
    const q = (sel) => root.querySelector(sel);
    const all = (sel) => root.querySelectorAll(sel);
    const syncIP = () => {
      const t = q(`#${p}-ip-type`).value;
      all(`.${p}-ip-on`).forEach((el) => el.classList.toggle('hidden', !t));
      q(`#${p}-ip-values-label`).textContent = t === 'remote_ip_list' ? 'List file path(s), one per line' : 'IP addresses or CIDR ranges (one per line)';
    };
    const syncAuth = () => {
      const m = (root.querySelector(`input[name="${p}-auth"]:checked`) || {}).value || 'none';
      ['forward', 'basic', 'security'].forEach((k) => all(`.${p}-auth-${k}`).forEach((el) => el.classList.toggle('hidden', m !== k)));
      all(`.${p}-auth-pick`).forEach((el) => el.classList.toggle('hidden', m === 'none'));
    };
    const syncRL = () => all(`.${p}-rl-custom`).forEach((el) => el.classList.toggle('hidden', !['custom', 'both'].includes(q(`#${p}-rl-mode`).value)));
    const syncThr = () => {
      all(`.${p}-f2b-on`).forEach((el) => el.classList.toggle('hidden', !q(`#${p}-fail2ban`).checked));
      all(`.${p}-cs-on`).forEach((el) => el.classList.toggle('hidden', !q(`#${p}-crowdsec`).checked));
    };
    q(`#${p}-ip-type`).onchange = syncIP;
    all(`input[name="${p}-auth"]`).forEach((r) => { r.onchange = syncAuth; });
    q(`#${p}-rl-mode`).onchange = syncRL;
    q(`#${p}-fail2ban`).onchange = syncThr;
    q(`#${p}-crowdsec`).onchange = syncThr;
    bindZonesEditor(root, `${p}-rl-zones`, false);
    bindCountryPicker(root, `${p}-geoip-countries`);
    syncIP(); syncAuth(); syncRL(); syncThr();
  }

  function readRouteAccess(root, p, base) {
    const q = (sel) => root.querySelector(sel);
    const v = (sel) => ((q(sel) || {}).value || '').trim();
    const m = (root.querySelector(`input[name="${p}-auth"]:checked`) || {}).value || 'none';
    const a = {
      access_list_id: idOrNull(v(`#${p}-acl`)), lan_only: q(`#${p}-lan-only`).checked,
      ip_match_type: v(`#${p}-ip-type`), ip_match_not: v(`#${p}-ip-not`) === '1', ip_match_values: q(`#${p}-ip-values`).value.trim(),
      forward_auth_id: m === 'forward' ? idOrNull(v(`#${p}-fa`)) : null,
      basic_auth_group_id: m === 'basic' ? idOrNull(v(`#${p}-ba`)) : null,
      security_policy_id: m === 'security' ? idOrNull(v(`#${p}-secpol`)) : null,
      auth_bypass_paths: m === 'none' ? '' : ((base || {}).auth_bypass_paths || ''),
      rate_limit: { mode: v(`#${p}-rl-mode`), zones: readZones(root, `${p}-rl-zones`) },
      fail2ban_enabled: q(`#${p}-fail2ban`).checked, fail2ban_file: v(`#${p}-fail2ban-file`),
      crowdsec_enabled: q(`#${p}-crowdsec`).checked,
      threat: { ...((base && base.threat) || {}), ignore_ips: v(`#${p}-thr-ignore`), crowdsec_ignore_ips: v(`#${p}-cs-ignore`) },
      geoip_mode: v(`#${p}-geoip-mode`), geoip_countries: v(`#${p}-geoip-countries`),
    };
    if (m === 'forward' && !a.forward_auth_id) throw new Error('Pick a forward auth provider (Access Control tab)');
    if (m === 'basic' && !a.basic_auth_group_id) throw new Error('Pick a basic auth group (Access Control tab)');
    if (m === 'security' && !a.security_policy_id) throw new Error('Pick a caddy-security policy (Access Control tab)');
    return a;
  }

  // Tabs in a dialog: buttons .tab-btn[data-tab] show the matching .tab-pane[data-pane].
  // Locked tabs explain themselves instead of opening.
  function bindDialogTabs(ov, first, onShow, lockedMsg) {
    const tabs = ov.$$('.tab-btn');
    const show = (tab) => {
      tabs.forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
      ov.$$('.tab-pane').forEach((pn) => pn.classList.toggle('active', pn.dataset.pane === tab));
      if (onShow) onShow(tab);
    };
    tabs.forEach((b) => {
      b.onclick = () => {
        if (b.classList.contains('tab-locked')) { Toast.show(lockedMsg || `${b.textContent.trim()} opens after saving.`, 'info'); return; }
        show(b.dataset.tab);
      };
    });
    show(first);
    return show;
  }

  async function openRouteModal(host, route, faProviders, onSaved, stage) {
    const isNew = !route || !route.id; // a route only in the host dialog's draft has no id yet
    const submitText = stage ? (isNew ? 'Add route' : 'Update route') : (isNew ? 'Create route' : 'Save route');
    // stage(payload): keep the change in the host dialog's draft instead of saving it now.
    const keep = async (payload) => {
      if (stage) { stage(payload); return; }
      if (isNew) await API.post(`/api/hosts/${host.id}/routes`, payload);
      else await API.put(`/api/routes/${route.id}`, payload);
    };
    // Route access control and code belong to the host's Access Control section.
    const accessLocked = host.can_edit !== false && Array.isArray(host.edit_sections) && host.edit_sections.length > 0 && !host.edit_sections.includes('access');
    const isL4 = host.type === 'l4';
    const r = route ? { ...route } : {
      path_matcher: '', type: isL4 ? 'l4' : 'reverse_proxy', dest_scheme: 'http', dest_host: '', dest_port: '',
      strip_prefix: '', prepend_prefix: '', websocket: false, proxy_headers: { ...DEFAULT_PROXY_HEADERS }, root_dir: '', browse_enabled: false,
      custom_config: '', l4_matcher: 'tls', notes: '', access_override: false, access: null,
    };
    const generalL4 = `
        ${l4MatcherHtml('r', r)}
        <div class="form-row">
          <div class="form-group"><label>Upstream host / IP</label><input type="text" id="r-dest-host" value="${esc(r.dest_host)}" required placeholder="10.0.0.5"></div>
          <div class="form-group"><label>Upstream port</label><input type="text" id="r-dest-port" value="${esc(r.dest_port)}" required placeholder="443"></div>
        </div>`;
    if (isL4) {
      const ov = openOverlay(isNew ? 'Add route' : 'Edit route', `<form id="route-form">${generalL4}
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="r-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${submitText}</button></div></form>`, { large: true, sticky: true });
      ov.$('#r-cancel').onclick = ov.close;
      bindL4Matcher(ov.el, 'r');
      ov.$('#route-form').onsubmit = async (e) => {
        e.preventDefault();
        const payload = { type: 'l4', l4_protocol: host.l4_protocol || 'tcp', dest_host: ov.$('#r-dest-host').value.trim(), dest_port: ov.$('#r-dest-port').value.trim(), custom_config: '', ...readL4Matcher(ov.el, 'r') };
        try {
          await keep(payload);
          if (!stage) Toast.show(isNew ? 'Route added (pending apply)' : 'Route saved (pending apply)', 'success');
          ov.close();
          if (onSaved) onSaved();
          refreshTopbarStatus();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
      return;
    }
    const [groups, accessLists, secData, rlGlobal] = await Promise.all([
      API.get('/api/basic-auth').catch(() => []),
      API.get('/api/access-lists').catch(() => []),
      API.get('/api/security').catch(() => ({ config: { policies: [] } })),
      API.get('/api/ratelimit').catch(() => ({ zones: [] })),
    ]);
    const secPolicies = ((secData && secData.config) || {}).policies || [];
    const ctx = { faProviders, groups, accessLists, secPolicies, rlGlobal };
    const names = { fa: {}, ba: {}, sec: {}, acl: {} };
    (faProviders || []).forEach((x) => { names.fa[x.id] = x.name; });
    (groups || []).forEach((x) => { names.ba[x.id] = x.name; });
    secPolicies.forEach((x) => { names.sec[x.id] = x.name; });
    (accessLists || []).forEach((x) => { names.acl[x.id] = x.name; });
    const hostAccess = accessOf(host);
    // Override starts from the host's settings, so switching it on changes nothing until edited.
    const startAccess = r.access_override && r.access ? r.access : hostAccess;
    const rq = r.request_log || { mode: '', categories: [] };
    const hostRq = host.request_log || { mode: '', categories: [] };
    const html = `
      <div class="tabs" id="route-modal-tabs">
        <button type="button" class="tab-btn" data-tab="general">General</button>
        <button type="button" class="tab-btn" data-tab="access">Access Control${r.access_override ? ' <span class="tab-plugin" title="This route has its own access control">&#9679;</span>' : ''}</button>
        <button type="button" class="tab-btn" data-tab="threats">Threat Blocking</button>
        <button type="button" class="tab-btn" data-tab="health">Monitoring</button>
        <button type="button" class="tab-btn" data-tab="notes">Notes</button>
        <button type="button" class="tab-btn ${isNew ? 'tab-locked' : ''}" data-tab="advanced">Advanced (Code)</button>
      </div>
      <form id="route-form" autocomplete="off">
        <div class="tab-pane" data-pane="general">
          <fieldset class="fieldset"><legend>Match</legend>
            <div class="form-row">
              <div class="form-group"><label>Path matcher</label><input type="text" id="r-path" value="${esc(r.path_matcher)}" placeholder="${r.path_regex ? '^/api/v[0-9]+/' : '/api/*'}">
                <label class="toggle-label" title="Match the path with one regular expression (RE2 syntax, as Caddy's path_regexp) instead of path patterns"><input type="checkbox" id="r-path-regex" ${checked(r.path_regex)}> Regular Expression</label></div>
              <div class="form-group"><label>Route type</label>
                <select id="r-type">${opt('reverse_proxy', TYPE_LABELS.reverse_proxy, r.type)}${opt('static', TYPE_LABELS.static, r.type)}${opt('custom', 'Custom directives', r.type)}${opt('inherit', 'Inherit from host', r.type)}</select></div>
            </div>
          </fieldset>
          <fieldset class="fieldset rt-section" data-type="reverse_proxy"><legend>Load balancer</legend>
            ${lbFieldsHtml('rl', r.load_balance)}
            <div class="ep-head"><h4>Upstreams</h4>
              <button type="button" class="btn btn-secondary btn-sm btn-icon" id="r-up-add" title="Add an upstream">+ Add</button></div>
            <table class="ep-table" id="r-upstreams"><thead><tr><th class="ep-on" title="Enabled">On</th><th class="ep-scheme">Scheme</th><th>Host name or IP</th><th class="ep-port">Port</th><th class="ep-notecol">Note</th><th class="ep-x"></th></tr></thead><tbody></tbody></table>
          </fieldset>
          <fieldset class="fieldset rt-section" data-type="reverse_proxy"><legend>Path handling</legend>
            <div class="form-row">
              <div class="form-group"><label>Strip path prefix</label><input type="text" id="r-strip" value="${esc(r.strip_prefix)}" placeholder="/api"></div>
              <div class="form-group"><label>Prepend path prefix</label><input type="text" id="r-prepend" value="${esc(r.prepend_prefix)}"></div>
            </div>
          </fieldset>
          <div class="rt-section" data-type="reverse_proxy">${proxyHeadersHtml('r', r.proxy_headers, { websocket: r.websocket })}</div>
          <fieldset class="fieldset rt-section" data-type="static"><legend>Target</legend>
            <div class="form-row">
              <div class="form-group"><label>Root directory</label><input type="text" id="r-root" value="${esc(r.root_dir)}"></div>
              <div class="form-group"><label>&nbsp;</label><label class="toggle-label"><input type="checkbox" id="r-browse" ${checked(r.browse_enabled)}> Directory browsing</label></div>
            </div>
          </fieldset>
          <fieldset class="fieldset rt-section" data-type="custom"><legend>Target</legend>
            <div class="form-group"><label>Directives inside the handle block</label><textarea id="r-custom" class="code-input" rows="5" ${isAdmin() ? '' : 'disabled'}>${esc(r.custom_config)}</textarea>
              ${isAdmin() ? '' : '<p class="muted small">Only admins can change custom code.</p>'}</div>
          </fieldset>
          <p class="muted small rt-section" data-type="inherit">Requests on this path go to the host's own target, as without the route. Use the route to give this path its own access control, threat blocking or monitoring.</p>
        </div>
        <div class="tab-pane" data-pane="access">
          ${accessLocked ? '<div class="info-banner">You can view this route\'s access control, but changing it needs permission for the host\'s Access Control section.</div>' : ''}
          <fieldset class="plain-fieldset" ${accessLocked ? 'disabled' : ''}>
          <fieldset class="fieldset"><legend>Where this route's access control comes from</legend>
            <div class="radio-row">
              <label class="toggle-label"><input type="radio" name="r-acc-src" value="inherit" ${checked(!r.access_override)}> Inherit from the host</label>
              <label class="toggle-label"><input type="radio" name="r-acc-src" value="own" ${checked(r.access_override)}> Use access control specific to this route</label>
            </div>
            <p class="muted small r-acc-inherit">The host's rules apply: ${esc(accessSummary(hostAccess, names))}. Change them in the host's Access Control tab.</p>
            <p class="muted small r-acc-own">Only the rules below apply to this route; the host's rules don't. The host's maintenance and backend-down pages still do.</p>
          </fieldset>
          <div class="r-acc-own">${routeAccessHtml('ra', startAccess, ctx)}</div>
          </fieldset>
        </div>
        <div class="tab-pane" data-pane="threats">
          ${accessLocked ? '<div class="info-banner">You can view this route\'s threat blocking, but changing it needs permission for the host\'s Access Control section.</div>' : ''}
          <fieldset class="plain-fieldset" ${accessLocked ? 'disabled' : ''}>
          <p class="muted small r-acc-inherit">Bans, CrowdSec and the country filter follow the host's Threat Blocking tab. To set them for this route only, choose "Use access control specific to this route" on the Access Control tab.</p>
          <div class="r-acc-own" id="r-thr-own"></div>
          ${host.type !== 'l4' ? wafFieldsetHtml('rw', r.waf, `Inherit from the host (${(WAF_MODES[(host.waf && host.waf.mode && host.waf.mode !== 'inherit') ? host.waf.mode : (state.wafGlobal || {}).mode] || 'as set there').toLowerCase()})`) : ''}
          </fieldset>
        </div>
        <div class="tab-pane" data-pane="health">
          <fieldset class="fieldset rt-section" data-type="reverse_proxy">${routeHealthHtml(r.health, host)}</fieldset>
          <p class="muted rt-section" data-type="static">Static file routes are served by Caddy itself, so they have no upstream to health-check.</p>
          <p class="muted rt-section" data-type="custom">Custom directive routes aren't health-checked; the host's check still applies.</p>
          <p class="muted rt-section" data-type="inherit">This route uses the host's target, so the host's health check covers it.</p>
          <fieldset class="fieldset">
            <legend>Request History</legend>
            <div class="form-group"><label for="r-rq-mode">Record Requests to This Route</label>
              <select id="r-rq-mode">
                ${opt('', `Same as the host (${hostRq.mode === 'off' ? 'off' : (hostRq.mode === 'custom' ? 'only chosen outcomes' : 'global setting')})`, rq.mode)}
                ${opt('off', 'Off: never record this route', rq.mode)}
                ${opt('custom', 'Only these outcomes', rq.mode)}
              </select></div>
            <div class="r-rq-custom">${reqCatChecks('rrq', rq.mode === 'custom' ? rq.categories : (hostRq.mode === 'custom' ? hostRq.categories : undefined))}</div>
          </fieldset>
        </div>
        <div class="tab-pane" data-pane="notes">
          <fieldset class="fieldset"><legend>Notes</legend>
          <div class="form-group"><label>Notes <span class="muted small">(also written as a comment in the route's block)</span></label>
            <textarea id="r-notes" rows="5" placeholder="What this route is for, who owns it...">${esc(r.notes || '')}</textarea></div>
          </fieldset>
        </div>
        <div class="tab-pane" data-pane="advanced"><div id="r-adv-wrap"><p class="muted">Loading...</p></div></div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="r-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${submitText}</button>
        </div>
      </form>`;
    const ov = openOverlay(isNew ? 'Add route' : `Edit route: ${esc(r.path_matcher || '(all paths)')}`, html, { xl: true, sticky: true });
    const $ = ov.$;
    // The route's own fail2ban, CrowdSec and country rules live on the Threat Blocking tab.
    const thrOwn = $('#r-thr-own');
    if (thrOwn) ov.$$('.ra-threats').forEach((el) => thrOwn.appendChild(el));
    $('#r-cancel').onclick = ov.close;
    const sync = () => ov.$$('.rt-section').forEach((sct) => sct.classList.toggle('hidden', sct.dataset.type !== $('#r-type').value));
    $('#r-type').onchange = sync;
    sync();
    const syncRQ = () => $('.r-rq-custom').classList.toggle('hidden', $('#r-rq-mode').value !== 'custom');
    $('#r-rq-mode').onchange = syncRQ;
    syncRQ();
    bindLB(ov.el, 'rl');
    const rUps = bindRouteUpstreams(ov, r);
    bindRouteHealth(ov.el, host);
    bindProxyHeaders(ov.el, 'r');
    bindRouteAccess(ov.el, 'ra');
    bindWAF(ov.el, 'rw');
    const syncSrc = () => {
      const own = (ov.el.querySelector('input[name="r-acc-src"]:checked') || {}).value === 'own';
      ov.$$('.r-acc-own').forEach((el) => el.classList.toggle('hidden', !own));
      ov.$$('.r-acc-inherit').forEach((el) => el.classList.toggle('hidden', own));
    };
    ov.$$('input[name="r-acc-src"]').forEach((x) => { x.onchange = syncSrc; });
    syncSrc();
    bindDialogTabs(ov, 'general', (tab) => {
      if (tab === 'advanced' && !isNew) {
        const unsaved = ov.isDirty();
        loadHostLines(host.id, Boolean(host.can_edit !== false) && !accessLocked && !unsaved, unsaved, { wrap: $('#r-adv-wrap'), routeID: r.id });
      }
    }, 'Advanced (Code) opens once the route is added: fill in General, then click Create route.');
    $('#route-form').onsubmit = async (e) => {
      e.preventDefault();
      const v = (id) => ($(id)?.value || '').trim();
      const own = (ov.el.querySelector('input[name="r-acc-src"]:checked') || {}).value === 'own';
      let rHealth = { mode: '' };
      if (v('#r-type') === 'reverse_proxy') {
        try { rHealth = readRouteHealth(ov.el); } catch (err) {
          Toast.show(err.message, 'error', 7000);
          ov.el.querySelector('.tab-btn[data-tab="health"]')?.click();
          return;
        }
      }
      const payload = {
        path_matcher: v('#r-path'), path_regex: Boolean($('#r-path-regex')?.checked), type: v('#r-type'), ...rUps.read(), load_balance: readLB(ov.el, 'rl'), health: rHealth,
        strip_prefix: v('#r-strip'), prepend_prefix: v('#r-prepend'), websocket: Boolean($('#r-websocket')?.checked),
        proxy_headers: readProxyHeaders(ov.el, 'r'), root_dir: v('#r-root'), browse_enabled: Boolean($('#r-browse')?.checked),
        custom_config: $('#r-custom').value, notes: $('#r-notes').value, access_override: own,
        forward_auth_id: null, auth_bypass_paths: '', waf: readWAF(ov.el, 'rw'),
        request_log: { mode: v('#r-rq-mode'), categories: readCats(ov.el, 'rrq') },
      };
      if (payload.type === 'inherit') Object.assign(payload, { upstreams: [], dest_host: '', dest_port: '', strip_prefix: '', prepend_prefix: '', root_dir: '', custom_config: '' });
      try {
        if (own) payload.access = readRouteAccess(ov.el, 'ra', startAccess);
        else if (r.access) payload.access = r.access;
      } catch (err) {
        Toast.show(err.message, 'error', 7000);
        ov.el.querySelector('.tab-btn[data-tab="access"]').click();
        return;
      }
      try {
        await keep(payload);
        if (!stage) Toast.show(isNew ? 'Route added (pending apply)' : 'Route saved (pending apply)', 'success');
        ov.close();
        if (onSaved) onSaved();
        refreshTopbarStatus();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  // A route's upstreams table (same rows as a host's upstreams).
  function bindRouteUpstreams(ov, r) {
    let ups = hostUpstreamRows({ ...r, type: 'reverse_proxy' });
    if (!ups.length) ups = [{ enabled: true, scheme: r.dest_scheme || 'http', host: '', port: '' }];
    const tb = ov.$('#r-upstreams tbody');
    const readRows = () => {
      ups = [...tb.querySelectorAll('tr[data-i]')].map((tr) => ({
        enabled: tr.querySelector('.ep-en').checked, scheme: tr.querySelector('.ep-sc').value, host: tr.querySelector('.ep-host').value.trim(),
        port: tr.querySelector('.ep-pt').value.trim(), note: tr.querySelector('.ep-nt').value.replace(/\s+/g, ' ').trim().slice(0, 128),
      }));
    };
    const render = () => {
      tb.innerHTML = ups.length ? ups.map((u, i) => `<tr data-i="${i}" class="${u.enabled ? '' : 'ep-off'}">
        <td class="ep-on"><input type="checkbox" class="ep-en" ${checked(u.enabled)} aria-label="Enabled" title="Enabled"></td>
        <td class="ep-scheme"><select class="ep-sc" aria-label="Scheme">${opt('http', 'http', u.scheme)}${opt('https', 'https', u.scheme)}</select></td>
        <td><input type="text" class="ep-host" value="${esc(u.host || '')}" placeholder="127.0.0.1" aria-label="Host name or IP"></td>
        <td class="ep-port"><input type="text" class="ep-pt" inputmode="numeric" value="${esc(u.port || '')}" placeholder="8080" aria-label="Port"></td>
        <td class="ep-notecol"><input type="text" class="ep-nt" maxlength="128" value="${esc(u.note || '')}" placeholder="Note" aria-label="Note (up to 128 characters)"></td>
        <td class="ep-x"><button type="button" class="btn btn-ghost btn-sm btn-icon ep-del" title="Remove" aria-label="Remove">&#10005;</button></td>
      </tr>`).join('') : '<tr class="ep-empty"><td colspan="6">No upstreams.</td></tr>';
      tb.querySelectorAll('.ep-del').forEach((b) => {
        b.onclick = () => { readRows(); ups.splice(Number(b.closest('tr').dataset.i), 1); render(); };
      });
      tb.querySelectorAll('.ep-en').forEach((c) => { c.onchange = () => c.closest('tr').classList.toggle('ep-off', !c.checked); });
    };
    ov.$('#r-up-add').onclick = () => {
      readRows();
      const last = ups[ups.length - 1];
      ups.push({ enabled: true, scheme: last ? last.scheme : 'http', host: '', port: last ? last.port : '' });
      render();
      const inputs = tb.querySelectorAll('.ep-host');
      if (inputs.length) inputs[inputs.length - 1].focus();
    };
    render();
    return {
      read() {
        readRows();
        const list = ups.filter((u) => u.host || u.port);
        const on = list.filter((u) => u.enabled && u.host);
        const port = on.length ? on[0].port : '';
        const hosts = on.map((u, i) => {
          let a = u.host.includes(':') && !u.host.startsWith('[') ? `[${u.host}]` : u.host;
          if (u.port && i > 0 && u.port !== port) a += `:${u.port}`;
          return a;
        });
        return { upstreams: list, dest_scheme: on.length ? on[0].scheme : 'http', dest_host: hosts.join(','), dest_port: port };
      },
    };
  }

  // A route's health check: Inherit Parent (no check of its own) or its own check.
  function routeHealthHtml(rh, host) {
    rh = rh || {};
    const hh = (host && host.health) || {};
    const hostMode = HEALTH_LABELS[hh.mode] || 'its global default';
    return `<legend>Health check</legend>
      <p class="muted small">Inherit Parent uses the host's check and starts no check of its own. A route with its own check gets its own path and the host's first domain as Host header. A failed route check is shown as a partial outage of the host; a failed host check is a full outage.</p>
      <div class="form-row">
        <div class="form-group"><label>Check type</label>
          <select id="rh-mode">
            ${opt('', `Inherit Parent (${hostMode})`, rh.mode || '')}
            ${['http', 'http_passive', 'tcp', 'ping', 'off'].map((m) => opt(m, HEALTH_LABELS[m], rh.mode)).join('')}
          </select></div>
      </div>
      ${healthCheckFields('rh', rh, routeHealthDefaults)}`;
  }
  let routeHealthDefaults = {};
  function bindRouteHealth(root) {
    const sel = root.querySelector('#rh-mode');
    const sync = () => syncHealthFields(root, 'rh', 'route', routeHealthDefaults);
    sel.addEventListener('change', sync);
    sync();
    if (!routeHealthDefaults.tcp) {
      API.get('/api/health/settings').then((g) => { routeHealthDefaults = g || {}; sync(); }).catch(() => {});
    }
  }
  function readRouteHealth(root) {
    return readHealthFields(root, 'rh');
  }

  // ---------- Advanced: line-level code injection ----------
  // The code view of a host, or (opts.routeID) of one route's block. Route blocks are
  // read-only in the host's view: their code is edited in the route's own tab.
  async function loadHostLines(hostID, editable, unsaved = false, opts = {}) {
    const wrap = opts.wrap || document.getElementById('advanced-lines-wrap');
    if (!wrap) return;
    const routeID = opts.routeID || null;
    const reload = () => loadHostLines(hostID, editable, false, opts);
    editable = editable && isAdmin(); // custom code is admin-only
    const showSrc = localStorage.getItem('cmddy_line_src') === '1';
    try {
      const [lines, blocks] = await Promise.all([
        API.get(routeID ? `/api/routes/${routeID}/lines` : `/api/hosts/${hostID}/lines`),
        API.get(`/api/hosts/${hostID}/custom-blocks`).catch(() => []),
      ]);
      const blockByID = {};
      (blocks || []).forEach((b) => { blockByID[b.id] = b; });
      const gap = (idx) => (editable ? `<div class="insert-gap" data-insert="${idx}"><button type="button" class="insert-gap-btn">+ Insert custom code here</button></div>` : '');
      const what = routeID ? 'route' : 'host';
      let html = `${unsaved ? `<div class="info-banner warn-banner">This ${what} has unsaved changes. Save it first, then you can add or change custom code here (it is placed by line in the saved configuration).</div>` : ''}
        <div class="adv-tools"><label class="toggle-label"><input type="checkbox" id="adv-src" ${checked(showSrc)}> Show where each line comes from (click a line)</label>
        <span class="muted small">${routeID ? 'Route code can only be added inside this route\'s block.' : 'Custom code can only be added inside this host\'s block. Route blocks are edited in each route\'s Advanced (Code) tab.'}</span></div>
        <div id="adv-src-info" class="src-info ${showSrc ? '' : 'hidden'}">Click a line to see which setting it comes from.</div>
        <div class="code-lines-container ${showSrc ? 'src-mode' : ''}">`;
      (lines || []).forEach((ln, li) => {
        const isCustom = Boolean(ln.custom_block_id);
        const lockedRoute = !routeID && ln.route_code;
        const cls = (ln.is_marker ? 'code-line-row marker-line' : (isCustom ? 'code-line-row custom-line' : 'code-line-row')) + (ln.outside ? ' outside-line' : '') + (!routeID && ln.route_id ? ' route-line' : '');
        const actions = editable && !lockedRoute && ln.is_marker && ln.content.includes('# CC_ANCHOR:') ? `
          <span class="line-actions">
            <button type="button" class="btn btn-secondary btn-xs btn-edit-cb" data-cbid="${ln.custom_block_id}">Edit</button>
            <button type="button" class="btn btn-danger btn-xs btn-del-cb" data-cbid="${ln.custom_block_id}">Remove</button>
          </span>` : '';
        html += `<div class="${cls}" data-li="${li}"><span class="line-num">${ln.number}</span><span class="line-text">${esc(ln.content)}</span>${actions}</div>`;
        if (!isCustom && ln.insert_index >= 0) html += gap(ln.insert_index);
      });
      html += '</div>';
      if (!lines || lines.length === 0) html = '<p class="muted">Nothing generated for this host (is it disabled or missing a target?).</p>';
      wrap.innerHTML = html;
      const box = wrap.querySelector('.code-lines-container');
      const info = wrap.querySelector('#adv-src-info');
      const srcToggle = wrap.querySelector('#adv-src');
      if (srcToggle) {
        srcToggle.onchange = () => {
          localStorage.setItem('cmddy_line_src', srcToggle.checked ? '1' : '0');
          box.classList.toggle('src-mode', srcToggle.checked);
          info.classList.toggle('hidden', !srcToggle.checked);
          wrap.querySelectorAll('.code-line-row.src-selected').forEach((x) => x.classList.remove('src-selected'));
        };
        box.addEventListener('click', (e) => {
          if (!srcToggle.checked) return;
          const row = e.target.closest('.code-line-row');
          if (!row || e.target.closest('button')) return;
          const ln = lines[Number(row.dataset.li)];
          if (!ln) return;
          wrap.querySelectorAll('.code-line-row.src-selected').forEach((x) => x.classList.remove('src-selected'));
          row.classList.add('src-selected');
          const parts = String(ln.source || 'This host').split(' > ');
          info.innerHTML = `<span class="muted small">Line ${esc(ln.number)}:</span> ${parts.map((x) => `<span class="src-crumb">${esc(x)}</span>`).join('<span class="src-sep">&rsaquo;</span>')}`;
        });
      }
      if (!editable) return;
      wrap.querySelectorAll('.insert-gap').forEach((g) => { g.onclick = () => openCustomBlockEditor(hostID, Number(g.dataset.insert), null, routeID, reload); });
      wrap.querySelectorAll('.btn-edit-cb').forEach((btn) => {
        btn.onclick = (e) => {
          e.stopPropagation();
          const cb = blockByID[Number(btn.dataset.cbid)];
          if (cb) openCustomBlockEditor(hostID, cb.line_index, cb, routeID, reload);
        };
      });
      wrap.querySelectorAll('.btn-del-cb').forEach((btn) => {
        btn.onclick = async (e) => {
          e.stopPropagation();
          if (!await confirmAction('Remove this custom code block?')) return;
          try {
            await API.del(`/api/custom-blocks/${btn.dataset.cbid}`);
            Toast.show('Custom block removed (pending apply)', 'success');
            reload();
            refreshTopbarStatus();
          } catch (err) { Toast.show(err.message, 'error'); }
        };
      });
    } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
    }
  }

  function openCustomBlockEditor(hostID, lineIndex, existing, routeID = null, reload = null) {
    const isNew = !existing;
    const ov = openOverlay(isNew ? `Insert custom directives (position ${lineIndex})` : `Edit custom block (${esc(existing.anchor_ref)})`, `
      <form id="cb-form">
        <div class="form-group"><label>Caddyfile directives</label>
          <textarea id="cb-content" class="code-input" rows="8" required placeholder="header X-Custom-Header &quot;value&quot;&#10;encode gzip">${esc(existing ? existing.content : '')}</textarea></div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="cb-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${isNew ? 'Insert block' : 'Save block'}</button>
        </div>
      </form>`, { large: true, sticky: true });
    ov.$('#cb-cancel').onclick = ov.close;
    ov.$('#cb-form').onsubmit = async (e) => {
      e.preventDefault();
      const content = ov.$('#cb-content').value;
      try {
        if (isNew) await API.post('/api/custom-blocks', { host_id: hostID, route_id: routeID, line_index: lineIndex, content });
        else await API.put(`/api/custom-blocks/${existing.id}`, { content });
        Toast.show('Custom block saved (pending apply)', 'success');
        ov.close();
        if (reload) reload(); else loadHostLines(hostID, true);
        refreshTopbarStatus();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
    ov.$('#cb-content').setAttribute('spellcheck', 'false');
  }

  // ========== Access Control (forward auth + basic auth groups) ==========
  const ACC_TABS = [['forward', 'Forward Auth'], ['basic', 'Basic Auth'], ['ip', 'IP Access Lists'], ['security', 'caddy-security'], ['ratelimit', 'Rate Limits']];
  async function renderAccessControl() {
    const main = document.getElementById('main-content');
    const editable = canEditGlobal();
    const tabBadge = (k) => ((k === 'security' && !state.caps.security) || (k === 'ratelimit' && !state.caps.ratelimit) ? '<span class="tab-dot dot-warn" title="Needs a plugin" aria-label="Needs a plugin"></span>' : '');
    main.innerHTML = `
      <div class="tabs settings-tabs" id="acc-tabs">${ACC_TABS.map(([k, l]) => `<button type="button" class="tab-btn" data-tab="${k}">${l}${tabBadge(k)}</button>`).join('')}</div>
      <div class="tab-pane" data-pane="forward"><div class="card">
        <div class="card-header">
          <div>
            <h3>Forward Auth Providers</h3>
            <p class="muted">External sign-in servers (Authentik, Authelia, VoidAuth, Tinyauth, oauth2-proxy for Keycloak, Kanidm or Pocket ID...). Pick a preset when adding one. Only HTTP(S) hosts can use them.</p>
          </div>
          ${editable ? '<button id="btn-add-fa" class="btn btn-primary btn-sm">+ Add Provider</button>' : ''}
        </div>
        <div id="fa-list"><p class="muted">Loading providers...</p></div>
      </div></div>
      <div class="tab-pane" data-pane="basic"><div class="card">
        <div class="card-header">
          <div>
            <h3>Basic Auth Groups</h3>
            <p class="muted">Reusable user groups rendered as Caddyfile snippets. Link a group to any HTTP(S) host that doesn't use another sign-in method. A group can keep its users inline or in a <span class="mono">.basicauth</span> file in the data directory.</p>
          </div>
          ${editable ? '<button id="btn-add-ba" class="btn btn-primary btn-sm">+ Add Group</button>' : ''}
        </div>
        <div id="ba-list"><p class="muted">Loading groups...</p></div>
      </div></div>
      <div class="tab-pane" data-pane="ip"><div class="card">
        <div class="card-header">
          <div>
            <h3>IP Access Lists</h3>
            <p class="muted">Reusable, ordered allow / deny rules for client addresses: static IPs and CIDR ranges, list files, the LAN, and hostnames (DNS, ${needsBadge('remote_host', state.caps.remote_host)}). Link a list to HTTP(S) hosts in their Access Control tab. The host's own LAN-only and IP matcher options still work for every host type, including L4.</p>
          </div>
          ${editable ? '<button id="btn-add-acl" class="btn btn-primary btn-sm">+ Add Access List</button>' : ''}
        </div>
        <div id="acl-list"><p class="muted">Loading...</p></div>
      </div></div>
      <div class="tab-pane" data-pane="security"><div id="acc-sec"><div class="card"><p class="muted">Loading...</p></div></div></div>
      <div class="tab-pane" data-pane="ratelimit"><div id="acc-rl"><div class="card"><p class="muted">Loading...</p></div></div></div>
    `;
    if (editable) {
      document.getElementById('btn-add-fa').onclick = () => openForwardAuthEditModal(null, loadForwardAuthTable);
      document.getElementById('btn-add-ba').onclick = () => openBasicAuthModal(null);
      document.getElementById('btn-add-acl').onclick = () => openAccessListModal(null, loadAccessLists);
    }
    const loaded = new Set();
    // Only the inline basic auth permission (no Access Control view): show just that tab.
    const baOnly = featLevel('access') === 'none';
    if (baOnly) main.querySelectorAll('#acc-tabs .tab-btn').forEach((bt) => bt.classList.toggle('hidden', bt.dataset.tab !== 'basic'));
    const setTab = (tab) => {
      if (!ACC_TABS.some(([k]) => k === tab)) tab = 'forward';
      if (baOnly) tab = 'basic';
      main.querySelectorAll('#acc-tabs .tab-btn').forEach((bt) => bt.classList.toggle('active', bt.dataset.tab === tab));
      main.querySelectorAll(':scope > .tab-pane').forEach((pn) => pn.classList.toggle('active', pn.dataset.pane === tab));
      localStorage.setItem('cmddy_access_tab', tab);
      if (window.location.hash !== `#/access/${tab}`) window.history.replaceState(null, '', `#/access/${tab}`);
      if (loaded.has(tab)) return;
      loaded.add(tab);
      if (tab === 'forward') loadForwardAuthTable();
      if (tab === 'basic') loadBasicAuthGroups();
      if (tab === 'ip') loadAccessLists();
      if (tab === 'security') loadSecurityPane();
      if (tab === 'ratelimit') loadRateLimitPane();
    };
    main.querySelectorAll('#acc-tabs .tab-btn').forEach((bt) => { bt.onclick = () => setTab(bt.dataset.tab); });
    setTab(state.subRoute || localStorage.getItem('cmddy_access_tab') || 'forward');
  }

  // Forward auth presets: they only pre-fill the form; every field stays editable.
  const AUTHENTIK_HEADERS = 'X-Authentik-Username\nX-Authentik-Groups\nX-Authentik-Entitlements\nX-Authentik-Email\nX-Authentik-Name\nX-Authentik-Uid\nX-Authentik-Jwt\nX-Authentik-Meta-Jwks\nX-Authentik-Meta-Outpost\nX-Authentik-Meta-Provider\nX-Authentik-Meta-App\nX-Authentik-Meta-Version';
  const REMOTE_HEADERS = 'Remote-User\nRemote-Groups\nRemote-Email\nRemote-Name';
  const OAUTH2P = {
    url: 'http://oauth2-proxy:4180', auth_path: '/oauth2/auth', trust_headers: 'X-Auth-Request-User\nX-Auth-Request-Email\nX-Auth-Request-Groups\nX-Auth-Request-Preferred-Username',
    proxy_paths: '/oauth2/*', login_redirect: '/oauth2/sign_in?rd={scheme}://{host}{uri}', extra_config: 'header_up X-Real-IP {remote_host}',
  };
  const FA_PRESETS = [
    { id: 'authentik', name: 'Authentik', url: 'http://authentik-server:9000', auth_path: '/outpost.goauthentik.io/auth/caddy', trust_headers: AUTHENTIK_HEADERS,
      proxy_paths: '/outpost.goauthentik.io/*', extra_config: 'trusted_proxies private_ranges',
      note: 'In Authentik, create a Proxy Provider in "Forward auth (single application)" mode, add it to an application and to the embedded outpost (or use your own outpost\'s address as the URL). The outpost path is passed straight through on every protected host.' },
    { id: 'authelia', name: 'Authelia', url: 'http://authelia:9091', auth_path: '/api/authz/forward-auth', trust_headers: REMOTE_HEADERS,
      note: 'For Authelia 4.38 and newer. Older versions use /api/verify?rd=https://auth.example.com/ as the verify path. Authelia must know the protected domains in access_control and session.cookies.' },
    { id: 'voidauth', name: 'VoidAuth', url: 'http://voidauth:3000', auth_path: '/api/authz/forward-auth', trust_headers: REMOTE_HEADERS,
      note: 'VoidAuth uses the same forward-auth endpoint style as Authelia. Check the VoidAuth docs for your version if sign-in loops: the verify path and header names are set there.' },
    { id: 'tinyauth', name: 'Tinyauth', url: 'http://tinyauth:3000', auth_path: '/api/auth/caddy', trust_headers: 'Remote-User\nRemote-Email\nRemote-Name\nRemote-Groups',
      note: 'Set Tinyauth\'s APP_URL to its own public address. Tinyauth can sign users in with local users or any OIDC/OAuth provider (Pocket ID, Google, GitHub...).' },
    { id: 'pocketid', name: 'Pocket ID (through Tinyauth)', url: 'http://tinyauth:3000', auth_path: '/api/auth/caddy', trust_headers: 'Remote-User\nRemote-Email\nRemote-Name\nRemote-Groups',
      note: 'Pocket ID is a passkey OIDC provider and has no forward-auth endpoint of its own. Run Tinyauth (or oauth2-proxy) in front and point its generic OAuth/OIDC settings at Pocket ID; this preset talks to Tinyauth.' },
    { id: 'oauth2proxy', name: 'oauth2-proxy', ...OAUTH2P,
      note: 'Run oauth2-proxy with --reverse-proxy=true and --set-xauthrequest=true. Visitors who are not signed in are sent to /oauth2/sign_in, which is passed straight through to oauth2-proxy.' },
    { id: 'keycloak', name: 'Keycloak (through oauth2-proxy)', ...OAUTH2P,
      note: 'Keycloak speaks OIDC, not forward auth. Run oauth2-proxy with --provider=keycloak-oidc and --oidc-issuer-url=https://keycloak.example.com/realms/<realm>; this preset talks to oauth2-proxy.' },
    { id: 'kanidm', name: 'Kanidm (through oauth2-proxy)', ...OAUTH2P,
      note: 'Kanidm is an OIDC provider. Create an OAuth2 client in Kanidm and run oauth2-proxy with --provider=oidc and --oidc-issuer-url=https://idm.example.com/oauth2/openid/<client>; this preset talks to oauth2-proxy.' },
    { id: 'zitadel', name: 'Zitadel (through oauth2-proxy)', ...OAUTH2P,
      note: 'Zitadel is an OIDC provider. Run oauth2-proxy with --provider=oidc pointing at your Zitadel issuer; this preset talks to oauth2-proxy.' },
    { id: 'custom', name: 'Custom / other', url: '', auth_path: '', trust_headers: '', note: 'Fill in the fields yourself.' },
  ];

  // Which hosts use each Access Control item: a badge per host, more than 3 behind "+ N More".
  async function fetchAccessUsage() {
    try { state.accUsage = await API.get('/api/access-usage'); } catch { state.accUsage = null; }
    return state.accUsage;
  }
  // Host names as badges: up to 3, the rest in a "+ N More" popover (style guide §7).
  function hostBadges3(hosts, empty) {
    return badgeList((hosts || []).map((x) => x.name), { max: 3, cls: 'badge-muted', empty });
  }
  function usageCell(kind, key, fallback) {
    if (!state.accUsage) return fallback === undefined ? '' : (fallback ? `${fallback} host${fallback === 1 ? '' : 's'}` : '<span class="muted">unused</span>');
    const u = (state.accUsage[kind] || {})[String(key)] || { hosts: [], hidden: 0 };
    const n = u.hosts.length + (u.hidden || 0);
    if (!n) return '<span class="muted">unused</span>';
    const hidden = u.hidden ? ` <span class="muted small" title="Hosts you can't see">+ ${u.hidden} hidden</span>` : '';
    return `<span class="usage-hosts">${u.hosts.length ? hostBadges3(u.hosts) : ''}${hidden}</span>`;
  }

  async function loadForwardAuthTable() {
    const wrap = document.getElementById('fa-list');
    if (!wrap) return;
    try {
      const [list, prov] = await Promise.all([API.get('/api/forward-auth'), API.get('/api/health/providers').catch(() => ({})), fetchAccessUsage()]);
      if (!list || list.length === 0) { wrap.innerHTML = '<p class="muted">No forward auth providers configured.</p>'; return; }
      const editable = canEditGlobal();
      wrap.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Name</th><th>Status</th><th>URL</th><th>Verify path</th><th>Copied headers</th><th>Used by</th><th></th></tr></thead>
        <tbody>${list.map((p) => `
          <tr><td><strong>${esc(p.name)}</strong>${p.preset && p.preset !== 'custom' ? ` <span class="badge badge-muted">${esc((FA_PRESETS.find((x) => x.id === p.preset) || {}).name || p.preset)}</span>` : ''}</td>
          <td class="nowrap">${p.health_check ? healthBadge((prov || {})[p.id], true, 'Server') : '<span class="badge badge-muted" title="Health check turned off for this provider">Not checked</span>'}</td>
          <td class="mono">${esc(p.url)}</td><td class="mono">${esc(p.auth_path)}</td>
          <td class="mono small">${esc((p.trust_headers || '').replace(/\n/g, ', '))}${p.proxy_paths ? `<div class="muted">pass-through: ${esc(p.proxy_paths.replace(/\n/g, ', '))}</div>` : ''}</td>
          <td>${usageCell('forward_auth', p.id, null)}</td>
          <td class="nowrap">${editable ? `<button class="btn btn-secondary btn-sm btn-edit-fa" data-id="${p.id}">Edit</button>
            <button class="btn btn-danger btn-sm btn-del-fa" data-id="${p.id}">Delete</button>` : ''}</td></tr>`).join('')}
        </tbody></table></div>`;
      if (!editable) return;
      list.forEach((p) => {
        wrap.querySelector(`.btn-edit-fa[data-id="${p.id}"]`).onclick = () => openForwardAuthEditModal(p, loadForwardAuthTable);
        wrap.querySelector(`.btn-del-fa[data-id="${p.id}"]`).onclick = async () => {
          if (!await confirmAction(`Delete provider "${p.name}"? Hosts using it lose forward auth.`)) return;
          try { await API.del(`/api/forward-auth/${p.id}`); Toast.show('Provider deleted', 'success'); loadForwardAuthTable(); refreshTopbarStatus(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
    } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
    }
  }

  // Health endpoints of the well-known sign-in servers (as the server uses them).
  function faHealthPath(preset) {
    const ping = '/ping'; // oauth2-proxy, also in front of Keycloak, Kanidm and Zitadel
    return { authelia: '/api/health', authentik: '/-/health/live/', oauth2proxy: ping, keycloak: ping, kanidm: ping, zitadel: ping, tinyauth: '/api/healthz', pocketid: '/api/healthz' }[String(preset || '').toLowerCase()] || '';
  }

  function openForwardAuthEditModal(provider, onSaved) {
    const isNew = !provider;
    const p = provider || { name: '', url: '', auth_path: '', trust_headers: '', proxy_paths: '', health_check: true, preset: '', login_redirect: '', extra_config: '' };
    const ov = openOverlay(isNew ? 'Add forward auth provider' : 'Edit forward auth provider', `
      <form id="fa-edit-form">
        <div class="preset-bar" data-footer-left title="Fills in the fields; you can change all of them">
          <label for="fa-preset-sel">${isNew ? 'Start from a preset' : 'Preset'}</label>
          <select id="fa-preset-sel">${opt('', 'Choose a preset...', p.preset || '')}${FA_PRESETS.map((x) => opt(x.id, x.name, p.preset || '')).join('')}</select>
        </div>
        <div id="fa-preset-note" class="info-banner ${p.preset ? '' : 'hidden'}">${esc((FA_PRESETS.find((x) => x.id === p.preset) || {}).note || '')}</div>
        <div class="form-group"><label>Provider Name</label><input type="text" id="fa-name" value="${esc(p.name)}" required placeholder="Authelia"></div>
        <div class="form-row">
          <div class="form-group"><label>Auth Server URL</label><input type="text" id="fa-url" value="${esc(p.url)}" required placeholder="http://authelia:9091"></div>
          <div class="form-group"><label>Verify URI Path</label><input type="text" id="fa-path" value="${esc(p.auth_path)}" placeholder="/api/authz/forward-auth"></div>
        </div>
        <div class="form-row">
          <div class="form-group"><label>Headers to Copy <button type="button" class="info-btn" data-info="From the auth response, one per line." aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <textarea id="fa-headers" class="code-input" rows="4" placeholder="Remote-User&#10;Remote-Groups">${esc(p.trust_headers)}</textarea></div>
          <div class="form-group"><label>Pass-Through Paths <button type="button" class="info-btn" data-info="Sent straight to the auth server on every protected host" aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <textarea id="fa-proxy" class="code-input" rows="4" placeholder="/outpost.goauthentik.io/*">${esc(p.proxy_paths || '')}</textarea></div>
        </div>
        <details class="fa-adv" ${p.login_redirect || p.extra_config ? 'open' : ''}><summary>More options</summary>
          <div class="form-row">
            <div class="form-group"><label>Sign-In Redirect <button type="button" class="info-btn" data-info="Where to send visitors who are not signed in (401)." aria-label="More information" aria-expanded="false">&#9432;</button> <span class="muted small">(optional)</span></label>
              <input type="text" id="fa-login" class="mono" value="${esc(p.login_redirect || '')}" placeholder="/oauth2/sign_in?rd={scheme}://{host}{uri}">
              <p class="muted small">For oauth2-proxy and similar servers that answer 401 instead of redirecting. Caddy placeholders work.</p></div>
            <div class="form-group"><label>Extra forward_auth Lines <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <textarea id="fa-extra" class="code-input" rows="3" placeholder="header_up X-Forwarded-Uri {uri}&#10;trusted_proxies private_ranges">${esc(p.extra_config || '')}</textarea></div>
          </div>
        </details>
        <label class="toggle-label block"><input type="checkbox" id="fa-health" ${checked(p.health_check !== false)}> Health-Check This Server <button type="button" class="info-btn" data-info="While it is down, visitors see a &quot;sign-in unavailable&quot; page." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <div class="form-group indent fa-health-path"><label>Health Check Path <button type="button" class="info-btn" data-info="Blank = the preset's, or passive checks only" aria-label="More information" aria-expanded="false">&#9432;</button></label>
          <input type="text" id="fa-health-path" class="mono" value="${esc(p.health_path || '')}" placeholder="${esc(faHealthPath(p.preset) || '/health')}"></div>
        <p class="muted small indent">Every host using this server signs in through one internal proxy, where Caddy checks the server (timing from <a href="#/monitoring/health">Monitoring &rarr; Health checks</a>). With no health path, a failed sign-in request marks it down for 30 seconds. Without the check, visitors get a plain 503 while the auth server is down.</p>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="fa-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${isNew ? 'Create provider' : 'Save provider'}</button>
        </div>
      </form>`, { sticky: true, large: true });
    let preset = p.preset || '';
    ov.$('#fa-cancel').onclick = ov.close;
    const presetSel = ov.$('#fa-preset-sel');
    presetSel.onchange = async () => {
      const x = FA_PRESETS.find((y) => y.id === presetSel.value);
      if (!x) { presetSel.value = preset; return; }
      const filled = ['#fa-url', '#fa-path', '#fa-headers', '#fa-proxy', '#fa-login', '#fa-extra'].some((id) => ov.$(id).value.trim());
      if (filled && x.id !== preset && !await confirmAction(`Fill in the ${x.name} defaults? This replaces the URL, path, headers and options in the form.`)) { presetSel.value = preset; return; }
      preset = x.id;
      ov.$('#fa-health-path').placeholder = faHealthPath(x.id) || '/health';
      if (x.id !== 'custom') {
        if (!ov.$('#fa-name').value.trim()) ov.$('#fa-name').value = x.name.replace(/ \(.*\)$/, '');
        ov.$('#fa-url').value = x.url || '';
        ov.$('#fa-path').value = x.auth_path || '';
        ov.$('#fa-headers').value = x.trust_headers || '';
        ov.$('#fa-proxy').value = x.proxy_paths || '';
        ov.$('#fa-login').value = x.login_redirect || '';
        ov.$('#fa-extra').value = x.extra_config || '';
        if (x.login_redirect || x.extra_config) ov.$('.fa-adv').open = true;
      }
      const note = ov.$('#fa-preset-note');
      note.textContent = `${x.note} Change the URL to where the server runs on your network.`;
      note.classList.remove('hidden');
    };
    ov.$('#fa-edit-form').onsubmit = async (e) => {
      e.preventDefault();
      const payload = {
        name: ov.$('#fa-name').value.trim(), url: ov.$('#fa-url').value.trim(),
        auth_path: ov.$('#fa-path').value.trim(), trust_headers: ov.$('#fa-headers').value,
        proxy_paths: ov.$('#fa-proxy').value, health_check: ov.$('#fa-health').checked, health_path: ov.$('#fa-health-path').value.trim(), preset,
        login_redirect: ov.$('#fa-login').value.trim(), extra_config: ov.$('#fa-extra').value,
      };
      try {
        if (isNew) await API.post('/api/forward-auth', payload);
        else await API.put(`/api/forward-auth/${p.id}`, payload);
        Toast.show(isNew ? 'Provider saved' : 'Provider saved; hosts using it are pending apply', 'success');
        ov.close();
        if (onSaved) onSaved();
        refreshTopbarStatus();
        if (!isNew) validateSoon();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  async function loadBasicAuthGroups() {
    const wrap = document.getElementById('ba-list');
    if (!wrap) return;
    try {
      const [bal] = await Promise.all([API.get('/api/basic-auth'), fetchAccessUsage()]);
      const list = bal || [];
      if (list.length === 0) { wrap.innerHTML = '<p class="muted">No basic auth groups yet.</p>'; return; }
      const editable = canEditGlobal();
      const inlineOnly = !editable && canInlineBA();
      wrap.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Group</th><th>Source</th><th>Users</th><th>Used by</th><th></th></tr></thead>
        <tbody>${list.map((g) => {
          const src = g.source_type === 'file'
            ? `<span class="mono">${esc(g.file_name)}</span> ${g.file_exists ? '' : '<span class="badge badge-danger">file missing</span>'}`
            : 'Inline';
          const users = g.source_type === 'file' ? formatNum(g.file_users) : (g.users || []).map((u) => esc(u.username)).join(', ') || '<span class="muted">none</span>';
          return `<tr><td><strong>${esc(g.name)}</strong></td><td>${src}</td><td>${users}</td>
            <td>${usageCell('basic_auth', g.id, g.used_by || 0)}</td>
            <td class="nowrap">${editable || (inlineOnly && g.source_type !== 'file') ? `<button class="btn btn-secondary btn-sm btn-edit-ba" data-id="${g.id}">${editable ? 'Edit' : 'Edit users'}</button>` : ''}
              ${editable ? `<button class="btn btn-danger btn-sm btn-del-ba" data-id="${g.id}">Delete</button>` : ''}</td></tr>`;
        }).join('')}</tbody></table></div>`;
      list.forEach((g) => {
        const eb = wrap.querySelector(`.btn-edit-ba[data-id="${g.id}"]`);
        if (eb) eb.onclick = () => openBasicAuthModal(g);
        if (!editable) return;
        wrap.querySelector(`.btn-del-ba[data-id="${g.id}"]`).onclick = async () => {
          const msg = g.used_by ? `"${g.name}" is used by ${g.used_by} host(s); they will lose basic auth. Delete anyway?` : `Delete group "${g.name}"?`;
          if (!await confirmAction(msg)) return;
          try { await API.del(`/api/basic-auth/${g.id}`); Toast.show('Group deleted', 'success'); loadBasicAuthGroups(); refreshTopbarStatus(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
    } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
    }
  }

  async function openBasicAuthModal(group) {
    const isNew = !group;
    const g = group ? { ...group } : { name: '', source_type: 'inline', file_name: '', users: [] };
    const files = await API.get('/api/basic-auth/files').catch(() => []);
    const userRow = (u = {}) => `
      <div class="ba-user-row">
        <input type="text" class="ba-user" value="${esc(u.username || '')}" placeholder="username" autocomplete="off">
        <input type="password" class="ba-pass" placeholder="${u.username ? '(unchanged)' : 'password'}" autocomplete="new-password">
        <button type="button" class="btn btn-ghost btn-sm ba-remove" title="Remove">&times;</button>
      </div>`;
    const ov = openOverlay(isNew ? 'Add basic auth group' : `Edit group: ${esc(g.name)}`, `
      <form id="ba-form" autocomplete="off">
        <div class="form-row">
          <div class="form-group"><label>Group Name</label><input type="text" id="ba-name" value="${esc(g.name)}" required placeholder="family"></div>
          <div class="form-group"><label>User Source</label>
            <select id="ba-source">${opt('inline', 'Inline (stored by CMDdy)', g.source_type)}${opt('file', 'External .basicauth file in the data directory', g.source_type)}</select></div>
        </div>
        <div id="ba-inline">
          <label>Users <button type="button" class="info-btn" data-info="Passwords are bcrypt-hashed; leave blank to keep an existing password" aria-label="More information" aria-expanded="false">&#9432;</button></label>
          <div id="ba-users">${(g.users || []).map(userRow).join('')}</div>
          <button type="button" id="ba-add-user" class="btn btn-secondary btn-sm">+ Add user</button>
        </div>
        <div id="ba-file" class="hidden">
          <div class="form-group"><label>File Name</label>
            <input type="text" id="ba-filename" list="ba-file-list" value="${esc(g.file_name)}" placeholder="family.basicauth">
            <datalist id="ba-file-list">${(files || []).map((f) => `<option value="${esc(f.name)}">${esc(f.users)} users</option>`).join('')}</datalist>
            <p class="muted small">One <span class="mono">username password-or-bcrypt-hash</span> per line. Plain passwords are hashed when you save here. You can also edit the file directly; Caddy picks up changes on the next apply.</p>
          </div>
          <div class="form-group"><label>File Contents</label>
            <textarea id="ba-file-content" class="code-input" rows="8" placeholder="alice s3cret-password&#10;bob $2a$12$..."></textarea>
            <p class="muted small" id="ba-file-status"></p>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="ba-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${isNew ? 'Create group' : 'Save group'}</button>
        </div>
      </form>`, { large: true, sticky: true });
    const $ = ov.$;
    let loadedFile = null;
    let fileDirty = false;
    const bindRows = () => ov.$$('.ba-remove').forEach((b) => { b.onclick = () => b.closest('.ba-user-row').remove(); });
    bindRows();
    $('#ba-add-user').onclick = () => { $('#ba-users').insertAdjacentHTML('beforeend', userRow()); bindRows(); };
    $('#ba-file-content').oninput = () => { fileDirty = true; };
    const loadFile = async () => {
      const name = $('#ba-filename').value.trim();
      if (!name || name === loadedFile) return;
      const fname = name.toLowerCase().endsWith('.basicauth') ? name : name + '.basicauth';
      try {
        const res = await API.get(`/api/basic-auth/files/${encodeURIComponent(fname)}`);
        $('#ba-file-content').value = res.content || '';
        $('#ba-file-status').textContent = res.exists ? `Loaded ${res.name}.` : `${res.name} does not exist yet; it will be created when you save.`;
        loadedFile = name;
        fileDirty = false;
      } catch (e) { $('#ba-file-status').textContent = e.message; }
    };
    $('#ba-filename').onchange = loadFile;
    const sync = () => {
      const file = $('#ba-source').value === 'file';
      $('#ba-inline').classList.toggle('hidden', file);
      $('#ba-file').classList.toggle('hidden', !file);
      if (file) loadFile();
    };
    $('#ba-source').onchange = sync;
    sync();
    if (!isNew && !canEditFeature('access')) {
      // Inline basic auth permission: only the users of this group can change.
      $('#ba-name').disabled = true;
      $('#ba-source').disabled = true;
      $('#ba-form').insertAdjacentHTML('afterbegin', '<p class="muted small">You can change the users and passwords of this group. Other settings need Access Control edit permission.</p>');
    }
    if (isNew && $('#ba-source').value === 'inline' && ov.$$('.ba-user-row').length === 0) $('#ba-add-user').click();
    $('#ba-cancel').onclick = ov.close;
    $('#ba-form').onsubmit = async (e) => {
      e.preventDefault();
      const payload = { name: $('#ba-name').value.trim(), source_type: $('#ba-source').value };
      if (payload.source_type === 'file') {
        payload.file_name = $('#ba-filename').value.trim();
        if (!payload.file_name) { Toast.show('Enter a file name', 'error'); return; }
        if (fileDirty || loadedFile === null) payload.file_content = $('#ba-file-content').value;
        payload.users = [];
      } else {
        payload.users = Array.from(ov.$$('.ba-user-row')).map((row) => ({
          username: row.querySelector('.ba-user').value.trim(),
          password: row.querySelector('.ba-pass').value,
        })).filter((u) => u.username);
      }
      try {
        if (isNew) await API.post('/api/basic-auth', payload);
        else await API.put(`/api/basic-auth/${g.id}`, payload);
        Toast.show('Group saved (pending apply)', 'success');
        ov.close();
        loadBasicAuthGroups();
        refreshTopbarStatus();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }

  // ========== TLS & DNS-01 ==========
  // DNS-01 providers come from the server's catalogue (internal/models/dnsproviders.go).
  const dnsCatalog = () => (state.caps && Array.isArray(state.caps.dns_catalog) ? state.caps.dns_catalog : []);
  const dnsProviderFields = (id) => ((dnsCatalog().find((p) => p.id === id) || {}).fields || []);

  // ========== Round 9: IP access lists, caddy-security, rate limits, request history ==========
  const ACL_TYPES = [['ip', 'IP addresses / CIDR'], ['file', 'List file(s)'], ['url', 'Downloaded list (URL)'], ['lan', 'LAN / private ranges'], ['host', 'Hostname (DNS)'], ['any', 'Everyone']];
  function aclRuleSummary(r) {
    const t = (ACL_TYPES.find(([k]) => k === r.type) || [r.type, r.type])[1];
    const v = r.type === 'lan' || r.type === 'any' ? '' : `: ${String(r.value || '').split('\n').slice(0, 3).join(', ')}${String(r.value || '').split('\n').length > 3 ? ' …' : ''}`;
    return `<span class="badge ${r.action === 'deny' ? 'badge-danger' : 'badge-accent'}">${r.action === 'deny' ? 'DENY' : 'ALLOW'}</span> <span class="small">${esc(t + v)}</span>`;
  }

  // Download state of an access list's list URLs.
  function aclSourcesHtml(a) {
    const src = a.sources || [];
    if (!src.length) return '';
    return `<ul class="acl-sources small">${src.map((x) => `<li class="acl-source" data-url="${esc(x.url)}"><span class="mono">${esc(x.url.replace(/^https?:\/\//, ''))}</span>
      ${x.cached ? `<span class="badge badge-muted">${formatNum(x.entries || 0)} entries</span> <span class="muted" title="${esc(formatTime(x.fetched_at))}">updated ${esc(relTime(x.fetched_at))}</span>` : '<span class="badge badge-warning">not downloaded</span>'}
      ${x.last_error ? `<span class="badge badge-danger" title="${esc(x.last_error)}">last refresh failed</span>` : ''}</li>`).join('')}</ul>`;
  }

  async function loadAccessLists() {
    const wrap = document.getElementById('acl-list');
    if (!wrap) return;
    try {
      const [all] = await Promise.all([API.get('/api/access-lists'), fetchAccessUsage()]);
      const list = all || [];
      const editable = canEditGlobal();
      if (!list.length) { wrap.innerHTML = '<p class="muted">No IP access lists yet. Create one, then pick it in a host\'s Access Control tab. Existing per-host IP rules can be converted from the host editor.</p>'; return; }
      wrap.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Name</th><th>Rules (checked top to bottom)</th><th>No match</th><th>Denied clients get</th><th>Hosts</th><th></th></tr></thead>
        <tbody>${list.map((a) => `<tr>
          <td><strong>${esc(a.name)}</strong>${a.description ? `<div class="muted small">${esc(a.description)}</div>` : ''}${a.use_client_ip ? '<div><span class="badge badge-muted" title="Matches the client IP from trusted proxies">client_ip</span></div>' : ''}</td>
          <td><ol class="acl-rules">${a.rules.map((r) => `<li>${aclRuleSummary(r)}${r.type === 'host' && !state.caps.remote_host ? ` ${needsBadge('remote_host', false)}` : ''}</li>`).join('') || '<li class="muted">No rules</li>'}</ol>${aclSourcesHtml(a)}</td>
          <td>${a.default_action === 'deny' ? '<span class="badge badge-danger">deny</span>' : '<span class="badge badge-accent">allow</span>'}</td>
          <td class="nowrap">${a.deny_action === 'abort' ? 'Connection closed' : a.deny_action === '404' ? '404 Not Found' : '403 Forbidden'}</td>
          <td>${usageCell('access_list', a.id, a.host_count || 0)}</td>
          <td class="nowrap">${editable ? `${(a.sources || []).length ? `<button class="btn btn-secondary btn-sm acl-refresh" data-id="${a.id}" title="Download the list URLs again now">Refresh lists</button> ` : ''}<button class="btn btn-secondary btn-sm acl-edit" data-id="${a.id}">Edit</button> <button class="btn btn-danger btn-sm acl-del" data-id="${a.id}">Delete</button>` : ''}</td></tr>`).join('')}
        </tbody></table></div>`;
      wrap.querySelectorAll('.acl-edit').forEach((b) => { b.onclick = () => openAccessListModal(list.find((a) => String(a.id) === b.dataset.id), loadAccessLists); });
      wrap.querySelectorAll('.acl-refresh').forEach((b) => {
        b.onclick = async () => {
          b.disabled = true;
          b.textContent = 'Downloading...';
          try {
            const res = await API.post(`/api/access-lists/${b.dataset.id}/refresh`);
            const bad = (res.sources || []).filter((x) => x.last_error);
            Toast.show(bad.length ? `${bad.length} list(s) failed; the previous copy stays in use` : 'Lists downloaded', bad.length ? 'error' : 'success', 7000);
          } catch (e) { Toast.show(e.message, 'error'); }
          loadAccessLists();
          refreshTopbarStatus();
        };
      });
      wrap.querySelectorAll('.acl-del').forEach((b) => {
        b.onclick = async () => {
          const a = list.find((x) => String(x.id) === b.dataset.id);
          if (!await confirmAction(`Delete access list "${a.name}"?${a.host_count ? ` ${a.host_count} host(s) lose these IP rules.` : ''}`)) return;
          try { await API.del(`/api/access-lists/${a.id}`); Toast.show('Access list deleted', 'success'); loadAccessLists(); refreshTopbarStatus(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
    } catch (e) { wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  function aclRuleRow(r, i) {
    const needsHost = !state.caps.remote_host;
    return `<div class="acl-rule" data-i="${i}">
      <span class="acl-num">${i + 1}</span>
      <select class="acl-action">${opt('allow', 'Allow', r.action)}${opt('deny', 'Deny', r.action)}</select>
      <select class="acl-type">${ACL_TYPES.map(([k, l]) => `<option value="${k}" ${r.type === k ? 'selected' : ''} ${k === 'host' && needsHost && r.type !== 'host' ? 'disabled' : ''}>${esc(l)}${k === 'host' && needsHost ? ' (needs caddy-remote-host)' : ''}</option>`).join('')}</select>
      <textarea class="acl-value code-input" rows="2" placeholder="">${esc(r.value || '')}</textarea>
      <label class="acl-refresh-hours small" title="How often the list is downloaded again">Refresh Every <input type="number" class="acl-every input-xs" min="1" max="720" value="${esc(r.refresh_hours || 24)}"> h</label>
      <input type="text" class="acl-comment" placeholder="Note (optional)" value="${esc(r.comment || '')}">
      <span class="acl-btns"><button type="button" class="btn btn-ghost btn-sm acl-up" title="Move up">&uarr;</button><button type="button" class="btn btn-ghost btn-sm acl-down" title="Move down">&darr;</button><button type="button" class="btn btn-ghost btn-sm acl-rm" title="Remove">&times;</button></span>
    </div>`;
  }

  function openAccessListModal(list, onSaved) {
    const isNew = !list;
    const a = list ? JSON.parse(JSON.stringify(list)) : { name: '', description: '', rules: [{ action: 'allow', type: 'lan', value: '', comment: '' }], default_action: 'deny', deny_action: '403', use_client_ip: true };
    const ov = openOverlay(isNew ? 'Add IP access list' : `Edit IP access list: ${esc(a.name)}`, `
      <form id="acl-form">
        <div class="form-row">
          <div class="form-group"><label>Name</label><input type="text" id="acl-name" value="${esc(a.name)}" required placeholder="Office and VPN"></div>
          <div class="form-group"><label>Description <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="acl-desc" value="${esc(a.description || '')}"></div>
        </div>
        <div class="info-banner">Rules are checked from the top. The <strong>first rule that matches</strong> the client decides, so you can mix allow and deny: for example deny a bad range from a list file, then allow the LAN, then deny everyone else.</div>
        <div id="acl-rules"></div>
        <button type="button" class="btn btn-secondary btn-sm" id="acl-add">+ Add rule</button>
        <div class="form-row" style="margin-top:12px">
          <div class="form-group"><label>When No Rule Matches</label><select id="acl-default">${opt('allow', 'Allow the client', a.default_action)}${opt('deny', 'Deny the client', a.default_action)}</select></div>
          <div class="form-group"><label>Denied Clients Get</label><select id="acl-deny">${opt('403', '403 Forbidden', a.deny_action)}${opt('404', '404 Not Found (hide the site)', a.deny_action)}${opt('abort', 'Connection closed', a.deny_action)}</select></div>
        </div>
        <label class="toggle-label block"><input type="checkbox" id="acl-clientip" ${checked(a.use_client_ip)}> Match the real client IP from trusted proxies (<span class="mono">client_ip</span>) instead of the connecting address</label>
        <p class="muted small indent">Use this when Caddy sits behind Cloudflare or another proxy and <em>trusted_proxies</em> is set. Hostname rules then use the forwarded address too.</p>
        <p class="muted small">List files hold one IP or CIDR per line (# comments allowed); relative paths are in the data directory. Hostname rules look the client address up in DNS and need a plugin ${needsBadge('remote_host', state.caps.remote_host)}.
          Changing a list file is picked up automatically: CMDdy re-applies the configuration within a minute.</p>
        <p class="muted small">Downloaded lists (for example from <a href="https://iplists.firehol.org/" target="_blank" rel="noopener">FireHOL IP lists</a>) are saved in <span class="mono">data/blocklists</span> and downloaded again at the chosen interval. A failed or empty download keeps the previous copy in use.</p>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="acl-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${isNew ? 'Create list' : 'Save list'}</button>
        </div>
      </form>`, { sticky: true, large: true });
    const box = ov.$('#acl-rules');
    const readRules = () => Array.from(box.querySelectorAll('.acl-rule')).map((row) => ({
      action: row.querySelector('.acl-action').value, type: row.querySelector('.acl-type').value,
      value: row.querySelector('.acl-value').value, comment: row.querySelector('.acl-comment').value.trim(),
      refresh_hours: row.querySelector('.acl-type').value === 'url' ? Math.max(1, Number(row.querySelector('.acl-every').value) || 24) : 0,
    }));
    const draw = (rules) => {
      box.innerHTML = rules.map(aclRuleRow).join('') || '<p class="muted small">No rules: every client gets the "no match" action.</p>';
      box.querySelectorAll('.acl-rule').forEach((row) => {
        const i = Number(row.dataset.i);
        const typeSel = row.querySelector('.acl-type');
        const val = row.querySelector('.acl-value');
        const sync = () => {
          const t = typeSel.value;
          val.classList.toggle('hidden', t === 'lan' || t === 'any');
          val.placeholder = t === 'file' ? 'blocklist.txt (one file path per line)' : t === 'url' ? 'https://iplists.firehol.org/files/firehol_level1.netset (one URL per line)' : t === 'host' ? 'home.example.org (one hostname per line)' : '203.0.113.0/24\n198.51.100.7';
          row.querySelector('.acl-refresh-hours').classList.toggle('hidden', t !== 'url');
        };
        typeSel.onchange = sync;
        sync();
        row.querySelector('.acl-up').onclick = () => { const r = readRules(); if (i > 0) { [r[i - 1], r[i]] = [r[i], r[i - 1]]; draw(r); } };
        row.querySelector('.acl-down').onclick = () => { const r = readRules(); if (i < r.length - 1) { [r[i + 1], r[i]] = [r[i], r[i + 1]]; draw(r); } };
        row.querySelector('.acl-rm').onclick = () => { const r = readRules(); r.splice(i, 1); draw(r); };
      });
    };
    draw(a.rules || []);
    ov.$('#acl-add').onclick = () => { const r = readRules(); r.push({ action: 'allow', type: 'ip', value: '', comment: '' }); draw(r); };
    ov.$('#acl-cancel').onclick = ov.close;
    ov.$('#acl-form').onsubmit = async (e) => {
      e.preventDefault();
      const payload = {
        name: ov.$('#acl-name').value.trim(), description: ov.$('#acl-desc').value.trim(), rules: readRules(),
        default_action: ov.$('#acl-default').value, deny_action: ov.$('#acl-deny').value, use_client_ip: ov.$('#acl-clientip').checked,
      };
      try {
        const res = isNew ? await API.post('/api/access-lists', payload) : await API.put(`/api/access-lists/${a.id}`, payload);
        Toast.show(isNew ? 'Access list created' : 'Access list saved; hosts using it are pending apply', 'success');
        if (res && (res.warnings || []).length) Toast.show(`Some lists could not be downloaded yet (they are retried): ${res.warnings.join('; ')}`, 'error', 10000);
        ov.close();
        if (onSaved) onSaved();
        refreshTopbarStatus();
        if (!isNew) validateSoon();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }

  // ---------- rate limit zones ----------
  const RL_KEYS = [['ip', 'Each client address'], ['client_ip', 'Each client IP (trusted proxies)'], ['host', 'Whole site'], ['path', 'Each path'], ['global', 'Everyone together'], ['header:Authorization', 'Each Authorization header']];
  function zoneRow(z, i, global) {
    const known = RL_KEYS.some(([k]) => k === (z.key || 'ip'));
    return `<tr class="rl-zone" data-i="${i}">
      <td><input type="text" class="rl-name" value="${esc(z.name || '')}" placeholder="api"></td>
      <td><input type="number" class="rl-events input-xs" min="1" value="${esc(z.events || '')}" placeholder="100"></td>
      <td>${durField(`rl-win-${global ? 'g' : 'h'}-${i}`, z.window_sec || 60, { unit: 's', placeholder: '1m', min: 1 }).replace('dur-input', 'dur-input rl-win input-sm')}</td>
      <td><select class="rl-key">${RL_KEYS.map(([k, l]) => opt(k, l, known ? (z.key || 'ip') : '')).join('')}<option value="custom" ${known ? '' : 'selected'}>Custom placeholder…</option></select>
        <input type="text" class="rl-key-custom mono input-sm ${known ? 'hidden' : ''}" value="${esc(known ? '' : z.key)}" placeholder="{http.request.header.X-Api-Key}"></td>
      <td><textarea class="rl-paths code-input" rows="1" placeholder="all paths">${esc(z.paths || '')}</textarea></td>
      <td><input type="text" class="rl-methods input-sm" value="${esc(z.methods || '')}" placeholder="all"></td>
      ${global ? `<td class="center"><input type="checkbox" class="rl-shared" ${checked(z.shared)} title="One counter for every host instead of one per host"></td><td class="small">${z.name ? usageCell('rate_limit', 'global:' + z.name, null) : ''}</td>` : ''}
      <td><button type="button" class="btn btn-ghost btn-sm rl-rm" title="Remove">&times;</button></td></tr>`;
  }
  // global: the Rate Limits page, whose "+ Add Limit" button sits in the card header.
  function zonesEditorHtml(id, zones, global) {
    return `<div class="table-wrap"><table class="rl-table" id="${id}">
      <thead><tr><th>Name</th><th>Requests</th><th>Per</th><th>Counted for</th><th>Only these paths</th><th>Methods</th>${global ? '<th title="Share one counter across all hosts">Shared</th><th>Used by</th>' : ''}<th></th></tr></thead>
      <tbody>${zones.map((z, i) => zoneRow(z, i, global)).join('')}</tbody></table></div>
      ${global ? '' : `<button type="button" class="btn btn-secondary btn-sm" data-add-zone="${id}">+ Add limit</button>`}`;
  }
  function readZones(root, id) {
    const t = root.querySelector(`#${id}`);
    if (!t) return [];
    return Array.from(t.querySelectorAll('.rl-zone')).map((row) => {
      const ks = row.querySelector('.rl-key').value;
      const win = row.querySelector('.rl-win');
      const w = parseDur(win.value, 's');
      if (Number.isNaN(w)) throw new Error(`Rate limit "${row.querySelector('.rl-name').value}": "${win.value}" is not a duration`);
      return {
        name: row.querySelector('.rl-name').value.trim(), events: Number(row.querySelector('.rl-events').value) || 0, window_sec: w || 0,
        key: ks === 'custom' ? row.querySelector('.rl-key-custom').value.trim() : ks,
        paths: row.querySelector('.rl-paths').value, methods: row.querySelector('.rl-methods').value.trim(),
        shared: Boolean(row.querySelector('.rl-shared') && row.querySelector('.rl-shared').checked),
      };
    });
  }
  function bindZonesEditor(root, id, global) {
    const t = root.querySelector(`#${id}`);
    if (!t) return;
    const bind = () => {
      bindDurInputs(t);
      t.querySelectorAll('.rl-zone').forEach((row) => {
        const ks = row.querySelector('.rl-key');
        ks.onchange = () => row.querySelector('.rl-key-custom').classList.toggle('hidden', ks.value !== 'custom');
        row.querySelector('.rl-rm').onclick = () => { row.remove(); };
      });
    };
    const add = root.querySelector(`[data-add-zone="${id}"]`);
    if (add) add.onclick = () => {
      let zs = [];
      try { zs = readZones(root, id); } catch { /* keep going */ }
      zs.push({ name: `limit${zs.length + 1}`, events: 100, window_sec: 60, key: 'ip' });
      t.querySelector('tbody').innerHTML = zs.map((z, i) => zoneRow(z, i, global)).join('');
      bind();
    };
    bind();
  }

  async function loadRateLimitPane() {
    const wrap = document.getElementById('acc-rl');
    if (!wrap) return;
    const editable = canEditGlobal();
    let s;
    try { [s] = await Promise.all([API.get('/api/ratelimit'), fetchAccessUsage()]); } catch (e) { wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    const ok = state.caps.ratelimit;
    wrap.innerHTML = `${tabPluginBanners(['ratelimit'])}<div class="card" ${needsAttr('ratelimit', ok)}>
      <div class="card-header"><div><h3>Global Rate Limits ${needsBadge('ratelimit', ok)}</h3>
        <p class="muted">Limit how many requests a client can make in a time window. Clients over a limit get <strong>429 Too Many Requests</strong>. Hosts pick "global default", their own limits, both, or none in their Access Control tab.</p></div>
        ${editable && ok ? '<button type="button" class="btn btn-primary btn-sm" data-add-zone="rl-global">+ Add Limit</button>' : ''}</div>
      <form id="rl-form"><fieldset class="plain-fieldset" ${editable && ok ? '' : 'disabled'}>
        <label class="toggle-label block"><input type="checkbox" id="rl-all" ${checked(s.apply_to_all)}> Apply to Every Host on Global Default <button type="button" class="info-btn" data-info="Applies these limits to every HTTP host whose rate limit is set to &quot;global default&quot;." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <p class="muted small indent">Off: only hosts that choose "global limits" use them.</p>
        ${zonesEditorHtml('rl-global', s.zones || [], true)}
        <div class="form-row" style="margin-top:12px">
          <div class="form-group"><label>Jitter (%)</label><input type="number" id="rl-jitter" min="0" max="100" value="${esc(s.jitter_percent || 0)}">
            <p class="muted small">Adds randomness to the Retry-After time so blocked clients don't all come back at once.</p></div>
          <div class="form-group"><label>Clean-Up Interval</label>${durField('rl-sweep', s.sweep_interval_sec || 0, { unit: 's', zero: 'Caddy default (1m)', placeholder: '1m' })}</div>
        </div>
        ${editable && ok ? '<div class="form-actions"><button type="submit" class="btn btn-primary">Save rate limits</button></div>' : ''}
      </fieldset></form></div>`;
    bindZonesEditor(wrap, 'rl-global', true);
    bindDurInputs(wrap);
    const f = document.getElementById('rl-form');
    f.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const payload = { apply_to_all: f.querySelector('#rl-all').checked, zones: readZones(wrap, 'rl-global'),
          jitter_percent: Number(f.querySelector('#rl-jitter').value) || 0, sweep_interval_sec: readDur(wrap, 'rl-sweep') };
        await API.put('/api/ratelimit', payload);
        Toast.show('Rate limits saved; hosts are pending apply', 'success');
        refreshTopbarStatus();
        validateSoon();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }

  // ---------- caddy-security ----------
  const SEC_DRIVERS = [['generic', 'Generic OpenID Connect'], ['google', 'Google'], ['github', 'GitHub'], ['gitlab', 'GitLab'], ['azure', 'Microsoft Entra ID (Azure)'],
    ['okta', 'Okta'], ['discord', 'Discord'], ['facebook', 'Facebook'], ['linkedin', 'LinkedIn'], ['cognito', 'AWS Cognito'], ['nextcloud', 'Nextcloud']];
  async function loadSecurityPane() {
    const wrap = document.getElementById('acc-sec');
    if (!wrap) return;
    let data;
    try { [data] = await Promise.all([API.get('/api/security'), fetchAccessUsage()]); } catch (e) { wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    const cfg = data.config || { portals: [], policies: [] };
    const used = data.policy_hosts || {};
    const admin = isAdmin();
    const ok = state.caps.security;
    const save = async (next, msg) => {
      try {
        const res = await API.put('/api/security', next);
        Toast.show(msg || 'caddy-security saved; hosts are pending apply', 'success');
        refreshTopbarStatus();
        validateSoon();
        loadSecurityPane();
        return res;
      } catch (err) { Toast.show(err.message, 'error', 8000); return null; }
    };
    wrap.innerHTML = `
      ${tabPluginBanners(['security'])}
      <div class="card" ${needsAttr('security', ok)}>
        <div class="card-header"><div><h3>Sign-In Portals ${needsBadge('security', ok)}</h3>
          <p class="muted">A portal is the sign-in page, served on its own hostname (for example <span class="mono">auth.example.com</span>). Users sign in with local accounts or an identity provider (OIDC / OAuth: Google, GitHub, Entra ID, Keycloak, Authentik, Pocket ID...). Make sure the portal's hostname points at this Caddy. Each portal also gets a linked host on Sites &amp; Routes, where it can be switched off or given TLS, access and monitoring settings.</p></div>
          ${admin ? `<button class="btn btn-primary btn-sm" id="sec-add-portal" ${ok ? '' : `disabled ${needsAttr('security', false)}`}>+ Add portal</button>` : ''}</div>
        ${cfg.portals.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Hostname</th><th>Sign-in with</th><th>Cookie domain</th><th>Session</th><th></th></tr></thead><tbody>
          ${cfg.portals.map((p) => `<tr><td><strong>${esc(p.name)}</strong></td><td class="mono">${esc(p.hostname)}</td>
            <td>${p.local_store ? '<span class="badge badge-muted">Local accounts</span> ' : ''}${(p.providers || []).map((x) => `<span class="badge badge-muted">${esc(x.name)}</span>`).join(' ')}</td>
            <td class="mono">${esc(p.cookie_domain || '(portal host only)')}</td><td>${esc(durWords(p.token_lifetime_sec || 3600))}</td>
            <td class="nowrap">${admin ? `<button class="btn btn-secondary btn-sm sec-ep" data-id="${p.id}">Edit</button> <button class="btn btn-danger btn-sm sec-dp" data-id="${p.id}">Delete</button>` : ''}</td></tr>`).join('')}
        </tbody></table></div>` : '<p class="muted">No portals yet.</p>'}
      </div>
      <div class="card" ${needsAttr('security', ok)}>
        <div class="card-header"><div><h3>Authorization Policies ${ok ? '' : needsBadge('security', false)}</h3>
          <p class="muted">A policy decides who may open a host: which roles are allowed and which portal sends them back after sign-in. Pick a policy in a host's Access Control tab under Authentication.</p></div>
          ${admin ? `<button class="btn btn-primary btn-sm" id="sec-add-policy" ${!ok ? `disabled ${needsAttr('security', false)}` : (cfg.portals.length ? '' : 'disabled title="Add a portal first"')}>+ Add policy</button>` : ''}</div>
        ${cfg.policies.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Portal</th><th>Allowed roles</th><th>Options</th><th>Hosts</th><th></th></tr></thead><tbody>
          ${cfg.policies.map((p) => `<tr><td><strong>${esc(p.name)}</strong></td><td>${esc((cfg.portals.find((x) => x.id === p.portal_id) || {}).name || '(missing)')}</td>
            <td class="mono small">${esc(p.allow_roles || 'authp/admin authp/user')}</td>
            <td class="small">${p.validate_bearer ? 'Bearer tokens · ' : ''}${p.inject_headers ? 'User headers to backend' : ''}</td><td>${usageCell('security_policy', p.id, used[p.id] || 0)}</td>
            <td class="nowrap">${admin ? `<button class="btn btn-secondary btn-sm sec-epol" data-id="${p.id}">Edit</button> <button class="btn btn-danger btn-sm sec-dpol" data-id="${p.id}">Delete</button>` : ''}</td></tr>`).join('')}
        </tbody></table></div>` : '<p class="muted">No policies yet.</p>'}
      </div>
      ${admin ? `<div class="card" ${needsAttr('security', ok)}>
        <div class="card-header"><div><h3>Local Accounts ${ok ? '' : needsBadge('security', false)}</h3>
          <p class="muted">Accounts for portals with "local accounts" on, kept in <span class="mono">${esc(data.users_file || '')}</span>. caddy-security creates a <span class="mono">webadmin</span> account with a random password the first time it starts; set a password for it here or add your own accounts. Caddy is reloaded automatically after a change.</p></div>
          <button class="btn btn-primary btn-sm" id="sec-add-user">+ Add Account</button></div>
        <div id="sec-users"><p class="muted">Loading...</p></div>
      </div>
      <div class="card"><details><summary><strong>Advanced: extra lines in the global security block</strong></summary>
        <p class="muted small">Raw caddy-security directives added at the end of the <span class="mono">security { }</span> block, for features this page doesn't cover (LDAP stores, SAML, MFA settings...).</p>
        <textarea id="sec-extra" class="code-input" rows="5">${esc(cfg.extra || '')}</textarea>
        <div class="form-actions"><button class="btn btn-secondary btn-sm" id="sec-extra-save">Save extra lines</button></div></details></div>` : ''}`;
    if (!admin) return;
    const next = () => JSON.parse(JSON.stringify(cfg));
    document.getElementById('sec-add-portal').onclick = () => openPortalModal(null, async (p) => { const n = next(); n.portals.push(p); return save(n, 'Portal saved'); });
    wrap.querySelectorAll('.sec-ep').forEach((b) => { b.onclick = () => openPortalModal(cfg.portals.find((p) => String(p.id) === b.dataset.id), async (p) => { const n = next(); n.portals = n.portals.map((x) => (x.id === p.id ? p : x)); return save(n, 'Portal saved'); }); });
    wrap.querySelectorAll('.sec-dp').forEach((b) => {
      b.onclick = async () => {
        const id = Number(b.dataset.id);
        const pols = cfg.policies.filter((p) => p.portal_id === id);
        if (!await confirmAction(`Delete this portal?${pols.length ? ` Its ${pols.length} polic${pols.length === 1 ? 'y is' : 'ies are'} deleted too and the hosts using them lose sign-in.` : ''}`)) return;
        const n = next();
        n.portals = n.portals.filter((x) => x.id !== id);
        n.policies = n.policies.filter((x) => x.portal_id !== id);
        save(n, 'Portal deleted');
      };
    });
    const addPol = document.getElementById('sec-add-policy');
    if (addPol) addPol.onclick = () => openPolicyModal(null, cfg.portals, async (p) => { const n = next(); n.policies.push(p); return save(n, 'Policy saved'); });
    wrap.querySelectorAll('.sec-epol').forEach((b) => { b.onclick = () => openPolicyModal(cfg.policies.find((p) => String(p.id) === b.dataset.id), cfg.portals, async (p) => { const n = next(); n.policies = n.policies.map((x) => (x.id === p.id ? p : x)); return save(n, 'Policy saved'); }); });
    wrap.querySelectorAll('.sec-dpol').forEach((b) => {
      b.onclick = async () => {
        const id = Number(b.dataset.id);
        if (!await confirmAction(`Delete this policy?${used[id] ? ` ${used[id]} host(s) lose sign-in protection.` : ''}`)) return;
        const n = next();
        n.policies = n.policies.filter((x) => x.id !== id);
        save(n, 'Policy deleted');
      };
    });
    document.getElementById('sec-extra-save').onclick = () => { const n = next(); n.extra = document.getElementById('sec-extra').value; save(n, 'Extra lines saved'); };
    document.getElementById('sec-add-user').onclick = () => openSecUserModal(null);
    loadSecUsers();
  }

  async function loadSecUsers() {
    const wrap = document.getElementById('sec-users');
    if (!wrap) return;
    try {
      const res = await API.get('/api/security/users');
      const users = res.users || [];
      if (!users.length) { wrap.innerHTML = '<p class="muted">No local accounts yet.</p>'; return; }
      wrap.innerHTML = `<div class="table-wrap"><table><thead><tr><th>User</th><th>Email</th><th>Roles</th><th></th></tr></thead><tbody>
        ${users.map((u) => `<tr><td><strong>${esc(u.username)}</strong></td><td>${esc(u.email)}</td><td class="mono small">${esc(u.roles.join(' '))}</td>
          <td class="nowrap"><button class="btn btn-secondary btn-sm su-edit" data-u="${esc(u.username)}">Change</button> <button class="btn btn-danger btn-sm su-del" data-u="${esc(u.username)}">Delete</button></td></tr>`).join('')}
      </tbody></table></div>`;
      wrap.querySelectorAll('.su-edit').forEach((b) => { b.onclick = () => openSecUserModal(users.find((u) => u.username === b.dataset.u)); });
      wrap.querySelectorAll('.su-del').forEach((b) => {
        b.onclick = async () => {
          if (!await confirmAction(`Delete local account "${b.dataset.u}"?`)) return;
          try { const r = await API.post('/api/security/users', { username: b.dataset.u, delete: true }); Toast.show(r.reloaded ? 'Account deleted and Caddy reloaded' : 'Account deleted', 'success'); loadSecUsers(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
    } catch (e) { wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  function openSecUserModal(u) {
    const isNew = !u;
    const ov = openOverlay(isNew ? 'Add local account' : `Edit account: ${esc(u.username)}`, `
      <form id="su-form">
        <div class="form-row">
          <div class="form-group"><label>User Name</label><input type="text" id="su-name" value="${esc(u ? u.username : '')}" ${isNew ? '' : 'readonly'} required minlength="3"></div>
          <div class="form-group"><label>Email</label><input type="email" id="su-email" value="${esc(u ? u.email : '')}"></div>
        </div>
        <div class="form-row">
          <div class="form-group"><label>${isNew ? 'Password' : 'New password'} <span class="muted small">(8+ characters${isNew ? '' : '; blank keeps the current one'})</span></label><input type="password" id="su-pass" autocomplete="new-password" ${isNew ? 'required minlength="8"' : ''}></div>
          <div class="form-group"><label>Roles <button type="button" class="info-btn" data-info="One per line" aria-label="More information" aria-expanded="false">&#9432;</button></label><textarea id="su-roles" rows="3" class="lines-input code-input" placeholder="authp/user">${esc(u ? u.roles.join('\n') : 'authp/user')}</textarea>
            <p class="muted small">authp/admin can manage the portal; policies allow authp/admin and authp/user by default.</p></div>
        </div>
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="su-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Create account' : 'Save account'}</button></div>
      </form>`, { sticky: true });
    ov.$('#su-cancel').onclick = ov.close;
    ov.$('#su-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await API.post('/api/security/users', { username: ov.$('#su-name').value.trim(), email: ov.$('#su-email').value.trim(), password: ov.$('#su-pass').value, roles: ov.$('#su-roles').value.split(/[\s,]+/).filter(Boolean) });
        Toast.show(r.reloaded ? 'Account saved and Caddy reloaded' : 'Account saved. It is used the next time Caddy starts.', 'success');
        ov.close();
        loadSecUsers();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  function idpRow(x, i) {
    return `<div class="idp-row fieldset" data-i="${i}">
      <div class="form-row">
        <div class="form-group"><label>Name</label><input type="text" class="idp-name" value="${esc(x.name || '')}" placeholder="keycloak"></div>
        <div class="form-group"><label>Type</label><select class="idp-driver">${SEC_DRIVERS.map(([k, l]) => opt(k, l, x.driver || 'generic')).join('')}</select></div>
        <div class="form-group"><label>Realm <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" class="idp-realm" value="${esc(x.realm || '')}" placeholder="same as type"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Client ID</label><input type="text" class="idp-cid" value="${esc(x.client_id || '')}"></div>
        <div class="form-group"><label>Client Secret</label><input type="password" class="idp-secret" value="${esc(x.client_secret || '')}" autocomplete="new-password"></div>
        <div class="form-group"><label>Scopes</label><input type="text" class="idp-scopes" value="${esc(x.scopes || '')}" placeholder="openid email profile"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Discovery URL <button type="button" class="info-btn" data-info="The metadata URL." aria-label="More information" aria-expanded="false">&#9432;</button> <span class="muted small">(generic OIDC)</span></label><input type="text" class="idp-meta mono" value="${esc(x.metadata_url || '')}" placeholder="https://idm.example.com/.well-known/openid-configuration"></div>
        <div class="form-group"><label>Domain / Tenant <button type="button" class="info-btn" data-info="Entra ID, GitLab, Okta" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" class="idp-domain" value="${esc(x.domain_name || '')}"></div>
      </div>
      <div class="form-group"><label>Extra Lines <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button></label><textarea class="idp-extra code-input" rows="1">${esc(x.extra || '')}</textarea></div>
      <button type="button" class="btn btn-danger btn-sm idp-rm">Remove provider</button>
    </div>`;
  }

  function openPortalModal(portal, onSave) {
    const isNew = !portal;
    const p = portal ? JSON.parse(JSON.stringify(portal)) : { id: 0, name: '', hostname: '', cookie_domain: '', token_lifetime_sec: 3600, local_store: true, user_role: 'authp/user', admin_emails: '', providers: [], extra: '' };
    const ov = openOverlay(isNew ? 'Add sign-in portal' : `Edit portal: ${esc(p.name)}`, `
      <form id="sp-form">
        <div class="form-row">
          <div class="form-group"><label>Name</label><input type="text" id="sp-name" value="${esc(p.name)}" required placeholder="Main"></div>
          <div class="form-group"><label>Portal Hostname</label><input type="text" id="sp-host" value="${esc(p.hostname)}" required placeholder="auth.example.com"></div>
        </div>
        <div class="form-row">
          <div class="form-group"><label>Cookie Domain <button type="button" class="info-btn" data-info="Share the sign-in with subdomains" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="sp-cookie" value="${esc(p.cookie_domain || '')}" placeholder="example.com"></div>
          <div class="form-group"><label>Stay Signed in For</label>${durField('sp-life', p.token_lifetime_sec || 3600, { unit: 's', min: 60 })}</div>
        </div>
        <label class="toggle-label block"><input type="checkbox" id="sp-local" ${checked(p.local_store)}> Local Accounts <button type="button" class="info-btn" data-info="User name and password sign-in, managed below on this page." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <div class="form-row">
          <div class="form-group"><label>Default Role <button type="button" class="info-btn" data-info="The role every signed-in user gets." aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="sp-role" class="mono" value="${esc(p.user_role || 'authp/user')}"></div>
          <div class="form-group"><label>Admin Emails <button type="button" class="info-btn" data-info="Get authp/admin; one per line" aria-label="More information" aria-expanded="false">&#9432;</button></label><textarea id="sp-admins" class="code-input" rows="2">${esc(p.admin_emails || '')}</textarea></div>
        </div>
        <h4>Identity Providers</h4>
        <div id="sp-idps"></div>
        <button type="button" class="btn btn-secondary btn-sm" id="sp-add-idp">+ Add identity provider</button>
        <p class="muted small">Register <span class="mono">https://&lt;portal hostname&gt;/oauth2/&lt;realm&gt;/authorization-code-callback</span> as the redirect URL with the provider. Caddy checks the discovery URL when it loads the configuration, so the provider has to be reachable.</p>
        <details ${p.extra ? 'open' : ''}><summary>Extra portal lines</summary><textarea id="sp-extra" class="code-input" rows="3" placeholder="ui {&#10;  theme basic&#10;}">${esc(p.extra || '')}</textarea></details>
        ${!isNew ? '<p class="muted small">The signing key was generated automatically and is kept.</p>' : '<p class="muted small">A random signing key is generated when you save.</p>'}
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="sp-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Create portal' : 'Save portal'}</button></div>
      </form>`, { sticky: true, large: true });
    bindDurInputs(ov.el);
    const box = ov.$('#sp-idps');
    const readIdps = () => Array.from(box.querySelectorAll('.idp-row')).map((r) => ({
      name: r.querySelector('.idp-name').value.trim(), driver: r.querySelector('.idp-driver').value, realm: r.querySelector('.idp-realm').value.trim(),
      client_id: r.querySelector('.idp-cid').value.trim(), client_secret: r.querySelector('.idp-secret').value, scopes: r.querySelector('.idp-scopes').value.trim(),
      metadata_url: r.querySelector('.idp-meta').value.trim(), domain_name: r.querySelector('.idp-domain').value.trim(), extra: r.querySelector('.idp-extra').value,
    }));
    const draw = (list) => {
      box.innerHTML = list.map(idpRow).join('');
      box.querySelectorAll('.idp-rm').forEach((b, i) => { b.onclick = () => { const l = readIdps(); l.splice(i, 1); draw(l); }; });
    };
    draw(p.providers || []);
    ov.$('#sp-add-idp').onclick = () => { const l = readIdps(); l.push({ name: `provider${l.length + 1}`, driver: 'generic' }); draw(l); };
    ov.$('#sp-cancel').onclick = ov.close;
    ov.$('#sp-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const out = { ...p, name: ov.$('#sp-name').value.trim(), hostname: ov.$('#sp-host').value.trim(), cookie_domain: ov.$('#sp-cookie').value.trim(),
          token_lifetime_sec: readDur(ov.el, 'sp-life'), local_store: ov.$('#sp-local').checked, user_role: ov.$('#sp-role').value.trim(),
          admin_emails: ov.$('#sp-admins').value, providers: readIdps(), extra: ov.$('#sp-extra').value };
        if (await onSave(out)) ov.close();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  function openPolicyModal(policy, portals, onSave) {
    const isNew = !policy;
    const p = policy ? { ...policy } : { id: 0, name: '', portal_id: portals[0] ? portals[0].id : 0, allow_roles: 'authp/admin authp/user', validate_bearer: false, inject_headers: true, extra: '' };
    const ov = openOverlay(isNew ? 'Add authorization policy' : `Edit policy: ${esc(p.name)}`, `
      <form id="spol-form">
        <div class="form-row">
          <div class="form-group"><label>Name</label><input type="text" id="spol-name" value="${esc(p.name)}" required placeholder="Family"></div>
          <div class="form-group"><label>Portal <button type="button" class="info-btn" data-info="Where visitors sign in." aria-label="More information" aria-expanded="false">&#9432;</button></label><select id="spol-portal" data-search>${portals.map((x) => opt(x.id, `${x.name} (${x.hostname})`, p.portal_id)).join('')}</select></div>
        </div>
        <div class="form-group"><label>Allowed Roles <button type="button" class="info-btn" data-info="One per line" aria-label="More information" aria-expanded="false">&#9432;</button></label><textarea id="spol-roles" rows="3" class="lines-input code-input" placeholder="authp/admin&#10;authp/user">${esc(toLines(p.allow_roles, true))}</textarea></div>
        <label class="toggle-label block"><input type="checkbox" id="spol-bearer" ${checked(p.validate_bearer)}> Accept Bearer Tokens <button type="button" class="info-btn" data-info="Also accept tokens in the Authorization: Bearer header, for apps and scripts." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <label class="toggle-label block"><input type="checkbox" id="spol-inject" ${checked(p.inject_headers)}> Pass Signed-In User to Backend <button type="button" class="info-btn" data-info="Adds the X-Token-User-Name, X-Token-User-Email and X-Token-User-Roles headers." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <details ${p.extra ? 'open' : ''}><summary>Extra policy lines</summary><textarea id="spol-extra" class="code-input" rows="3" placeholder="acl rule {&#10;  comment allow guests&#10;  match role guest&#10;  allow&#10;}">${esc(p.extra || '')}</textarea></details>
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="spol-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Create policy' : 'Save policy'}</button></div>
      </form>`, { sticky: true, large: true });
    ov.$('#spol-cancel').onclick = ov.close;
    ov.$('#spol-form').onsubmit = async (e) => {
      e.preventDefault();
      const out = { ...p, name: ov.$('#spol-name').value.trim(), portal_id: Number(ov.$('#spol-portal').value), allow_roles: ov.$('#spol-roles').value.split(/[\s,]+/).filter(Boolean).join(' '),
        validate_bearer: ov.$('#spol-bearer').checked, inject_headers: ov.$('#spol-inject').checked, extra: ov.$('#spol-extra').value };
      if (await onSave(out)) ov.close();
    };
  }

  // ---------- request history ----------
  const REQ_CATS = {
    permitted: 'Permitted', client_error: 'Client error (4xx)', server_error: 'Server error (5xx)', auth: 'Sign-in required', outage: 'Backend down page', maintenance: 'Maintenance page',
    blocked_fail2ban: 'Blocked: fail2ban', blocked_crowdsec: 'Blocked: CrowdSec', blocked_lan: 'Blocked: LAN only', blocked_ip: 'Blocked: IP rule',
    blocked_acl: 'Blocked: access list', blocked_geoip: 'Blocked: GeoIP', blocked_ratelimit: 'Blocked: rate limit', blocked_other: 'Blocked: other',
  };
  const reqCatLabel = (c) => REQ_CATS[c] || c;
  function reqCatBadge(c) {
    const cls = c === 'permitted' ? 'badge-accent' : c.startsWith('blocked_') ? 'badge-danger' : (c === 'auth' ? 'badge-muted' : 'badge-warning');
    return `<span class="badge ${cls}">${esc(reqCatLabel(c))}</span>`;
  }
  function reqCatChecks(prefix, selected) {
    const sel = new Set(selected || Object.keys(REQ_CATS));
    return `<div class="cat-checks">${Object.keys(REQ_CATS).map((c) => `<label class="toggle-label"><input type="checkbox" class="${prefix}-cat" value="${c}" ${checked(sel.has(c))}> ${esc(reqCatLabel(c))}</label>`).join('')}</div>`;
  }
  const readCats = (root, prefix) => Array.from(root.querySelectorAll(`.${prefix}-cat:checked`)).map((x) => x.value);

  // ========== Single sign-on for CMDdy (OIDC / SAML) ==========
  async function loadSSOPane() {
    const pane = document.getElementById('sso-pane');
    if (!pane) return;
    let d;
    try { d = await API.get('/api/settings/sso'); } catch (e) {
      pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const roleSel = (name, v) => `<select data-f="${name}">${['viewer', 'editor', 'admin'].map((r) => `<option value="${r}"${v === r ? ' selected' : ''}>${r}</option>`).join('')}</select>`;
    const provHtml = (p, i) => {
      const saml = p.type === 'saml';
      const maps = (p.role_mappings || []).map((m) => `${m.group} = ${m.role}`).join('\n');
      return `<div class="card sso-prov" data-i="${i}">
        <div class="card-header"><h3>${esc(p.name || p.id || 'New provider')} <span class="badge">${saml ? 'SAML 2.0' : 'OpenID Connect'}</span></h3>
          <div class="btn-row"><button type="button" class="btn btn-secondary btn-sm sso-check" ${p.id && d.providers.some((x) => x.id === p.id) ? '' : 'disabled title="Save first"'}>Test</button><button type="button" class="btn btn-danger btn-sm sso-del">Remove</button></div></div>
        <div class="form-row">
          <div class="form-group"><label>Button Label</label><input type="text" data-f="name" value="${esc(p.name || '')}" placeholder="Company account"></div>
          <div class="form-group"><label>ID <button type="button" class="info-btn" data-info="Used in URLs." aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" data-f="id" value="${esc(p.id || '')}" placeholder="okta" pattern="[a-z0-9][a-z0-9-]*"></div>
          <div class="form-group"><label class="toggle-label"><input type="checkbox" data-f="enabled"${p.enabled ? ' checked' : ''}> Enabled</label></div>
        </div>
        ${saml ? `
        <p class="muted small">Give your identity provider CMDdy's metadata: <span class="mono">${esc(p.metadata_url || `${d.base}/api/sso/<id>/metadata`)}</span> (reply address <span class="mono">${esc(p.acs_url || `${d.base}/api/sso/<id>/acs`)}</span>).</p>
        <div class="form-group"><label>IdP Metadata URL</label><input type="url" data-f="idp_metadata_url" value="${esc(p.idp_metadata_url || '')}" placeholder="https://idp.example.com/metadata"></div>
        <div class="form-group"><label>…Or IdP Metadata XML</label><textarea data-f="idp_metadata_xml" rows="3" class="mono small">${esc(p.idp_metadata_xml || '')}</textarea></div>
        <div class="form-row"><div class="form-group"><label>Username Attribute</label><input type="text" data-f="username_claim" value="${esc(p.username_claim || '')}" placeholder="NameID"></div>
          <div class="form-group"><label>Groups Attribute</label><input type="text" data-f="groups_claim" value="${esc(p.groups_claim || '')}" placeholder="groups / memberOf"></div></div>` : `
        <p class="muted small">Register CMDdy at your provider as a web application with the redirect URI <span class="mono">${esc(p.callback_url || `${d.base}/api/sso/<id>/callback`)}</span>.</p>
        <div class="form-group"><label>Issuer URL</label><input type="url" data-f="issuer" value="${esc(p.issuer || '')}" placeholder="https://accounts.google.com"></div>
        <div class="form-row"><div class="form-group"><label>Client ID</label><input type="text" data-f="client_id" value="${esc(p.client_id || '')}"></div>
          <div class="form-group"><label>Client Secret</label><input type="password" data-f="client_secret" value="${esc(p.client_secret || '')}" autocomplete="new-password" placeholder="${p.has_secret ? 'unchanged' : ''}"></div></div>
        <div class="form-row"><div class="form-group"><label>Extra Scopes</label><input type="text" data-f="scopes" value="${esc(p.scopes || '')}" placeholder="profile email groups"></div>
          <div class="form-group"><label>Username Claim</label><input type="text" data-f="username_claim" value="${esc(p.username_claim || '')}" placeholder="preferred_username, then email"></div>
          <div class="form-group"><label>Groups Claim</label><input type="text" data-f="groups_claim" value="${esc(p.groups_claim || '')}" placeholder="groups"></div></div>`}
        <div class="form-row">
          <div class="form-group"><label class="toggle-label"><input type="checkbox" data-f="auto_create"${p.auto_create ? ' checked' : ''}> Create Account on First Sign-In</label></div>
          <div class="form-group"><label>Role of New Accounts</label>${roleSel('default_role', p.default_role || 'viewer')}</div>
        </div>
        <div class="form-row">
          <div class="form-group"><label>Allowed Groups <button type="button" class="info-btn" data-info="Only these groups may sign in." aria-label="More information" aria-expanded="false">&#9432;</button> <span class="muted small">(one per line; empty = everyone)</span></label><textarea data-f="allowed_groups" rows="2">${esc(p.allowed_groups || '')}</textarea></div>
          <div class="form-group"><label>Group → Role Mapping <span class="muted small">(one per line, e.g. <span class="mono">cmddy-admins = admin</span>; first match sets the role at every sign-in)</span></label><textarea data-f="role_mappings" rows="2">${esc(maps)}</textarea></div>
        </div>
        <div class="sso-check-out"></div>
      </div>`;
    };
    let provs = d.providers.map((p) => ({ ...p }));
    const render = () => {
      pane.innerHTML = `<div class="card"><div class="card-header"><div><h3>Single Sign-On</h3>
          <p class="muted small">Let people sign in to CMDdy with your identity provider (OpenID Connect: Google, Microsoft Entra ID, Okta, Authentik, Keycloak...; or SAML 2.0). Accounts are matched by username. Your provider's own MFA applies. The config.yaml superuser always signs in with its password.</p></div></div>
        <div class="form-row"><div class="form-group"><label>CMDdy Public URL <span class="muted small">(empty = the address in the browser, now ${esc(d.base)})</span></label><input type="url" id="sso-public" value="${esc(d.public_url || '')}" placeholder="https://cmddy.example.com"></div>
          <div class="form-group"><label class="toggle-label"><input type="checkbox" id="sso-hidepw"${d.hide_password_login ? ' checked' : ''}> Hide Password Form <button type="button" class="info-btn" data-info="Hides the password form on the sign-in page." aria-label="More information" aria-expanded="false">&#9432;</button> <span class="muted small">(still at /#password)</span></label></div></div></div>
        ${provs.map(provHtml).join('')}
        <div class="form-actions"><button type="button" class="btn btn-secondary" id="sso-add-oidc">Add OpenID Connect provider</button><button type="button" class="btn btn-secondary" id="sso-add-saml">Add SAML provider</button>
          <button type="button" class="btn btn-primary" id="sso-save">Save single sign-on</button></div>`;
      const collect = () => {
        pane.querySelectorAll('.sso-prov').forEach((card) => {
          const p = provs[Number(card.dataset.i)];
          card.querySelectorAll('[data-f]').forEach((el) => {
            const f = el.dataset.f;
            if (el.type === 'checkbox') p[f] = el.checked;
            else if (f === 'role_mappings') {
              p.role_mappings = el.value.split('\n').map((l) => l.split('=')).filter((x) => x.length === 2 && x[0].trim()).map(([g, r]) => ({ group: g.trim(), role: r.trim().toLowerCase() }));
            } else p[f] = el.value;
          });
        });
      };
      pane.querySelector('#sso-add-oidc').onclick = () => { collect(); provs.push({ type: 'oidc', id: '', name: '', enabled: true, default_role: 'viewer' }); render(); };
      pane.querySelector('#sso-add-saml').onclick = () => { collect(); provs.push({ type: 'saml', id: '', name: '', enabled: true, default_role: 'viewer' }); render(); };
      pane.querySelectorAll('.sso-del').forEach((b) => {
        b.onclick = async () => {
          if (!await confirmAction('Remove this provider? Click Save to make it final.')) return;
          collect(); provs.splice(Number(b.closest('.sso-prov').dataset.i), 1); render();
        };
      });
      pane.querySelectorAll('.sso-check').forEach((b) => {
        b.onclick = async () => {
          const card = b.closest('.sso-prov');
          const out = card.querySelector('.sso-check-out');
          const p = provs[Number(card.dataset.i)];
          out.innerHTML = '<p class="muted small">Checking...</p>';
          try {
            const r = await API.post(`/api/settings/sso/${encodeURIComponent(p.id)}/check`, {});
            out.innerHTML = r.ok ? `<p class="small"><span class="badge badge-accent">OK</span> ${esc(r.detail)}</p>` : `<p class="form-error">${esc(r.error)}</p>`;
          } catch (e) { out.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
        };
      });
      pane.querySelector('#sso-save').onclick = async () => {
        collect();
        try {
          d = await API.put('/api/settings/sso', { public_url: pane.querySelector('#sso-public').value, hide_password_login: pane.querySelector('#sso-hidepw').checked, providers: provs });
          provs = d.providers.map((p) => ({ ...p }));
          Toast.show('Single sign-on saved', 'success');
          render();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
    };
    render();
  }

  // ========== Web UI (HTTPS certificate) ==========
  async function loadWebUIPane() {
    const pane = document.getElementById('webui-pane');
    if (!pane) return;
    let t;
    try { t = await API.get('/api/ui-tls'); } catch (e) {
      pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div><div id="site-list-card"></div>`;
      loadSiteListCard(pane.querySelector('#site-list-card'));
      return;
    }
    let body;
    if (!t.https) {
      body = `<p>The web UI is served over plain HTTP (<span class="mono">ui_tls: off</span> in config.yaml).</p>
        <p class="muted small">Remove that line (or set it to <span class="mono">auto</span>) and restart CMDdy to serve the web UI over HTTPS with a certificate from CMDdy's own local CA, or set <span class="mono">tls_cert_file</span> and <span class="mono">tls_key_file</span> to use your own certificate.</p>`;
    } else {
      const names = (t.names || []).map((n) => `<span class="badge">${esc(n)}</span>`).join(' ');
      const rows = [
        ['Certificate', esc(t.subject || '')],
        ['Valid for', names],
        ['Expires', esc(formatTime(t.not_after))],
      ];
      if (t.mode === 'auto') rows.push(['Local CA fingerprint (SHA-256)', `<span class="mono small">${esc(t.ca_fingerprint || '')}</span>`]);
      else rows.push(['Certificate file', `<span class="mono small">${esc(t.cert_file || '')}</span>`]);
      body = `<p>The web UI is served over HTTPS. Plain-HTTP requests to the same port are redirected.</p>
        <table class="table kv-table"><tbody>${rows.map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('')}</tbody></table>
        ${t.mode === 'auto' ? `<p class="muted small">The certificate is issued by CMDdy's own local CA, made on first start in <span class="mono">data/ui-tls</span>. It covers this machine's names and addresses and is renewed automatically (also when an address changes). Browsers warn until the CA is trusted: download it, check that the fingerprint matches the one above, and add it to the trusted root authorities of the computers you use CMDdy from.</p>
        <div class="form-actions"><a class="btn btn-primary" href="/ui-ca.crt" download="cmddy-local-ca.crt">Download local CA certificate</a></div>
        <p class="muted small">To use your own certificate instead, set <span class="mono">tls_cert_file</span> and <span class="mono">tls_key_file</span> in config.yaml. CMDdy reloads those files when they change.</p>`
    : '<p class="muted small">This certificate comes from <span class="mono">tls_cert_file</span> / <span class="mono">tls_key_file</span> in config.yaml and is reloaded when the files change on disk.</p>'}`;
    }
    pane.innerHTML = `<div class="card"><div class="card-header"><h3>Web UI Connection</h3></div>${body}</div><div id="site-list-card"></div>`;
    loadSiteListCard(pane.querySelector('#site-list-card'));
  }

  // Settings > Web UI: which parts of each host the Sites & Routes list shows. The
  // selection box, name, health badge and buttons are always shown.
  const SITE_LIST_PARTS = [
    ['notes', 'Notes'], ['badges', 'Badges (status, tags, TLS, access...)'], ['ports', 'Ports'], ['type', 'Host type'],
    ['destination', 'Destination (upstream arrow or root folder)'], ['stats', 'Quick stats bar'],
  ];
  async function loadSiteListCard(box) {
    if (!box) return;
    const s = await API.get('/api/site-list').catch(() => ({}));
    const editable = canEditGlobal();
    box.innerHTML = `<div class="card" id="site-list-settings"><div class="card-header"><div><h3>Sites &amp; Routes List</h3>
        <p class="muted">What each host in the Sites &amp; Routes list shows. The selection box, name, health badge and buttons are always shown.</p></div></div>
      <fieldset class="plain-fieldset" ${editable ? '' : 'disabled'}>
        <div class="check-grid">${SITE_LIST_PARTS.map(([k, l]) => `<label class="toggle-label"><input type="checkbox" class="sl-opt" data-k="${k}" ${checked(s[k] !== false)}> ${l}</label>`).join('')}</div>
        <label class="toggle-label block"><input type="checkbox" class="sl-opt" data-k="routes" ${checked(Boolean(s.routes))}> Show Nested Routes <button type="button" class="info-btn" data-info="Shows nested routes under their host, with the parts chosen above. Routes longer than 24 characters are shortened." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        ${editable ? '<div class="form-actions"><button type="button" class="btn btn-primary" id="sl-save">Save list options</button></div>' : ''}
      </fieldset></div>`;
    const save = box.querySelector('#sl-save');
    if (save) {
      save.onclick = async () => {
        const body = {};
        box.querySelectorAll('.sl-opt').forEach((c) => { body[c.dataset.k] = c.checked; });
        try { await API.put('/api/settings/site-list', body); Toast.show('Sites & Routes list options saved', 'success'); } catch (e) { Toast.show(e.message, 'error'); }
      };
    }
  }

  // ========== Statistics API ==========
  const STATS_TYPE_LABELS = {
    caddy: ['Caddy status', 'running, uptime, pending changes, host counts'],
    traffic: ['Traffic', 'requests, open connections, bandwidth in / out / total'],
    performance: ['Performance', 'average latency, memory, goroutines, CPU time'],
    health: ['Backend health', 'checked backends up / down / unknown, names of down hosts'],
    threats: ['Threat blocking', 'active bans, bans in 24 h, blocked requests, sign-in failures'],
    requests: ['Request history (24 h)', 'total, permitted, blocked, 4xx / 5xx, average and p95 response time'],
    certificates: ['Certificates', 'total, expiring, expired, next expiry'],
    tunnel: ['SSH tunnel', 'state, uptime, round trip, reconnects, open connections, traffic'],
  };
  const statsTypeLabel = (t) => (STATS_TYPE_LABELS[t] || [t])[0];
  const HOST_STATS_DESC = {
    traffic: 'requests, bandwidth, last access',
    performance: 'average latency, server errors (5xx)',
    health: 'backend state, response time, last error',
    requests: 'last 24 h: total, permitted, blocked, 4xx / 5xx, response times',
    threats: 'blocked requests, sign-in failures',
  };

  async function loadStatsApiPane() {
    const wrap = document.getElementById('statsapi-pane');
    if (!wrap) return;
    if (!isAdmin()) { wrap.innerHTML = '<div class="card"><p class="muted">Only admins can manage the statistics API.</p></div>'; return; }
    let d;
    try { d = await API.get('/api/settings/stats-api'); } catch (e) { wrap.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    let hosts = [];
    try { hosts = await API.get('/api/hosts'); } catch { /* examples fall back to an id */ }
    const base = `${window.location.origin}${d.path}`;
    const tok = d.token_shown || '';
    const sampleHost = (hosts || []).find((x) => x.enabled) || (hosts || [])[0];
    const hostRef = sampleHost ? encodeURIComponent(String(sampleHost.hostnames || '').split(/[\s,]+/)[0] || sampleHost.id) : '1';
    const url = (extra) => `${base}?token=${tok}${extra}`;
    const examples = [
      ['Everything (global totals and every host)', url('')],
      ['Global only', url('&scope=global')],
      [`One host${sampleHost ? ` (${sampleHost.name})` : ''}: by hostname, name or id`, url(`&host=${hostRef}`)],
      ['Only performance', url('&types=performance')],
      ['Only total bandwidth and requests', url('&scope=global&types=traffic')],
      ['Traffic of every host, no global totals', url('&scope=hosts&types=traffic')],
      ['Several groups', url('&scope=global&types=health,certificates,tunnel')],
      ['Prometheus text format (same options work)', `${base}/metrics?token=${tok}`],
    ];
    const typeBoxes = (list, cur, cls, desc) => list.map((t) => `<label class="toggle-label block"><input type="checkbox" class="${cls}" value="${t}" ${checked(cur[t])}> ${esc(statsTypeLabel(t))} <span class="muted small">${esc(desc(t))}</span></label>`).join('');
    wrap.innerHTML = `<div class="card">
      <div class="card-header"><div><h3>Statistics API</h3>
        <p class="muted">The statistics are part of the CMDdy API at <span class="mono">${esc(d.path)}</span> (see Account &gt; API reference). Any personal API token with the Dashboard scope can read them. For tools such as Home Assistant, Grafana or Homepage you can also turn on a <b>global read-only key</b> below: it reads only the statistics groups chosen here, never any other part of the API, and can't change anything.</p></div></div>
      <label class="toggle-label block"><input type="checkbox" id="sa-enabled" ${checked(d.enabled)}> Global Read-Only Statistics Key</label>
      <div class="form-row">
        <fieldset class="fieldset"><legend>Global Statistics</legend>${typeBoxes(d.all_types, d.types || {}, 'sa-type', (t) => (STATS_TYPE_LABELS[t] || ['', ''])[1])}</fieldset>
        <fieldset class="fieldset"><legend>Per-Host Statistics</legend>${typeBoxes(d.all_host_types, d.host_types || {}, 'sa-htype', (t) => HOST_STATS_DESC[t] || '')}
          <p class="muted small">Each host can follow these, share only some, or be left out: host editor → Notes &amp; Security → Statistics API.</p></fieldset>
      </div>
      <div class="form-group"><label>Only Allow These Addresses <button type="button" class="info-btn" data-info="Optional, one IP or CIDR per line" aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <textarea id="sa-ips" rows="2" class="code-input" placeholder="192.168.1.20&#10;10.0.0.0/8">${esc(d.allowed_ips || '')}</textarea></div>
      <div class="form-actions"><button type="button" class="btn btn-primary" id="sa-save">Save statistics API settings</button>
        ${d.token_set ? '<button type="button" class="btn btn-secondary" id="sa-newtoken">Make a new token</button>' : ''}</div>
    </div>
    ${d.token_set ? `<div class="card"><div class="card-header"><div><h3>How to Call It</h3>
        <p class="muted">${d.enabled ? '' : '<b>The global key is off</b>: turn it on above for these to work. '}Treat the token like a password: anyone with it can read these statistics. It can also be sent as a header (<span class="mono">Authorization: Bearer &lt;token&gt;</span> or <span class="mono">X-API-Token</span>) so it stays out of logs.</p></div></div>
      <div class="form-group"><label>Token</label><div class="copy-row"><input type="text" readonly class="mono" id="sa-token" value="${esc(tok)}"><button type="button" class="btn btn-secondary btn-sm sa-copy" data-copy="${esc(tok)}">Copy</button></div></div>
      <div class="table-wrap"><table class="data-table compact sa-examples"><thead><tr><th>What</th><th>URL</th><th></th></tr></thead><tbody>
        ${examples.map(([what, u]) => `<tr><td>${esc(what)}</td><td class="mono small sa-url">${esc(u)}</td><td><button type="button" class="btn btn-ghost btn-xs sa-copy" data-copy="${esc(u)}">Copy</button></td></tr>`).join('')}
      </tbody></table></div>
      <p class="muted small">Parameters: <span class="mono">scope</span> = all (default), global or hosts · <span class="mono">host</span> = hostname, host name or id (comma-separated for several; on its own it returns just those hosts) · <span class="mono">types</span> = ${esc([...new Set([...d.all_types, ...d.all_host_types])].join(', '))} (comma-separated). Groups you turned off above are never returned.</p>
      <p class="muted small">With a header instead of the URL token: <span class="mono">curl -H "Authorization: Bearer ${esc(tok)}" "${esc(base)}?scope=global"</span></p>
      <p class="muted small">Prometheus scrape job: <span class="mono">- job_name: cmddy &nbsp; metrics_path: ${esc(new URL(base).pathname)}/metrics &nbsp; authorization: { credentials: ${esc(tok)} } &nbsp; static_configs: [{ targets: ['${esc(window.location.host)}'] }]</span>${window.location.protocol === 'https:' ? ' (add scheme: https)' : ''}</p>
      <div class="btn-row"><button type="button" class="btn btn-secondary btn-sm" id="sa-try">Try "Global only" now</button></div>
      <pre class="log-viewer output-pre hidden" id="sa-out"></pre>
    </div>` : ''}`;
    wrap.querySelectorAll('.sa-copy').forEach((b) => {
      b.onclick = async () => {
        try { await window.navigator.clipboard.writeText(b.dataset.copy); Toast.show('Copied', 'success'); } catch { Toast.show('Copy failed: select the text and copy it', 'error'); }
      };
    });
    const pick = (cls) => Object.fromEntries([...wrap.querySelectorAll(`.${cls}`)].map((c) => [c.value, c.checked]));
    wrap.querySelector('#sa-save').onclick = async () => {
      try {
        await API.put('/api/settings/stats-api', { enabled: wrap.querySelector('#sa-enabled').checked, types: pick('sa-type'), host_types: pick('sa-htype'), allowed_ips: wrap.querySelector('#sa-ips').value });
        Toast.show('Statistics API settings saved', 'success');
        loadStatsApiPane();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
    const nt = wrap.querySelector('#sa-newtoken');
    if (nt) {
      nt.onclick = async () => {
        if (!await confirmAction('Make a new token? The current one stops working, so update every tool that uses it.')) return;
        try { await API.post('/api/settings/stats-api/token', {}); Toast.show('New token made', 'success'); loadStatsApiPane(); } catch (err) { Toast.show(err.message, 'error'); }
      };
    }
    const tr = wrap.querySelector('#sa-try');
    if (tr) {
      tr.onclick = async () => {
        const out = wrap.querySelector('#sa-out');
        out.classList.remove('hidden');
        out.textContent = 'Loading...';
        try {
          const res = await fetch(`${d.path}?scope=global`, { headers: { Authorization: `Bearer ${tok}` }, credentials: 'omit' });
          out.textContent = `HTTP ${res.status}\n${await res.text()}`;
        } catch (err) { out.textContent = err.message; }
      };
    }
  }

  // ========== Public status page ==========
  // A host's entry on the status page (the only host settings edited from this page).
  function statusEntryDialog(x, onSaved) {
    const sp = x.status_page || {};
    const ov = openOverlay(`Status Page Entry: ${esc(x.name)}`, `<form id="spe-form" autocomplete="off">
        <div class="form-group"><label>Show on Status Page</label>
          <select id="spe-include">${opt('', 'Status page default', sp.include || '')}${opt('show', 'Always show this host', sp.include)}${opt('hide', 'Never show this host', sp.include)}</select></div>
        <div class="form-group"><label>Public Name ${infoHtml('Blank = host name')}</label>
          <input type="text" id="spe-name" maxlength="100" value="${esc(sp.name || '')}" placeholder="${esc(x.name || '')}"></div>
        <div class="form-group"><label>Public Description ${infoHtml('Optional, one line')}</label>
          <input type="text" id="spe-desc" maxlength="200" value="${esc(sp.description || '')}" placeholder="e.g. Media streaming"></div>
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="spe-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">Save</button></div></form>`);
    ov.$('#spe-cancel').onclick = ov.close;
    ov.el.querySelector('#spe-form').onsubmit = async (e) => {
      e.preventDefault();
      const body = { include: ov.el.querySelector('#spe-include').value, name: ov.el.querySelector('#spe-name').value.trim(), description: ov.el.querySelector('#spe-desc').value.trim() };
      try {
        await API.put(`/api/hosts/${x.id}/status-page`, body);
        Toast.show('Status page entry saved', 'success');
        ov.close();
        onSaved();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  async function loadStatusPagePane() {
    const wrap = document.getElementById('statuspage-pane');
    if (!wrap) return;
    if (!isAdmin()) { wrap.innerHTML = '<div class="card"><p class="muted">Only admins can manage the status page.</p></div>'; return; }
    let sp; let hosts = []; let health = {};
    try {
      [sp, hosts, health] = await Promise.all([API.get('/api/settings/status-page'), API.get('/api/hosts'), API.get('/api/health').catch(() => ({}))]);
    } catch (e) { wrap.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const httpHosts = (hosts || []).filter((x) => x.type !== 'l4' && x.type !== 'status');
    const statusHost = (hosts || []).find((x) => x.id === sp.host_id && x.type === 'status');
    const statusNames = statusHost ? String(statusHost.hostnames || '').split(/[\r\n,]+/).map((t) => t.trim()).filter(Boolean) : [];
    const local = `${window.location.origin}/status`;
    wrap.innerHTML = `<div class="card" id="sp-card">
      <div class="card-header"><div><h3>Public Status Page</h3>
        <p class="muted">A read-only page showing whether your services are up, under maintenance or having an outage. It shows only the names you choose: no hostnames, addresses or error details.</p></div>
        <div class="btn-row"><button type="button" class="btn btn-secondary btn-sm" id="sp-preview" title="Show the page with the settings below, before saving">Preview</button></div></div>
      ${sectionHtml({ title: 'Publishing', info: 'CMDdy rewrites the page every 30 seconds as a plain file, so Caddy can serve it on its own hostname without exposing CMDdy.', body: `
        <label class="toggle-label block"><input type="checkbox" id="sp-enabled" ${checked(sp.enabled)}> Enable Status Page ${infoHtml('Adds a status host to Sites & Routes, where its hostnames, access control, threat blocking and monitoring are set. Disabling either one disables the other.')}</label>
        <div class="form-group"><label>Status Host ${infoHtml('The Sites & Routes host that publishes the page')}</label>
          <div class="btn-row">${statusHost
            ? `<button type="button" class="btn btn-secondary" id="sp-host-edit">Edit Status Host</button> <span class="muted small">${statusNames.length ? statusNames.map((n) => `<span class="mono">${esc(n)}</span>`).join(', ') : 'no hostname yet'}${statusHost.enabled ? '' : ' (disabled)'}</span>`
            : '<span class="muted small">Created when the status page is enabled and saved.</span>'}</div></div>
        <p class="muted small">Also served by CMDdy at <a class="mono" href="/status" target="_blank" rel="noopener">${esc(local)}</a> (and <span class="mono">/status.json</span>). ${sp.enabled && statusNames.length ? `Public address: <span class="mono">https://${esc(statusNames[0])}/</span>.` : 'Give the status host a hostname to publish it through Caddy; point its DNS at this server (or the SSH tunnel\'s public server).'}</p>` })}
      ${sectionHtml({ title: 'Content', body: `
        <div class="form-group"><label for="sp-title">Title</label><input type="text" id="sp-title" value="${esc(sp.title)}" maxlength="200" required></div>
        <div class="form-group"><label for="sp-intro">Intro Text ${infoHtml('Optional. Shown under the title.')}</label><textarea id="sp-intro" rows="2" maxlength="2000">${esc(sp.intro || '')}</textarea></div>
        <div class="form-group"><label for="sp-footer">Footer Text ${infoHtml('Optional. Shown under the list, for example a contact address.')}</label><textarea id="sp-footer" rows="2" maxlength="1000">${esc(sp.footer || '')}</textarea></div>
        <label class="toggle-label block"><input type="checkbox" id="sp-uptime" ${checked(sp.show_uptime)}> Show Uptime Percentages</label>
        <label class="toggle-label block"><input type="checkbox" id="sp-latency" ${checked(sp.show_latency)}> Show Response Times</label>
        <label class="toggle-label block"><input type="checkbox" id="sp-updated" ${checked(!sp.hide_updated)}> Show Last Updated Time</label>` })}
      ${sectionHtml({ title: 'Appearance', body: `<div class="form-row">
          <div class="form-group"><label for="sp-theme">Theme</label><select id="sp-theme">${opt('dark', 'Dark', sp.theme || 'dark')}${opt('light', 'Light', sp.theme || 'dark')}${opt('auto', 'Follow the visitor\'s system', sp.theme || 'dark')}</select></div>
          <div class="form-group"><label for="sp-accent">Accent Colour ${infoHtml('The bar beside the title and the colour of links.')}</label><input type="color" id="sp-accent" value="${esc(sp.accent_color || '')}"></div>
          <div class="form-group"><label for="sp-refresh">Reload Every ${infoHtml('How often an open page reloads itself (15 s to 1 h). Empty or 0 = never.')}</label>${durField('sp-refresh', sp.refresh_sec ?? 60, { min: 0, max: 3600 })}</div>
        </div>
        <div class="form-group"><label for="sp-logo">Logo URL ${infoHtml('An image shown above the title: an https:// address, or a path the status host serves.')}</label>
          <input type="text" id="sp-logo" class="mono" value="${esc(sp.logo_url || '')}" placeholder="https://example.com/logo.svg" maxlength="2000"></div>
        <div class="form-group"><label for="sp-css">Custom CSS ${infoHtml('Added after the built-in styles. Colours are CSS variables: --bg, --card, --text, --muted, --line and --accent.')}</label>
          <textarea id="sp-css" rows="4" class="code-input" maxlength="32768" spellcheck="false" placeholder="h1 { letter-spacing: .02em; }">${esc(sp.custom_css || '')}</textarea></div>` })}
      ${sectionHtml({ title: 'Services Shown', info: 'Each host can override the default and set its public name and description: click the host\'s name below.', body: `
        <div class="form-group"><label for="sp-default">Hosts by Default</label>
          <select id="sp-default">${opt('all', 'Include all hosts (every enabled host with a health check)', sp.default_include)}${opt('none', 'Include none (only hosts set to show)', sp.default_include)}</select></div>
        <div class="table-wrap"><table class="sp-overview"><thead><tr><th>Host</th><th>On the Page</th><th>Public Name</th><th>Health Check</th></tr></thead><tbody>
        ${httpHosts.map((x) => {
          const inc = (x.status_page || {}).include || '';
          const hasCheck = health && health[x.id] && health[x.id].state !== 'off';
          const shown = inc === 'show' || (inc === '' && sp.default_include !== 'none' && x.enabled && hasCheck);
          const why = inc === 'show' ? 'host setting' : inc === 'hide' ? 'host setting' : 'default';
          return `<tr data-id="${x.id}"><td>${x.can_edit === false ? esc(x.name) : `<button type="button" class="btn btn-link sp-edit" data-id="${x.id}" title="Edit this host's status page entry">${esc(x.name)}</button>`}${x.enabled ? '' : ' <span class="muted small">(disabled)</span>'}</td>
          <td>${shown ? '<span class="badge badge-accent">shown</span>' : '<span class="badge badge-muted">hidden</span>'} <span class="muted small">(${why})</span></td>
          <td>${esc((x.status_page || {}).name || '')}</td>
          <td class="small">${hasCheck ? esc(health[x.id].state) : '<span class="muted">off</span>'}</td></tr>`;
        }).join('')}
        </tbody></table></div>` })}
      <div class="form-actions"><button type="button" class="btn btn-primary" id="sp-save">Save status page</button></div>
    </div>`;
    bindDurInputs(wrap);
    const readStatusForm = () => ({
      enabled: document.getElementById('sp-enabled').checked,
      title: document.getElementById('sp-title').value.trim(),
      intro: document.getElementById('sp-intro').value.trim(),
      footer: document.getElementById('sp-footer').value.trim(),
      show_uptime: document.getElementById('sp-uptime').checked,
      show_latency: document.getElementById('sp-latency').checked,
      hide_updated: !document.getElementById('sp-updated').checked,
      default_include: document.getElementById('sp-default').value,
      theme: document.getElementById('sp-theme').value,
      accent_color: document.getElementById('sp-accent').value,
      refresh_sec: readDur(wrap, 'sp-refresh'),
      logo_url: document.getElementById('sp-logo').value.trim(),
      custom_css: document.getElementById('sp-css').value,
    });
    document.getElementById('sp-preview').onclick = async () => {
      let r;
      try { r = await API.post('/api/settings/status-page/preview', readStatusForm()); } catch (e) { Toast.show(e.message, 'error'); return; }
      openOverlay('Preview: Status Page', `<iframe class="ep-frame" sandbox="" title="Status page preview" srcdoc="${esc(r.html || '')}"></iframe>
        <p class="muted small">Live data with the settings above; nothing is saved.</p>`, { xl: true });
    };
    wrap.querySelectorAll('.sp-edit').forEach((b) => {
      b.onclick = () => { const x = httpHosts.find((y) => y.id === Number(b.dataset.id)); if (x) statusEntryDialog(x, loadStatusPagePane); };
    });
    const hostEdit = document.getElementById('sp-host-edit');
    if (hostEdit) hostEdit.onclick = () => openSiteModal(statusHost, 'general');
    document.getElementById('sp-save').onclick = async () => {
      const body = readStatusForm();
      try {
        const saved = await API.put('/api/settings/status-page', body);
        Toast.show(body.enabled && !statusHost && saved.host_id ? 'Status page saved. A status host was added to Sites & Routes: give it a hostname and apply.' : 'Status page saved', 'success');
        refreshTopbarStatus();
        loadStatusPagePane();
      } catch (e) { Toast.show(e.message, 'error'); }
    };
  }

  // ========== SSH tunnel ==========
  const TUNNEL_STATES = {
    off: ['Off', 'badge-muted'], connecting: ['Connecting', 'badge-warning'], connected: ['Connected', 'badge-accent'],
    retrying: ['Reconnecting', 'badge-warning'], forwarding_refused: ['Port forwarding refused', 'badge-danger'], error: ['Error', 'badge-danger'],
    waiting_for_caddy: ['Waiting for Caddy', 'badge-warning'],
  };

  function tunnelFwdRow(f) {
    return `<tr class="tn-fwd">
      <td><input type="text" class="tn-bind" value="${esc(f.remote_bind ?? '0.0.0.0')}" placeholder="0.0.0.0"></td>
      <td><input type="number" class="tn-rport" min="1" max="65535" value="${esc(f.remote_port || '')}"></td>
      <td><input type="number" class="tn-lport" min="1" max="65535" value="${esc(f.local_port || '')}"></td>
      <td><input type="text" class="tn-note" value="${esc(f.note || '')}" placeholder="e.g. HTTPS"></td>
      <td><button type="button" class="btn btn-ghost btn-sm tn-del" title="Remove">&times;</button></td></tr>`;
  }

  // Long-term tunnel history: tiles and charts like a host's statistics.
  function renderTunnelHistory(box, h, all) {
    const b = h.buckets || [];
    const t = h.total || {};
    const res = h.res;
    const per = (STAT_RANGES.find((r) => r[0] === h.range) || [])[2] || '';
    const hasChecks = b.some((x) => x.checks_ok + x.checks_failed > 0);
    const hasTime = b.some((x) => x.up_sec + x.down_sec > 0);
    const peak = b.reduce((m, x) => Math.max(m, x.bytes_in + x.bytes_out), 0);
    const downSec = t.down_sec || 0;
    box.innerHTML = `
      <div class="stats-grid st-tiles">
        <div class="stat-card"><div class="stat-label">Bandwidth</div><div class="stat-value">${formatBytes((t.bytes_in || 0) + (t.bytes_out || 0))}</div><div class="stat-sub">Received ${formatBytes(t.bytes_in || 0)} · sent ${formatBytes(t.bytes_out || 0)} · peak ${formatBytes(peak)} ${esc(per)}</div></div>
        <div class="stat-card"><div class="stat-label">Connections</div><div class="stat-value">${formatNum(t.conns || 0)}</div><div class="stat-sub">through ${all ? 'all forwarded ports' : `port ${esc(h.port)}`}</div></div>
        ${all ? `<div class="stat-card"><div class="stat-label">Round trip</div><div class="stat-value">${t.checks_ok ? formatMs(t.rtt_avg_ms) : '–'}</div><div class="stat-sub">${t.checks_ok ? `average · slowest ${formatMs(t.rtt_max_ms)} · ${formatNum(t.checks_failed || 0)} failed of ${formatNum((t.checks_ok || 0) + (t.checks_failed || 0))}` : 'no checks in this period'}</div></div>
        <div class="stat-card"><div class="stat-label">Connected</div><div class="stat-value">${t.uptime === null || t.uptime === undefined ? '–' : esc(pct(t.uptime))}</div><div class="stat-sub">${hasTime ? `down ${esc(durText(downSec))} while switched on` : 'the tunnel was off in this period'}</div></div>` : ''}
      </div>
      ${(t.bytes_in || t.bytes_out || t.conns || hasChecks || hasTime) ? '' : '<div class="info-banner">Nothing recorded for this period yet. History is collected from now on while the tunnel runs.</div>'}
      <div class="st-charts">
        <div class="st-chart"><h4>Bandwidth <span class="muted small">${esc(per)}</span></h4>${timeChart('tch-bw', b, res, [
          { key: 'bytes_out', label: 'Sent', color: CH.blue, type: 'bar', stack: true },
          { key: 'bytes_in', label: 'Received', color: CH.aqua, type: 'bar', stack: true }], formatBytes, { title: 'Bandwidth' })}</div>
        <div class="st-chart"><h4>Connections <span class="muted small">${esc(per)}</span></h4>${timeChart('tch-conn', b, res, [
          { key: 'conns', label: 'Connections', color: CH.blue, type: 'bar' }], formatNum, { title: 'Connections' })}</div>
        ${all ? `<div class="st-chart"><h4>Round Trip <span class="muted small">average ${esc(per)}</span></h4>${hasChecks ? timeChart('tch-rtt', b, res, [
          { value: (x) => (x.checks_ok ? x.rtt_avg_ms : null), label: 'Average', color: CH.blue, type: 'line' }], (v) => (v ? formatMs(v) : '0'), { title: 'Round trip' }) : '<p class="muted small">No round-trip checks in this period.</p>'}</div>
        <div class="st-chart"><h4>Connected <span class="muted small">share of the time it was on ${esc(per)}</span></h4>${hasTime ? timeChart('tch-up', b, res, [
          { value: (x) => x.uptime, label: 'Connected', color: CH.good, type: 'line' }], (v) => `${Math.round(v)}%`, { title: 'Connected', max: 100, height: 130 }) : '<p class="muted small">The tunnel was off in this period.</p>'}</div>` : ''}
      </div>
      <p class="muted small">Received = visitors to Caddy, sent = Caddy to visitors. Times are in your browser's time zone.${all ? '' : ' Round trip and connected time are kept for the whole tunnel (All ports).'}</p>`;
    bindTimeChart(box, 'tch-bw', b, res, [{ key: 'bytes_out', label: 'Sent', color: CH.blue }, { key: 'bytes_in', label: 'Received', color: CH.aqua }], formatBytes);
    bindTimeChart(box, 'tch-conn', b, res, [{ key: 'conns', label: 'Connections', color: CH.blue }], formatNum);
    if (all && hasChecks) bindTimeChart(box, 'tch-rtt', b, res, [{ value: (x) => (x.checks_ok ? x.rtt_avg_ms : null), label: 'Average', color: CH.blue, fmt: formatMs }, { value: (x) => (x.checks_ok ? x.rtt_max_ms : null), label: 'Slowest', color: CH.ink, fmt: formatMs }, { key: 'checks_failed', label: 'Failed checks', color: CH.crit, fmt: formatNum }], formatMs);
    if (all && hasTime) bindTimeChart(box, 'tch-up', b, res, [{ value: (x) => x.uptime, label: 'Connected', color: CH.good, fmt: pct }, { value: (x) => x.down_sec, label: 'Down', color: CH.crit, fmt: (v) => durText(v) }], pct);
  }

  // The server-side check of which addresses the forwarded ports listen on.
  function tunnelPreflightHtml(pf) {
    if (!pf) return '';
    const code = (t) => esc(t).replace(/`([^`]+)`/g, '<code>$1</code>');
    const items = (pf.items || []).map((it) => `<li>${it.ok ? '<span class="badge badge-accent">ok</span>' : '<span class="badge badge-warning">problem</span>'}
      Port <span class="mono">${esc(it.port)}</span>${it.check ? ' (tunnel check, loopback only)' : ''}: asked for <span class="mono">${esc(it.bind)}</span>, listening on <span class="mono">${esc((it.found || []).join(', ') || 'nothing')}</span>${it.problem ? `<div class="small tn-pf-problem">${esc(it.problem)}</div>` : ''}</li>`).join('');
    const fixes = (pf.fixes || []).length ? `<p class="small"><strong>Recommended fixes</strong></p><ol class="small tn-fixes">${pf.fixes.map((f) => `<li>${code(f)}</li>`).join('')}</ol>` : '';
    const via = pf.tool ? ` <span class="muted">(via ${esc(pf.tool)})</span>` : '';
    switch (pf.state) {
      case 'running':
        return '<p class="muted small">Server check: looking at which ports the server listens on…</p>';
      case 'warning':
        return `<div class="pending-banner tn-preflight"><div><strong>The server isn't listening as expected.</strong>${via}</div>
          <ul class="small tn-pf-items">${items}</ul>${fixes}
          <p class="small muted">Health checks start once this passes. It is checked again every minute, and the tunnel reconnects every 5 minutes while it fails, so a fixed server is picked up.</p></div>`;
      case 'unavailable':
        return `<div class="tn-preflight muted small"><p>${esc(pf.note || '')}</p>${fixes}</div>`;
      default:
        return `<details class="tn-preflight small" data-k="preflight"><summary>Server check passed${via}: every forwarded port listens as asked.</summary><ul class="tn-pf-items">${items}</ul></details>`;
    }
  }

  function tunnelStatusHtml(st, s) {
    const [label, cls] = TUNNEL_STATES[st.state] || [st.state, 'badge-muted'];
    const up = st.state === 'connected' && st.since ? relTime(st.since).replace(/ ago$/, '') : '';
    const probes = st.probes || [];
    const okMs = probes.map((p) => (p.ok ? p.ms : NaN));
    const lost = probes.filter((p) => !p.ok).length;
    const last = probes.length ? probes[probes.length - 1] : null;
    const fails = (st.failures || []).slice().reverse();
    return `
      <div class="tn-status-head"><span class="badge ${cls}">${esc(label)}</span>
        ${st.client ? `<span class="muted small">Client: ${esc(st.client)} <span class="mono">${esc(st.client_path || '')}</span>${st.pid ? ` · PID ${st.pid}` : ''}</span>` : ''}</div>
      ${st.hint ? `<div class="pending-banner">${esc(st.hint)}</div>` : ''}
      ${st.last_error && st.state !== 'connected' ? `<p class="form-error">${esc(st.last_error)}</p>` : ''}
      ${st.state === 'connected' ? tunnelPreflightHtml(st.preflight) : ''}
      <div class="stats-grid tn-stats">
        <div class="stat-card"><div class="stat-label">Connected for</div><div class="stat-value">${esc(up || '–')}</div><div class="stat-sub">${st.connect_ms ? `Connected in ${fmtMs(st.connect_ms)}` : 'Not connected'}</div></div>
        <div class="stat-card"><div class="stat-label">Reconnects</div><div class="stat-value">${formatNum(st.restarts || 0)}</div><div class="stat-sub">${fails.length ? `Last drop ${esc(relTime(fails[0].time))}` : 'No drops recorded'}</div></div>
        <div class="stat-card"><div class="stat-label">Round trip through the tunnel</div><div class="stat-value">${st.probe_avg_ms ? fmtMs(st.probe_avg_ms) : '–'}</div><div class="stat-sub">${st.probe_p95_ms ? `95th percentile ${fmtMs(st.probe_p95_ms)}` : (!s.probe ? 'Checks are off' : (st.state === 'connected' && !(st.preflight && st.preflight.checks) ? 'Waiting for the server check' : 'Waiting for the first check'))}</div></div>
        <div class="stat-card"><div class="stat-label">Failed checks</div><div class="stat-value">${probes.length ? `${(st.probe_loss_pct || 0).toFixed(1)}%` : '–'}</div><div class="stat-sub">${lost} of the last ${probes.length}${last ? ` · last ${last.ok ? 'ok' : 'failed'}` : ''}</div></div>
      </div>
      ${probes.length > 1 ? `<div class="tn-chart" title="Round trip of each check over the last ${probes.length} checks (gaps are failed checks)">
        <div class="muted small">Round trip per check (${esc(fmtMs(Math.max(0, ...okMs.filter(Number.isFinite))))} max)</div>
        ${sparkline(okMs.map((v) => (Number.isFinite(v) ? v : 0)), { width: 600, height: 48 })}</div>` : ''}
      ${st.client === 'built-in' ? `<div class="stats-grid tn-stats">
        <div class="stat-card"><div class="stat-label">Open connections</div><div class="stat-value">${formatNum(st.active_conns || 0)}</div><div class="stat-sub">${formatNum(st.total_conns || 0)} since connecting</div></div>
        <div class="stat-card"><div class="stat-label">Traffic through the tunnel</div><div class="stat-value">${esc(fmtBytes((st.bytes_in || 0) + (st.bytes_out || 0)))}</div><div class="stat-sub">In ${esc(fmtBytes(st.bytes_in || 0))} · out ${esc(fmtBytes(st.bytes_out || 0))} · since start</div></div>
        <div class="stat-card"><div class="stat-label">Throughput now</div><div class="stat-value">${esc(fmtBytes(Math.round((st.rate_in || 0) + (st.rate_out || 0))))}/s</div><div class="stat-sub">In ${esc(fmtBytes(Math.round(st.rate_in || 0)))}/s · out ${esc(fmtBytes(Math.round(st.rate_out || 0)))}/s</div></div>
        <div class="stat-card"><div class="stat-label">SSH keep-alive round trip</div><div class="stat-value">${st.keepalive_ms ? fmtMs(st.keepalive_ms) : '–'}</div><div class="stat-sub">Time for the server to answer</div></div>
        <div class="stat-card"><div class="stat-label">Visitor addresses</div><div class="stat-value">${!st.passing_ips ? 'Off' : (st.ip_ports || []).length ? 'Passed' : 'Not yet'}</div><div class="stat-sub">${!st.passing_ips ? 'Caddy sees 127.0.0.1' : (st.ip_ports || []).length ? `Ports ${esc((st.ip_ports || []).join(', '))}${st.last_client_ip ? ` · last ${esc(st.last_client_ip)}` : ''}` : 'Apply the configuration so Caddy accepts them'}</div></div>
      </div>` : ''}
      ${st.client === 'built-in' && (st.ports || []).length ? `<div class="table-wrap"><table class="data-table compact tn-ports"><thead><tr><th>Port</th><th>To Caddy</th><th>Connections</th><th>Received</th><th>Sent</th><th>Now</th></tr></thead><tbody>
        ${st.ports.map((p) => `<tr><td class="mono">${esc(p.remote_bind)}:${esc(p.remote_port)}${p.note ? ` <span class="muted">${esc(p.note)}</span>` : ''}</td><td class="mono">127.0.0.1:${esc(p.local_port)}</td><td>${formatNum(p.active)} open · ${formatNum(p.conns)} total</td><td>${esc(fmtBytes(p.bytes_in))}</td><td>${esc(fmtBytes(p.bytes_out))}</td><td>${esc(fmtBytes(Math.round((p.rate_in || 0) + (p.rate_out || 0))))}/s</td></tr>`).join('')}</tbody></table></div>
        <p class="muted small">Received = visitors to Caddy, sent = Caddy to visitors, since CMDdy started. "Now" is the rate over the last 5 seconds.</p>` : ''}
      ${st.state === 'connected' ? `<p class="muted small">Checks: ${st.probe_via ? esc(st.probe_via) : 'off'}${st.probe_via && st.preflight && !st.preflight.checks ? ' (waiting for the server check)' : ''}${st.caddy_checked && !String(st.caddy_checked).startsWith('0001') ? ` · Caddy through the tunnel: ${st.caddy_ok ? '<span class="badge badge-accent">answers</span>' : `<span class="badge badge-danger" title="${esc(st.caddy_error || '')}">not answering</span>`}` : ''}</p>` : ''}
      ${st.state === 'connected' && (st.cipher || st.socket) ? `<p class="muted small">${st.cipher ? `Cipher: <span class="mono">${esc(st.cipher)}</span> (${esc(st.cipher_why || '')})` : esc(st.cipher_why || '')}${st.socket ? ` · ${esc(st.socket)}` : ''}${st.latency_alert ? ' · <span class="badge badge-warning">slow round trip</span>' : ''}</p>` : ''}
      <p class="muted small">Forwarding: ${(st.forwards || []).length ? (st.forwards || []).map((f) => `<span class="mono">${esc(f)}</span>`).join(', ') : 'nothing'}</p>
      ${fails.length ? `<h4 class="sub-head">Recent Drops</h4><div class="table-wrap"><table class="data-table compact"><thead><tr><th>When</th><th>Ran for</th><th>Reason</th></tr></thead><tbody>
        ${fails.slice(0, 15).map((f) => `<tr><td>${esc(formatTime(f.time))}</td><td>${esc(fmtDuration(f.ran_sec))}</td><td>${esc(f.reason)}</td></tr>`).join('')}</tbody></table></div>` : ''}`;
  }

  function fmtDuration(sec) {
    sec = Math.round(Number(sec) || 0);
    if (sec < 60) return `${sec}s`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
    return `${Math.floor(sec / 86400)}d ${Math.floor((sec % 86400) / 3600)}h`;
  }

  async function loadTunnelPane() {
    const wrap = document.getElementById('tunnel-pane');
    if (!wrap) return;
    let d;
    try { d = await API.get('/api/settings/tunnel'); } catch (e) { wrap.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const s = d.settings || {};
    const admin = isAdmin();
    // Status light, process ID and the stats dialog sit at the top right of the SSH Tunnel card.
    const DOT = { connected: 'running', connecting: 'restarting', retrying: 'restarting', waiting_for_caddy: 'restarting', error: 'stopped', forwarding_refused: 'stopped' };
    const headState = (st) => {
      const [label] = TUNNEL_STATES[st.state] || [st.state || 'Off'];
      const proc = st.pid ? `PID ${st.pid}` : (st.client && st.state && st.state !== 'off' ? `${st.client} client` : '');
      return `<span class="status-dot ${DOT[st.state] || 'off'}" aria-hidden="true"></span><span>${esc(label)}</span>${proc ? `<span class="muted small mono">${esc(proc)}</span>` : ''}`;
    };
    wrap.innerHTML = `<div class="card" id="tn-card">
      <div class="card-header"><div><h3>SSH Tunnel</h3>
        <p class="muted">For a proxy without a public IP address: CMDdy logs in to a remote server with SSH and asks it to listen on the ports below. Connections the remote server receives come down the tunnel to Caddy here. The remote server only needs SSH with port forwarding allowed. The tunnel is kept alive and reconnected when it drops or stops answering. Caddy's admin API is never forwarded. The tunnel's log is on the <a href="#/logs">Logs</a> page.</p></div>
        <div class="btn-row"><span class="tn-head-state" id="tn-head-state" title="Tunnel state and SSH client process">${headState(d.status || {})}</span>
          <button type="button" class="btn btn-secondary btn-sm" id="tn-stats-btn">Tunnel stats</button></div></div>
      <fieldset class="plain-fieldset" ${admin ? '' : 'disabled'} id="tn-form">
        <div class="tn-switch-row">
          <label class="switch"><input type="checkbox" id="tn-enabled" ${checked(s.enabled)} ${admin ? '' : 'disabled'}><span class="slider"></span></label>
          <div><strong id="tn-switch-label">${s.enabled ? 'SSH tunnel on' : 'SSH tunnel off'}</strong>
            <div class="muted small">${s.enabled ? 'Connects once Caddy is listening on the forwarded ports, and reconnects when it drops.' : 'Nothing is connected. Switching on uses the settings below.'}</div></div>
        </div>
        <fieldset class="fieldset"><legend>Connection</legend>
        <div class="form-row">
          <div class="form-group"><label>Remote Host</label><input type="text" id="tn-host" value="${esc(s.host || '')}" placeholder="vps.example.com" autocomplete="off"></div>
          <div class="form-group"><label>SSH Port</label><input type="number" id="tn-port" min="1" max="65535" value="${esc(s.port || 22)}"></div>
          <div class="form-group"><label>User Name</label><input type="text" id="tn-user" value="${esc(s.user || '')}" autocomplete="off"></div>
        </div>
        <div class="form-group"><label>SSH Client</label>
          <label class="toggle-label block"><input type="radio" name="tn-client" value="builtin" ${s.client !== 'system' ? 'checked' : ''}> Built-In (Recommended) <button type="button" class="info-btn" data-info="Caddy sees each visitor's real IP address." aria-label="More information" aria-expanded="false">&#9432;</button></label>
          <label class="toggle-label block"><input type="radio" name="tn-client" value="system" ${s.client === 'system' ? 'checked' : ''}> System SSH <button type="button" class="info-btn" data-info="OpenSSH, or plink.exe on Windows. Visitors appear as 127.0.0.1." aria-label="More information" aria-expanded="false">&#9432;</button></label></div>
        <label class="toggle-label block tn-builtin-only"><input type="checkbox" id="tn-passip" ${checked(s.pass_client_ip !== false)}> Pass Visitor IPs to Caddy</label>
        <p class="muted small tn-builtin-only">The SSH server tells the client where each forwarded connection came from. The built-in client hands that address to Caddy in a PROXY protocol header, over the same SSH tunnel (nothing else to install or open). Caddy only accepts that header from this machine, on the HTTP and HTTPS ports the tunnel feeds, so IP rules, GeoIP, fail2ban, CrowdSec, rate limits, request history and X-Forwarded-For all see the real visitor. Apply the configuration after changing this. Layer 4 ports are forwarded without it.</p>
        <label class="toggle-label block"><input type="checkbox" id="tn-logfile" ${checked(s.log_to_file)}> Write the Tunnel Log to a File</label>
        <p class="muted small indent">Also keeps the tunnel's log in tunnel/tunnel.log in the data folder (rotated at 5 MB), so it survives a restart.</p>
        </fieldset>
        <fieldset class="fieldset"><legend>Authentication</legend>
        <div class="form-group"><label>Authentication Method</label>
          <label class="toggle-label"><input type="radio" name="tn-auth" value="key" ${s.auth !== 'password' ? 'checked' : ''}> SSH Key (Recommended)</label>
          <label class="toggle-label"><input type="radio" name="tn-auth" value="password" ${s.auth === 'password' ? 'checked' : ''}> Password</label></div>
        <div class="tn-key-fields">
          <div class="form-group"><label>Private Key File</label><input type="text" id="tn-keyfile" value="${esc(s.key_file || '')}" placeholder="${esc(d.key_dir || '')}/id_tunnel" autocomplete="off">
            <p class="muted small">A path on this machine, or paste the key below and it is saved to <span class="mono">${esc(d.key_dir || '')}</span> (readable only by CMDdy's user). The key must not have a passphrase. The built-in client takes OpenSSH or PEM keys; plink.exe needs a PuTTY <span class="mono">.ppk</span> key (PuTTYgen converts between them).</p></div>
          <div class="form-group"><label>Or Paste a Private Key</label><textarea id="tn-keytext" rows="3" class="mono" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autocomplete="off" spellcheck="false"></textarea></div>
        </div>
        <div class="tn-pw-fields">
          <div class="form-group"><label>Password</label><input type="password" id="tn-password" value="${esc(s.password || '')}" autocomplete="new-password">
            <p class="muted small">Passwords are discouraged: they are stored in the database, and plink.exe passes them on its command line where other programs on this machine can see them. Use a key where you can.</p></div>
        </div>
        </fieldset>
        <fieldset class="fieldset"><legend>Ports to Forward</legend>
        <p class="muted small">The remote server listens on <b>bind address : remote port</b> and sends each connection to <b>local port</b> on this machine. Use 0.0.0.0 to listen on every interface of the remote server (needs <span class="mono">GatewayPorts clientspecified</span> in its sshd_config); 127.0.0.1 only accepts connections made on the remote server itself. Remote ports below 1024 need a root login.</p>
        <div class="table-wrap"><table class="data-table compact tn-fwds"><thead><tr><th>Remote bind address</th><th>Remote port</th><th>Local port (Caddy)</th><th>Note</th><th></th></tr></thead>
          <tbody id="tn-fwd-body">${(s.forwards || []).map(tunnelFwdRow).join('')}</tbody></table></div>
        <div class="btn-row"><button type="button" class="btn btn-secondary btn-sm" id="tn-add">Add port</button>
          <button type="button" class="btn btn-secondary btn-sm" id="tn-suggest" title="Add the ports your enabled hosts listen on">Add the ports my hosts use</button></div>
        </fieldset>
        <fieldset class="fieldset"><legend>Keeping It Alive</legend>
        <div class="form-row">
          <div class="form-group"><label>SSH Keep-Alive Every (Seconds)</label><input type="number" id="tn-ka" min="5" value="${esc(s.keepalive_sec || 15)}"><p class="muted small">The connection is dropped and made again after 3 missed replies.</p></div>
          <div class="form-group"><label>Wait Before Reconnecting (Seconds)</label><input type="number" id="tn-retry" min="1" value="${esc(s.retry_sec || 5)}"><p class="muted small">Doubles after each failure, up to 2 minutes.</p></div>
        </div>
        <p class="muted small">The built-in client also sets TCP keep-alives on its connection, and on Linux a timeout for unacknowledged data, so a dead link is noticed at the network level within about 3 keep-alive intervals.</p>
        </fieldset>
        <fieldset class="fieldset"><legend>Speed &amp; Alerts</legend>
        <div class="form-row">
          <div class="form-group"><label>Encryption Cipher</label><select id="tn-cipher">
            ${[['auto', 'Automatic (AES-GCM with AES hardware, otherwise ChaCha20)'], ['aes128-gcm@openssh.com', 'AES-128-GCM'], ['aes256-gcm@openssh.com', 'AES-256-GCM'], ['chacha20-poly1305@openssh.com', 'ChaCha20-Poly1305'], ['aes128-ctr', 'AES-128-CTR (older servers)']].map(([k, l]) => `<option value="${k}" ${(s.cipher || 'auto') === k ? 'selected' : ''}>${esc(l)}</option>`).join('')}
          </select><p class="muted small">AES-GCM is fastest on PCs and servers with AES instructions; ChaCha20 is 2-3× faster on CPUs without them, such as the Raspberry Pi 4. The other ciphers stay allowed as fallbacks. OpenSSH uses this order too; plink keeps its own.</p></div>
          <div class="form-group"><label>Round-Trip Alert (ms) <button type="button" class="info-btn" data-info="Alert when the round trip stays above this." aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="number" id="tn-lat-alert" min="0" value="${esc(s.latency_alert_ms || 0)}"><p class="muted small">0 = off. Sends a notification (SSH tunnel event) after 5 checks in a row above it, and again when it is back under for 5 checks.</p></div>
        </div>
        <label class="toggle-label block"><input type="checkbox" id="tn-probe" ${checked(s.probe)}> Round-Trip Check <button type="button" class="info-btn" data-info="Checks the tunnel with a round trip through it." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <div class="form-row tn-probe-fields">
          <div class="form-group"><label>Check Every (Seconds)</label><input type="number" id="tn-probe-sec" min="5" value="${esc(s.probe_sec || 30)}"></div>
          <div class="form-group"><label>Reconnect After Failed Checks <button type="button" class="info-btn" data-info="Failed checks in a row." aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="number" id="tn-probe-fail" min="1" value="${esc(s.probe_failures || 3)}"></div>
          <div class="form-group"><label>Tunnel Check Port <button type="button" class="info-btn" data-info="A loopback port on the server." aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="number" id="tn-check-port" min="1" max="65535" value="${esc(s.check_port || 37583)}"></div>
        </div>
        <p class="muted small">Checks never leave the tunnel. Each connection also opens a forward on the tunnel check port (37583 unless changed) on the server's own loopback (127.0.0.1, not reachable from the internet) that leads to a small echo service here. A check sends random bytes into the tunnel to that port; the server hands them back down the tunnel, they are echoed, and they return the same way. That measures the full round trip in both directions, and too many failures in a row reconnect the tunnel. A second check asks Caddy, also through the tunnel, whether it answers on the forwarded HTTPS (or HTTP) port. The server needs AllowTcpForwarding yes (the default); with "remote" only the SSH keep-alives watch the connection. When the tunnel connects, CMDdy first runs a short check on the server (ss, or netstat, /proc or lsof when ss is missing) to see that each forwarded port listens where it should; the health checks start once that passes, and a warning with fixes shows if it doesn't.</p>
        </fieldset>
        <fieldset class="fieldset"><legend>Server Host Key</legend>
        <div class="form-group"><div class="mono small copy-row">${s.host_key || d.known_host ? `<span>${esc(s.host_key || d.known_host)}</span>${copyHtml(s.host_key || d.known_host, 'Copy host key')}` : '<span class="muted">Not known yet: the key is remembered on the first connection, and a changed key stops the tunnel.</span>'}</div></div>
        </fieldset>
        <div class="info-banner tn-ip-warn">Without passing the visitor's address, visitors that come through the tunnel reach Caddy from 127.0.0.1, so IP rules, country blocking, fail2ban and CrowdSec can't see their real address.</div>
        <p class="muted small">While the tunnel is on, "LAN only" rules don't treat 127.0.0.1 as the LAN. Only TCP is forwarded: HTTP/3 (UDP) and UDP hosts don't work through the tunnel.</p>
        <p class="muted small">SSH client: ${esc(d.client_hint || '')}.</p>
        ${admin ? `<div class="form-actions"><button type="button" class="btn btn-primary" id="tn-save">Save tunnel settings</button>
          <button type="button" class="btn btn-secondary" id="tn-restart">Reconnect now</button>
          ${s.host_key || d.known_host ? '<button type="button" class="btn btn-secondary" id="tn-forget">Forget host key</button>' : ''}</div>` : ''}
      </fieldset></div>`;
    const headEl = wrap.querySelector('#tn-head-state');
    const syncAuth = () => {
      const pw = (wrap.querySelector('input[name="tn-auth"]:checked') || {}).value === 'password';
      wrap.querySelector('.tn-key-fields').classList.toggle('hidden', pw);
      wrap.querySelector('.tn-pw-fields').classList.toggle('hidden', !pw);
      wrap.querySelector('.tn-probe-fields').classList.toggle('hidden', !wrap.querySelector('#tn-probe').checked);
      const sys = (wrap.querySelector('input[name="tn-client"]:checked') || {}).value === 'system';
      wrap.querySelectorAll('.tn-builtin-only').forEach((el) => el.classList.toggle('hidden', sys));
      wrap.querySelector('.tn-ip-warn').classList.toggle('hidden', !sys && wrap.querySelector('#tn-passip').checked);
    };
    wrap.querySelectorAll('input[name="tn-client"]').forEach((r) => { r.onchange = syncAuth; });
    wrap.querySelector('#tn-passip').onchange = syncAuth;
    wrap.querySelectorAll('input[name="tn-auth"]').forEach((r) => { r.onchange = syncAuth; });
    wrap.querySelector('#tn-probe').onchange = syncAuth;
    syncAuth();
    const body = wrap.querySelector('#tn-fwd-body');
    const bindDel = () => body.querySelectorAll('.tn-del').forEach((b) => { b.onclick = () => b.closest('tr').remove(); });
    bindDel();
    const addFwd = (f) => { body.insertAdjacentHTML('beforeend', tunnelFwdRow(f)); bindDel(); };
    const listed = () => [...body.querySelectorAll('.tn-fwd')].map((tr) => Number(tr.querySelector('.tn-lport').value));
    if (admin) {
      wrap.querySelector('#tn-add').onclick = () => addFwd({ remote_bind: '0.0.0.0' });
      wrap.querySelector('#tn-suggest').onclick = async () => {
        let hosts = [];
        try { hosts = await API.get('/api/hosts'); } catch (e) { Toast.show(e.message, 'error'); return; }
        const ports = new Set();
        (hosts || []).filter((h) => h.enabled).forEach((h) => {
          if (h.type === 'l4') { if (h.l4_protocol === 'udp') return; } else {
            if (h.port_80) ports.add(80);
            if (h.port_443) ports.add(443);
          }
          String(h.custom_ports || '').split(/[\s,]+/).map((p) => Number(p.replace(/^[a-z+]+:/i, ''))).filter((n) => n > 0 && n < 65536).forEach((n) => ports.add(n));
        });
        const have = new Set(listed());
        const mp = mainPorts();
        const local = (p) => (p === 80 ? mp.http : p === 443 ? mp.https : p);
        const add = [...ports].filter((p) => !have.has(local(p)) && p !== d.admin_port).sort((a, b) => a - b);
        add.forEach((p) => addFwd({ remote_bind: '0.0.0.0', remote_port: p, local_port: local(p), note: p === 80 ? 'HTTP' : p === 443 ? 'HTTPS' : '' }));
        Toast.show(add.length ? `Added ${add.length} port${add.length === 1 ? '' : 's'}` : 'Every port your hosts use is already listed', 'success');
      };
      wrap.querySelector('#tn-save').onclick = async () => {
        const forwards = [...body.querySelectorAll('.tn-fwd')].map((tr) => ({
          remote_bind: tr.querySelector('.tn-bind').value.trim(), remote_port: Number(tr.querySelector('.tn-rport').value) || 0,
          local_port: Number(tr.querySelector('.tn-lport').value) || 0, note: tr.querySelector('.tn-note').value.trim(),
        })).filter((f) => f.remote_port || f.local_port);
        const v = (id) => wrap.querySelector(id).value;
        try {
          await API.put('/api/settings/tunnel', {
            enabled: wrap.querySelector('#tn-enabled').checked, host: v('#tn-host').trim(), port: Number(v('#tn-port')) || 22, user: v('#tn-user').trim(),
            client: (wrap.querySelector('input[name="tn-client"]:checked') || {}).value || 'builtin', pass_client_ip: wrap.querySelector('#tn-passip').checked, log_to_file: wrap.querySelector('#tn-logfile').checked,
            auth: (wrap.querySelector('input[name="tn-auth"]:checked') || {}).value || 'key', key_file: v('#tn-keyfile').trim(), key_text: v('#tn-keytext'),
            password: v('#tn-password'), host_key: s.host_key || '', forwards, keepalive_sec: Number(v('#tn-ka')) || 15, cipher: v('#tn-cipher') || 'auto', latency_alert_ms: Math.max(0, Number(v('#tn-lat-alert')) || 0), retry_sec: Number(v('#tn-retry')) || 5,
            probe: wrap.querySelector('#tn-probe').checked, probe_sec: Number(v('#tn-probe-sec')) || 30, check_port: Number(v('#tn-check-port')) || 37583, probe_failures: Number(v('#tn-probe-fail')) || 3,
          });
          Toast.show('Tunnel settings saved', 'success');
          refreshTopbarStatus();
          loadTunnelPane();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
      wrap.querySelector('#tn-enabled').onchange = async (e) => {
        const on = e.target.checked;
        try {
          await API.post('/api/settings/tunnel/enabled', { enabled: on });
          Toast.show(on ? 'SSH tunnel on: it connects once Caddy is ready' : 'SSH tunnel off', 'success');
          refreshTopbarStatus();
          loadTunnelPane();
        } catch (err) { e.target.checked = !on; Toast.show(err.message, 'error'); }
      };
      wrap.querySelector('#tn-restart').onclick = async () => {
        try { await API.post('/api/settings/tunnel/restart', {}); Toast.show('Reconnecting the tunnel', 'success'); } catch (err) { Toast.show(err.message, 'error'); }
      };
      const fg = wrap.querySelector('#tn-forget');
      if (fg) {
        fg.onclick = async () => {
          if (!await confirmAction('Forget the server\'s host key? The next connection trusts whatever key the server presents.')) return;
          try { await API.post('/api/settings/tunnel/forget-hostkey', {}); Toast.show('Host key forgotten', 'success'); loadTunnelPane(); } catch (err) { Toast.show(err.message, 'error'); }
        };
      }
    }
    // Statistics (status and history) open in a dialog; the history reloads every 30 s, the status every 5 s.
    let histRange = 'day';
    let dlg = null;
    const loadHist = async () => {
      const box = dlg && dlg.$('#tn-hist');
      if (!box || !box.isConnected) return;
      dlg.$$('#tn-ranges .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.range === histRange));
      const port = dlg.$('#tn-hist-port').value;
      let h;
      try { h = await API.get(`/api/settings/tunnel/history?range=${histRange}&port=${encodeURIComponent(port)}`); } catch (e) { box.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
      renderTunnelHistory(box, h, port === 'all');
    };
    let lastStatus = d.status || {};
    wrap.querySelector('#tn-stats-btn').onclick = () => {
      dlg = openOverlay('Tunnel stats', `<div class="tn-stats-dlg">${tunnelStatsHtml(lastStatus)}</div>`, { xl: true, onClose: () => { dlg = null; } });
      dlg.$$('#tn-ranges .tab-btn').forEach((b) => { b.onclick = () => { histRange = b.dataset.range; loadHist(); }; });
      dlg.$('#tn-hist-port').onchange = loadHist;
      loadHist();
    };
    function tunnelStatsHtml(st) {
      return `<div class="card"><div class="card-header"><div><h3>Tunnel Status</h3><p class="muted">Updated every 5 seconds.</p></div></div>
        <div id="tn-status">${tunnelStatusHtml(st, s)}</div></div>
      <div class="card"><div class="card-header"><div><h3>Tunnel History</h3><p class="muted">Traffic, connections, round trip and connected time, kept and condensed like the hosts' statistics. Traffic is counted by the built-in client.</p></div></div>
        <div class="tn-hist-bar"><div class="tabs" id="tn-ranges">${STAT_RANGES.map(([k, l]) => `<button type="button" class="tab-btn" data-range="${k}">${esc(l)}</button>`).join('')}</div>
          <label class="small">Port <select id="tn-hist-port"><option value="all">All ports</option>${(s.forwards || []).map((f) => `<option value="${esc(f.remote_port)}">${esc(f.remote_port)}${f.note ? ` (${esc(f.note)})` : ''}</option>`).join('')}</select></label></div>
        <div id="tn-hist"><p class="muted">Loading...</p></div></div>`;
    }
    if (state.tunnelTimer) clearInterval(state.tunnelTimer);
    let ticks = 0;
    state.tunnelTimer = setInterval(async () => {
      if (!headEl.isConnected || !headEl.closest('.tab-pane.active')) { clearInterval(state.tunnelTimer); state.tunnelTimer = null; return; }
      ticks++;
      if (ticks % 6 === 0 && (histRange === 'hour' || histRange === 'day')) loadHist();
      try {
        const st = await API.get('/api/settings/tunnel/status');
        lastStatus = st;
        headEl.morphHTML = headState(st);
        const el = dlg && dlg.$('#tn-status');
        if (!el) return;
        // Keep fold-outs the reader opened open across refreshes.
        const open = [...el.querySelectorAll('details[data-k]')].filter((x) => x.open).map((x) => x.dataset.k);
        el.innerHTML = tunnelStatusHtml(st, s);
        open.forEach((k) => { const x = el.querySelector(`details[data-k="${k}"]`); if (x) x.open = true; });
      } catch { /* keep the last status */ }
    }, 5000);
  }

  async function loadReqlogPane(editable) {
    const wrap = document.getElementById('reqlog-pane');
    if (!wrap) return;
    let st;
    try { st = await API.get('/api/requests/settings'); } catch (e) { wrap.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const s = st.settings || {};
    const admin = isAdmin();
    wrap.innerHTML = `<div class="card">
      <div class="card-header"><div><h3>Request History</h3>
        <p class="muted">CMDdy reads Caddy's access log and keeps each request (host, path, status, response time, client, upstream, and whether it was permitted or blocked and by what) in its own database, so the main database stays small. Browse it on the <a href="#/requests">Requests</a> page.</p></div></div>
      ${st.error ? `<p class="form-error">${esc(st.error)}</p>` : `<p class="muted small">Database: <span class="mono">${esc(st.path || '')}</span> · ${Number(st.rows || 0).toLocaleString()} requests · ${fmtBytes(st.bytes || 0)}${st.oldest ? ` · oldest ${esc(formatTime(new Date(st.oldest).toISOString()))}` : ''}. Change the location with <span class="mono">requests_db_path</span> in config.yaml.</p>`}
      <fieldset class="plain-fieldset" ${admin ? '' : 'disabled'}>
        <label class="toggle-label block"><input type="checkbox" id="rq-enabled" ${checked(s.enabled)}> Record Requests</label>
        <div class="form-row">
          <div class="form-group"><label>Keep Requests For</label>${durField('rq-keep', s.retention_sec || 2592000, { unit: 'd', min: 3600 })}</div>
          <div class="form-group"><label>At Most (Rows)</label><input type="number" id="rq-max" min="0" value="${esc(s.max_rows ?? 2000000)}"><p class="muted small">0 = no limit. The oldest rows go first.</p></div>
        </div>
        <label class="toggle-label block"><input type="checkbox" id="rq-query" ${checked(s.store_query)}> Keep Query Strings <button type="button" class="info-btn" data-info="Query strings can contain tokens." aria-label="More information" aria-expanded="false">&#9432;</button></label>
        <label class="toggle-label block"><input type="checkbox" id="rq-ua" ${checked(s.store_user_agent)}> Keep User Agent and Referrer</label>
        <div class="form-group"><label>Record These Outcomes <button type="button" class="info-btn" data-info="Hosts can choose their own on their Monitoring tab" aria-label="More information" aria-expanded="false">&#9432;</button></label>${reqCatChecks('rq', s.categories)}</div>
        ${admin ? `<div class="form-actions"><button type="button" class="btn btn-primary" id="rq-save">Save request history settings</button>
          <button type="button" class="btn btn-danger" id="rq-clear">Delete all recorded requests</button></div>` : ''}
      </fieldset></div>`;
    bindDurInputs(wrap);
    if (!admin) return;
    document.getElementById('rq-save').onclick = async () => {
      try {
        await API.put('/api/requests/settings', { enabled: wrap.querySelector('#rq-enabled').checked, retention_sec: readDur(wrap, 'rq-keep'),
          max_rows: Number(wrap.querySelector('#rq-max').value) || 0, store_query: wrap.querySelector('#rq-query').checked,
          store_user_agent: wrap.querySelector('#rq-ua').checked, categories: readCats(wrap, 'rq') });
        Toast.show('Request history settings saved', 'success');
        loadReqlogPane(editable);
      } catch (err) { Toast.show(err.message, 'error'); }
    };
    document.getElementById('rq-clear').onclick = async () => {
      if (!await confirmAction('Delete every recorded request? This cannot be undone.')) return;
      try { const r = await API.del('/api/requests'); Toast.show(`Deleted ${r.deleted} requests`, 'success'); loadReqlogPane(editable); } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return `${n} B`;
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
  }
  const fmtMs = (v) => { const n = Number(v) || 0; return n >= 1000 ? `${(n / 1000).toFixed(2)} s` : `${n < 10 ? n.toFixed(1) : Math.round(n)} ms`; };

  const REQ_RANGES = [['900', '15 min'], ['3600', '1 hour'], ['21600', '6 hours'], ['86400', '24 hours'], ['604800', '7 days'], ['2592000', '30 days'], ['0', 'All'], ['custom', 'Custom…']];
  const REQ_OUTCOMES = [['', 'All outcomes'], ['permitted', 'Permitted'], ['blocked', 'Blocked (any)'], ['auth', 'Sign-in required'], ['errors', 'Errors (4xx/5xx)'], ['outage', 'Backend down page'], ['maintenance', 'Maintenance page'],
    ...Object.keys(REQ_CATS).filter((c) => c.startsWith('blocked_')).map((c) => [c, reqCatLabel(c)])];

  // The Outcome select, plus the current value when it is a pick of several outcomes.
  function outcomeOptions(cur) {
    const opts = REQ_OUTCOMES.map(([k, l]) => opt(k, l, cur)).join('');
    return cur && !REQ_OUTCOMES.some(([k]) => k === cur) ? opts + opt(cur, cur.includes(',') ? `${cur.split(',').length} outcomes` : reqCatLabel(cur), cur) : opts;
  }

  function reqQuery(f, extra = {}) {
    const q = new window.URLSearchParams();
    const now = Date.now();
    if (f.range === 'custom') {
      if (f.from) q.set('from', String(new Date(f.from).getTime()));
      if (f.to) q.set('to', String(new Date(f.to).getTime()));
    } else if (Number(f.range) > 0) q.set('from', String(now - Number(f.range) * 1000));
    if (f.host) q.set('host', f.host);
    if (f.outcome === 'blocked') q.set('blocked', '1');
    else if (f.outcome === 'errors') q.set('cat', 'client_error,server_error');
    else if (f.outcome) q.set('cat', f.outcome);
    for (const k of ['status', 'method', 'ip', 'country', 'path', 'user', 'hostname', 'q', 'min_ms', 'sort']) if (f[k]) q.set(k, f[k]);
    for (const [k, v] of Object.entries(extra)) q.set(k, String(v));
    return q.toString();
  }

  // The vendored world map (@svg-maps/world) is about 1 MB, so it loads the first time the country map opens.
  let worldMapP = null;
  const loadWorldMap = () => {
    worldMapP = worldMapP || import('/static/vendor/svg-maps-world/world.js').then((m) => m.default).catch((e) => { worldMapP = null; throw e; });
    return worldMapP;
  };
  // A country map (Request History popup and dashboard widget): land shaded from the input colour to
  // the accent, or to red when only blocked outcomes are counted, by requests on a log scale.
  const isBlockedOutcome = (outcome) => String(outcome || '').split(',').some((o) => o === 'blocked' || o.startsWith('blocked_'));
  const countryMapHtml = (world) => `<div class="rq-map-wrap">
      <svg class="rq-map-svg" viewBox="${esc(world.viewBox)}" role="img" aria-label="World map of requests by country">
        ${world.locations.map((l) => `<path d="${esc(l.path)}" data-id="${esc(l.id)}" data-name="${esc(l.name)}"></path>`).join('')}
      </svg>
      <div class="rq-map-tip hidden" role="status"></div></div>`;
  // shadeCountryMap colours root's map from [{key, count, blocked}] and returns the counts by lower-case code.
  function shadeCountryMap(root, list, blocked) {
    const counts = new Map((list || []).map((c) => [String(c.key).toLowerCase(), c]));
    const max = (list || []).reduce((a, c) => Math.max(a, c.count), 0);
    root.classList.toggle('rq-map-blocked', Boolean(blocked));
    root.querySelectorAll('.rq-map-svg path').forEach((p) => {
      const c = counts.get(p.dataset.id);
      p.classList.toggle('has', Boolean(c));
      if (c) p.style.setProperty('--p', `${Math.round(15 + (85 * Math.log1p(c.count)) / Math.log1p(max))}%`);
      else p.style.removeProperty('--p');
    });
    return counts;
  }
  // bindCountryMapTip shows a country's requests and blocked requests on hover; note() adds a muted last line.
  function bindCountryMapTip(root, getCounts, note) {
    const wrap = root.querySelector('.rq-map-wrap');
    const tip = root.querySelector('.rq-map-tip');
    wrap.addEventListener('pointermove', (e) => {
      const p = e.target.closest('path');
      if (!p) { tip.classList.add('hidden'); return; }
      const c = getCounts().get(p.dataset.id);
      const extra = note ? note() : '';
      tip.innerHTML = `<strong>${esc(p.dataset.name)}</strong>
        <div>Requests: ${c ? c.count.toLocaleString() : 0}</div>
        <div>Blocked: ${c ? `${c.blocked.toLocaleString()} (${pct((c.blocked / c.count) * 100)})` : 0}</div>${extra ? `<div class="muted">${esc(extra)}</div>` : ''}`;
      tip.classList.remove('hidden');
      const r = wrap.getBoundingClientRect();
      tip.style.left = `${Math.max(4, Math.min(e.clientX - r.left + 12, r.width - tip.offsetWidth - 4))}px`;
      tip.style.top = `${Math.max(4, e.clientY - r.top - tip.offsetHeight - 12)}px`;
    });
    wrap.addEventListener('pointerleave', () => tip.classList.add('hidden'));
  }

  async function renderRequests() {
    const main = document.getElementById('main-content');
    const hosts = await API.get('/api/hosts').catch(() => []);
    const httpHosts = (hosts || []).filter((h) => h.type !== 'l4');
    const saved = (() => { try { return JSON.parse(localStorage.getItem('cmddy_req_filter') || '{}'); } catch { return {}; } })();
    const f = { range: '86400', host: '', outcome: '', status: '', method: '', ip: '', country: '', path: '', user: '', hostname: '', q: '', min_ms: '', sort: '', from: '', to: '', ...saved };
    if (state.subRoute && /^\d+$/.test(state.subRoute)) f.host = state.subRoute;
    let offset = 0;
    const limit = 100;
    main.innerHTML = `
      <div class="card">
        <form id="rq-filters" class="rq-filters">
          <div class="form-group"><label>Time</label><select id="rf-range">${REQ_RANGES.map(([k, l]) => opt(k, l, f.range)).join('')}</select></div>
          <div class="form-group rf-custom ${f.range === 'custom' ? '' : 'hidden'}"><label>From</label><input type="datetime-local" id="rf-from" value="${esc(f.from)}"></div>
          <div class="form-group rf-custom ${f.range === 'custom' ? '' : 'hidden'}"><label>To</label><input type="datetime-local" id="rf-to" value="${esc(f.to)}"></div>
          <div class="form-group"><label>Host</label><select id="rf-host" data-search>${opt('', 'All hosts', f.host)}${httpHosts.map((h) => opt(h.id, h.name, f.host)).join('')}</select></div>
          <div class="form-group"><label>Hostname</label><input type="text" id="rf-hostname" value="${esc(f.hostname)}" placeholder="app.example.com, ..."></div>
          <div class="form-group"><label>Outcome</label><select id="rf-outcome">${outcomeOptions(f.outcome)}</select></div>
          <div class="form-group"><label>Status</label><input type="text" id="rf-status" class="input-xs" value="${esc(f.status)}" placeholder="404, 5xx, 400-499"></div>
          <div class="form-group"><label>Method</label><select id="rf-method">${['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => opt(m, m || 'Any', f.method)).join('')}</select></div>
          <div class="form-group"><label>Client IP</label><input type="text" id="rf-ip" value="${esc(f.ip)}" placeholder="1.2.3.4 or 10.0.0.0/8"></div>
          <div class="form-group"><label>Country</label><input type="text" id="rf-country" class="input-xs" maxlength="2" value="${esc(f.country)}" placeholder="CA"></div>
          <div class="form-group"><label>Path</label><input type="text" id="rf-path" value="${esc(f.path)}" placeholder="/api/* or part of a path"></div>
          <div class="form-group"><label>User</label><input type="text" id="rf-user" value="${esc(f.user)}"></div>
          <div class="form-group"><label>Slower Than (ms)</label><input type="number" id="rf-minms" class="input-xs" min="0" value="${esc(f.min_ms)}"></div>
          <div class="form-group rf-q"><label>Search Anything</label><input type="search" id="rf-q" value="${esc(f.q)}" placeholder="user agent, referrer, upstream, reason..."></div>
          <div class="form-group"><label>Sort</label><select id="rf-sort">${opt('', 'Newest first', f.sort)}${opt('ts', 'Oldest first', f.sort)}${opt('-duration', 'Slowest first', f.sort)}${opt('status', 'Status', f.sort)}</select></div>
          <div class="btn-row rf-btns"><button type="submit" class="btn btn-primary btn-sm">Search</button><button type="button" class="btn btn-secondary btn-sm" id="rf-reset">Reset</button>
            <a class="btn btn-secondary btn-sm" id="rf-csv" href="#">Export CSV</a><a class="btn btn-secondary btn-sm" id="rf-json" href="#">Export JSON</a>
            ${isAdmin() ? '<a class="btn btn-ghost btn-sm" href="#/monitoring/reqlog">Retention settings</a>' : ''}</div>
        </form>
      </div>
      <div id="rq-summary"></div>
      <div class="card"><div id="rq-table"><p class="muted">Loading...</p></div></div>`;
    const $f = (id) => document.getElementById(id);
    const read = () => {
      Object.assign(f, { range: $f('rf-range').value, from: $f('rf-from').value, to: $f('rf-to').value, host: $f('rf-host').value, hostname: $f('rf-hostname').value.trim(), outcome: $f('rf-outcome').value,
        status: $f('rf-status').value.trim(), method: $f('rf-method').value, ip: $f('rf-ip').value.trim(), country: $f('rf-country').value.trim().toUpperCase(),
        path: $f('rf-path').value.trim(), user: $f('rf-user').value.trim(), min_ms: $f('rf-minms').value, q: $f('rf-q').value.trim(), sort: $f('rf-sort').value });
      localStorage.setItem('cmddy_req_filter', JSON.stringify(f));
    };
    const setExport = () => {
      $f('rf-csv').href = `/api/requests/export?${reqQuery(f)}`;
      $f('rf-json').href = `/api/requests/export?${reqQuery(f, { format: 'json' })}`;
    };
    let tops = {};
    let countryMap = [];
    let summaryTotal = 0;
    const topLabel = (k, v) => (k === 'outcome' ? reqCatLabel(v) : v);
    // applyPick filters on one or more values from a top list (comma-separated: any of them).
    const applyPick = (k, vals) => {
      const v = vals.join(', ');
      if (k === 'outcome') {
        const sel = $f('rf-outcome');
        const joined = vals.join(',');
        if (![...sel.options].some((o) => o.value === joined)) sel.insertAdjacentHTML('beforeend', opt(joined, vals.length === 1 ? reqCatLabel(joined) : `${vals.length} outcomes`, joined));
        sel.value = joined;
      } else if (k === 'hostname') {
        const h = vals.length === 1 ? httpHosts.find((x) => (x.hostnames || '').toLowerCase().split(/[\s,]+/).includes(vals[0])) : null;
        if (h) { $f('rf-host').value = String(h.id); $f('rf-hostname').value = ''; } else $f('rf-hostname').value = v;
      } else $f(`rf-${k}`).value = v;
      offset = 0;
      read(); setExport(); loadAll();
    };
    const clearPick = (k) => {
      if (k === 'outcome') $f('rf-outcome').value = '';
      else $f(`rf-${k}`).value = '';
      offset = 0;
      read(); setExport(); loadAll();
    };
    const currentPick = (k) => {
      const cur = k === 'outcome' ? f.outcome : f[k];
      return new Set(String(cur || '').split(',').map((x) => x.trim()).filter(Boolean));
    };
    const openTopPicker = (k, title) => {
      const list = (tops[k] || []).slice(0, 100);
      const picked = currentPick(k);
      const ov = openOverlay(`${esc(title)}: Top ${list.length}`, `<div class="rq-picker">
          <input type="search" class="rq-picker-filter" placeholder="Filter..." aria-label="Filter the list">
          <div class="table-wrap rq-picker-list"><table class="data-table compact" data-nofilter><thead><tr><th></th><th>${esc(title)}</th><th>Requests</th></tr></thead><tbody>
            ${list.map((c) => `<tr data-text="${esc(String(topLabel(k, c.key)).toLowerCase())}"><td><input type="checkbox" class="rq-picker-cb" value="${esc(c.key)}" ${picked.has(String(c.key)) ? 'checked' : ''} aria-label="${esc(topLabel(k, c.key))}"></td>
              <td class="${k === 'outcome' ? '' : 'mono'}">${esc(topLabel(k, c.key))}</td><td>${c.count.toLocaleString()}</td></tr>`).join('')}
          </tbody></table></div></div>
        <div class="modal-footer"><span class="muted small rq-picker-count"></span>
          <button type="button" class="btn btn-secondary rq-picker-clear">Clear</button>
          <button type="button" class="btn btn-primary rq-picker-apply">Filter</button></div>`, { large: true });
      const cbs = () => [...ov.el.querySelectorAll('.rq-picker-cb')];
      const count = () => { const n = cbs().filter((c) => c.checked).length; ov.el.querySelector('.rq-picker-count').textContent = n ? `${n} selected` : 'None selected'; };
      cbs().forEach((c) => { c.onchange = count; });
      count();
      ov.el.querySelector('.rq-picker-filter').oninput = (e) => {
        const t = e.target.value.trim().toLowerCase();
        ov.el.querySelectorAll('.rq-picker-list tbody tr').forEach((tr) => tr.classList.toggle('hidden', Boolean(t) && !tr.dataset.text.includes(t)));
      };
      ov.el.querySelector('.rq-picker-clear').onclick = () => { cbs().forEach((c) => { c.checked = false; }); count(); };
      ov.el.querySelector('.rq-picker-apply').onclick = () => {
        const vals = cbs().filter((c) => c.checked).map((c) => c.value);
        ov.close();
        if (vals.length) applyPick(k, vals); else clearPick(k);
      };
    };
    // The active filters in words, e.g. "Time: 24 hours · Outcome: Blocked (any)".
    const reqFilterText = () => {
      const label = (list, k) => (list.find(([x]) => x === k) || [k, k])[1];
      const parts = [`Time: ${f.range === 'custom' ? `${f.from || 'start'} to ${f.to || 'now'}` : label(REQ_RANGES, f.range)}`];
      if (f.host) parts.push(`Host: ${(httpHosts.find((h) => String(h.id) === String(f.host)) || { name: f.host }).name}`);
      if (f.outcome) parts.push(`Outcome: ${f.outcome.split(',').map((o) => (REQ_OUTCOMES.some(([x]) => x === o) ? label(REQ_OUTCOMES, o) : reqCatLabel(o))).join(', ')}`);
      for (const [k, l] of [['hostname', 'Hostname'], ['status', 'Status'], ['method', 'Method'], ['ip', 'Client IP'], ['country', 'Country'], ['path', 'Path'], ['user', 'User'], ['q', 'Search']]) if (f[k]) parts.push(`${l}: ${f[k]}`);
      if (f.min_ms) parts.push(`Slower than ${f.min_ms} ms`);
      return parts.join(' · ');
    };
    // Country map of the requests that match the current filters.
    const openCountryMap = async () => {
      const max = countryMap.reduce((a, c) => Math.max(a, c.count), 0);
      const known = countryMap.reduce((a, c) => a + c.count, 0);
      const ov = openOverlay('Requests by Country', `<div class="rq-map">${skeletonHtml('card', 1)}</div>`, { large: true });
      const box = ov.el.querySelector('.rq-map');
      let world;
      try { world = await loadWorldMap(); } catch (e) { box.innerHTML = `<p class="form-error">Could not load the world map: ${esc(e.message)}</p>`; return; }
      box.innerHTML = `<p class="muted small rq-map-note">Based on the current filters: ${esc(reqFilterText())}</p>
        ${countryMapHtml(world)}
        <div class="rq-map-foot">
          <div class="rq-map-legend"><span class="muted small">${max ? '1' : '0'}</span><span class="rq-map-scale" aria-hidden="true"></span><span class="muted small">${max.toLocaleString()} requests</span></div>
          <span class="muted small">Click a country to filter by it.${summaryTotal > known ? ` ${(summaryTotal - known).toLocaleString()} requests have no known country.` : ''}</span></div>`;
      const counts = shadeCountryMap(box, countryMap, isBlockedOutcome(f.outcome));
      bindCountryMapTip(box, () => counts);
      box.querySelector('.rq-map-svg').addEventListener('click', (e) => {
        const p = e.target.closest('path');
        if (!p || !counts.has(p.dataset.id)) return;
        ov.close();
        applyPick('country', [p.dataset.id.toUpperCase()]);
      });
    };
    const loadSummary = async () => {
      const box = $f('rq-summary');
      if (!box) return;
      try {
        const s = await API.get(`/api/requests/summary?${reqQuery(f)}`);
        const blocked = (s.categories || []).filter((c) => c.key.startsWith('blocked_')).reduce((a, c) => a + c.count, 0);
        const errs = (s.categories || []).filter((c) => ['client_error', 'server_error', 'outage'].includes(c.key)).reduce((a, c) => a + c.count, 0);
        const res = s.bucket_sec >= 86400 ? 'd' : s.bucket_sec >= 3600 ? 'h' : 'm';
        const buckets = (s.buckets || []).map((b) => ({ t: b.ts, ...b.by_group }));
        const series = [
          { key: 'permitted', label: 'Permitted', color: CH.blue, type: 'bar', stack: true },
          { key: 'auth', label: 'Sign-in required', color: CH.aqua, type: 'bar', stack: true },
          { key: 'maintenance', label: 'Maintenance page', color: CH.ink, type: 'bar', stack: true },
          { key: 'error', label: 'Errors', color: CH.warn, type: 'bar', stack: true },
          { key: 'blocked', label: 'Blocked', color: CH.crit, type: 'bar', stack: true },
        ];
        tops = { outcome: s.categories, hostname: s.hosts, ip: s.ips, path: s.paths, status: s.statuses, country: s.countries, user: s.users };
        countryMap = s.country_map || [];
        summaryTotal = Number(s.total) || 0;
        // Each list shows its top 5; the button beside the title picks one or more of the top 100.
        const topList = (title, list, key, fmt) => `<div class="rq-top"><h4>${title}${(list || []).length ? ` <button type="button" class="btn btn-ghost btn-icon btn-sm rq-more" data-k="${key}" data-title="${esc(title)}" title="Choose from the top ${Math.min(list.length, 100)}" aria-label="Choose from the top ${Math.min(list.length, 100)}">&#9776;</button>${key === 'country' ? '<button type="button" class="btn btn-ghost btn-icon btn-sm rq-more rq-map-btn" title="Show on a world map" aria-label="Show on a world map">&#127760;</button>' : ''}` : ''}</h4>${(list || []).length ? `<ul>${list.slice(0, 5).map((c) => `<li><button type="button" class="link-btn rq-pick" data-k="${key}" data-v="${esc(c.key)}">${fmt ? fmt(c.key) : esc(c.key)}</button><span class="muted">${c.count.toLocaleString()}</span></li>`).join('')}</ul>` : '<p class="muted small">None</p>'}</div>`;
        box.innerHTML = `<div class="card">
          <div class="stat-tiles">
            <div class="stat-tile"><span class="muted small">Requests</span><strong>${Number(s.total).toLocaleString()}</strong></div>
            <div class="stat-tile"><span class="muted small">Blocked</span><strong>${blocked.toLocaleString()}</strong><span class="muted small">${s.total ? pct((blocked / s.total) * 100) : '0%'}</span></div>
            <div class="stat-tile"><span class="muted small">Errors</span><strong>${errs.toLocaleString()}</strong><span class="muted small">${s.total ? pct((errs / s.total) * 100) : '0%'}</span></div>
            <div class="stat-tile"><span class="muted small">Average response</span><strong>${fmtMs(s.avg_ms)}</strong></div>
            <div class="stat-tile"><span class="muted small">95th percentile</span><strong>${fmtMs(s.p95_ms)}</strong></div>
          </div>
          ${s.total ? timeChart('rq-chart', buckets, res, series, (v) => Number(v).toLocaleString(), { title: 'Requests over time by outcome' }) : '<p class="muted">No requests match these filters.</p>'}
          ${s.total ? `<div class="rq-tops">
            ${topList('Outcomes', s.categories, 'outcome', (k) => reqCatLabel(k))}
            ${topList('Hosts', s.hosts, 'hostname')}
            ${topList('Client IPs', s.ips, 'ip')}
            ${topList('Paths', s.paths, 'path')}
            ${topList('Status', s.statuses, 'status')}
            ${(s.countries || []).length ? topList('Countries', s.countries, 'country') : ''}
            ${(s.users || []).length ? topList('Users', s.users, 'user') : ''}
          </div>` : ''}</div>`;
        if (s.total) bindTimeChart(box, 'rq-chart', buckets, res, series, (v) => Number(v).toLocaleString());
        box.querySelectorAll('.rq-pick').forEach((b) => { b.onclick = () => applyPick(b.dataset.k, [b.dataset.v]); });
        box.querySelectorAll('.rq-more:not(.rq-map-btn)').forEach((b) => { b.onclick = () => openTopPicker(b.dataset.k, b.dataset.title); });
        box.querySelectorAll('.rq-map-btn').forEach((b) => { b.onclick = openCountryMap; });
      } catch (e) { box.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; }
    };
    const loadTable = async () => {
      const box = $f('rq-table');
      if (!box) return;
      try {
        const r = await API.get(`/api/requests?${reqQuery(f, { limit, offset })}`);
        const rows = r.rows || [];
        if (!rows.length) { box.innerHTML = '<p class="muted">No requests recorded for these filters yet. Requests appear a few seconds after Caddy serves them.</p>'; return; }
        box.innerHTML = `<div class="table-wrap"><table class="rq-table-el">
          <thead><tr><th>Time</th><th>Host</th><th>Request</th><th>Status</th><th>Time taken</th><th>Client</th><th>User</th><th>Outcome</th></tr></thead>
          <tbody>${rows.map((e) => `<tr class="rq-row" data-id="${e.id}">
            <td class="nowrap small">${esc(new Date(e.ts).toLocaleString())}</td>
            <td class="small">${esc(e.host)}</td>
            <td class="mono small rq-path"><strong>${esc(e.method)}</strong> ${esc(e.path)}${e.query ? `<span class="muted">?${esc(e.query.length > 40 ? `${e.query.slice(0, 40)}…` : e.query)}</span>` : ''}</td>
            <td>${e.status || '<span class="muted" title="Connection closed">–</span>'}</td>
            <td class="nowrap">${fmtMs(e.duration_ms)}</td>
            <td class="mono small">${esc(e.ip)}${e.country ? ` <span class="badge badge-muted">${esc(e.country)}</span>` : ''}</td>
            <td class="small">${esc(e.user || '')}</td>
            <td>${reqCatBadge(e.category)}${e.reason && e.reason !== e.category ? `<div class="muted small">${esc(e.reason)}</div>` : ''}</td></tr>`).join('')}
          </tbody></table></div>
          <div class="pager"><span class="muted small">${(offset + 1).toLocaleString()}–${(offset + rows.length).toLocaleString()} of ${Number(r.total).toLocaleString()}</span>
            <button class="btn btn-secondary btn-sm" id="rq-prev" ${offset === 0 ? 'disabled' : ''}>Previous</button>
            <button class="btn btn-secondary btn-sm" id="rq-next" ${offset + rows.length >= r.total ? 'disabled' : ''}>Next</button></div>`;
        box.querySelectorAll('.rq-row').forEach((tr) => { tr.onclick = () => openRequestDetail(rows.find((x) => String(x.id) === tr.dataset.id)); });
        $f('rq-prev').onclick = () => { offset = Math.max(0, offset - limit); loadTable(); };
        $f('rq-next').onclick = () => { offset += limit; loadTable(); };
      } catch (e) { box.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
    };
    const loadAll = () => { loadSummary(); loadTable(); };
    $f('rf-range').onchange = () => document.querySelectorAll('.rf-custom').forEach((x) => x.classList.toggle('hidden', $f('rf-range').value !== 'custom'));
    $f('rq-filters').onsubmit = (e) => { e.preventDefault(); offset = 0; read(); setExport(); loadAll(); };
    $f('rf-reset').onclick = () => { localStorage.removeItem('cmddy_req_filter'); state.subRoute = ''; renderRequests(); };
    setExport();
    loadAll();
    startPageTimer('requests', () => { if (offset === 0) loadAll(); });
  }

  function openRequestDetail(e) {
    if (!e) return;
    const row = (k, v) => (v === '' || v === null || v === undefined ? '' : `<tr><th>${k}</th><td class="mono">${esc(String(v))}</td></tr>`);
    const ov = openOverlay('Request details', `
      <div class="table-wrap"><table class="kv-table">
        ${row('Time', new Date(e.ts).toLocaleString())}${row('Host', e.host)}${row('Method', e.method)}${row('Path', e.path)}${row('Query', e.query)}
        ${row('Protocol', e.proto)}${row('Status', e.status || 'connection closed')}${row('Time taken', fmtMs(e.duration_ms))}
        ${row('Upstream', e.upstream)}${e.upstream ? row('Upstream time', fmtMs(e.upstream_ms)) : ''}${row('Response size', fmtBytes(e.size))}${row('Request body', e.bytes_in ? fmtBytes(e.bytes_in) : '')}
        ${row('Client IP', e.ip)}${row('Country', e.country)}${row('User', e.user)}${row('User agent', e.user_agent)}${row('Referrer', e.referer)}
        <tr><th>Outcome</th><td>${reqCatBadge(e.category)} ${esc(e.reason || '')}</td></tr>
      </table></div>
      ${e.host_id ? `<fieldset class="fieldset" id="rd-why-box"><legend>${String(e.category || '').startsWith('blocked_') ? 'Why was this blocked?' : 'Why was this let through?'}</legend>
        <p class="muted small">Each rule checked in Caddy's order against this request (IP, path, method, country and recorded status), using the current settings, ban lists and GeoIP database.</p>
        <div id="rd-why"><p class="muted">Checking the rules...</p></div></fieldset>` : ''}
      <div class="modal-footer">
        ${e.host_id ? '<button type="button" class="btn btn-secondary" id="rd-host">Same host</button>' : ''}
        <button type="button" class="btn btn-secondary" id="rd-ip">Same client IP</button>
        ${state.caps.fail2ban && e.ip && canEditAnyHost() ? '<span class="muted small" id="rd-ban-state"></span><button type="button" class="btn btn-danger hidden" id="rd-ban">Ban IP</button>' : ''}
        <button type="button" class="btn btn-primary" id="rd-close">Close</button>
      </div>`, { large: true });
    ov.$('#rd-close').onclick = ov.close;
    bindRequestBan(ov, e);
    const refilter = (patch) => {
      let f = {};
      try { f = JSON.parse(localStorage.getItem('cmddy_req_filter') || '{}'); } catch { /* none */ }
      localStorage.setItem('cmddy_req_filter', JSON.stringify({ ...f, ...patch }));
      ov.close();
      state.subRoute = '';
      renderRequests();
    };
    ov.$('#rd-ip').onclick = () => refilter({ ip: e.ip });
    if (e.host_id) {
      API.post(`/api/hosts/${e.host_id}/test-request`, { request_id: e.id, ip: e.ip || '', path: e.path || '/', method: e.method || '', country: (e.country || '').toUpperCase() })
        .then((r) => { const box = ov.$('#rd-why'); if (box) box.innerHTML = testerResultHtml(r); })
        .catch((err) => { const box = ov.$('#rd-why'); if (box) box.innerHTML = `<p class="form-error">${esc(err.message)}</p>`; });
    }
    if (ov.$('#rd-host')) ov.$('#rd-host').onclick = () => refilter({ host: String(e.host_id) });
  }

  // fail2ban quick action in the request popup: "Ban IP" when the client isn't banned,
  // "Extend ban" (by the policy's ban time) when it is.
  function bindRequestBan(ov, e) {
    const btn = ov.$('#rd-ban');
    if (!btn) return;
    const label = ov.$('#rd-ban-state');
    let banTime = 3600;
    let banned = null;
    const refresh = async () => {
      const [bans, ts] = await Promise.all([API.get('/api/threat/bans').catch(() => []), API.get('/api/threat/settings').catch(() => ({}))]);
      if (!ov.el.isConnected) return;
      const pol = (ts && (ts.policy || (ts.settings && ts.settings.policy))) || {};
      if (Number.isFinite(pol.ban_time)) banTime = pol.ban_time;
      banned = (bans || []).find((b) => b.ip === e.ip && (!b.host_id || b.host_id === e.host_id)) || null;
      btn.textContent = banned ? 'Extend ban' : 'Ban IP';
      btn.disabled = Boolean(banned && !banned.expires_at);
      btn.title = banned ? (banned.expires_at ? `Adds ${durText(banTime)} to the ban` : 'Banned permanently') : `Ban ${e.ip} for ${banTime ? durText(banTime) : 'ever'}`;
      label.textContent = banned ? (banned.expires_at ? `Banned until ${formatTime(banned.expires_at)}` : 'Banned permanently') : 'Not banned';
      btn.classList.remove('hidden');
    };
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await API.post('/api/threat/bans', { ip: e.ip, host_id: e.host_id || 0, duration: banTime, extend: Boolean(banned), reason: `from request history (${e.method || ''} ${e.path || ''})`.trim() });
        Toast.show(banned ? `Extended the ban of ${e.ip}` : `Banned ${e.ip}`, 'success');
      } catch (err) { Toast.show(err.message, 'error'); }
      await refresh();
    };
    refresh();
  }

  // ---------- Build Center: plugins CMDdy supports ----------
  const SUPPORTED_PLUGINS = [
    { key: 'l4', cat: 'layer4', path: 'github.com/mholt/caddy-l4', label: 'caddy-l4', desc: 'Layer 4 TCP/UDP hosts and protocol matchers (SSH, RDP, WireGuard...)' },
    { key: 'geoip', cat: 'access', path: 'github.com/porech/caddy-maxmind-geolocation', label: 'MaxMind GeoIP', desc: 'Country allow / block filters on hosts' },
    { key: 'fail2ban', cat: 'threats', path: 'github.com/Javex/caddy-fail2ban@main', label: 'fail2ban', desc: 'Ban IPs that keep failing (built-in ban engine or your own fail2ban)' },
    { key: 'crowdsec', cat: 'threats', path: 'github.com/hslatman/caddy-crowdsec-bouncer/http', label: 'CrowdSec (HTTP)', desc: 'Block HTTP clients with CrowdSec decisions' },
    { key: 'crowdsec_l4', cat: 'threats', path: 'github.com/hslatman/caddy-crowdsec-bouncer/layer4', label: 'CrowdSec (Layer 4)', desc: 'Block TCP/UDP clients on L4 hosts (needs caddy-l4)' },
    { key: 'security', cat: 'access', path: 'github.com/greenpau/caddy-security', label: 'caddy-security', desc: 'Sign-in portals (local accounts, OIDC/OAuth) and authorization policies' },
    { key: 'ratelimit', cat: 'traffic', path: 'github.com/mholt/caddy-ratelimit', label: 'caddy-ratelimit', desc: 'Global and per-host rate limits (429 Too Many Requests)' },
    { key: 'waf', cat: 'threats', path: 'github.com/corazawaf/coraza-caddy/v2', label: 'Coraza WAF', desc: 'Web application firewall with the OWASP Core Rule Set' },
    { key: 'remote_host', cat: 'access', path: 'github.com/muety/caddy-remote-host', label: 'caddy-remote-host', desc: 'Hostname (DNS) rules in IP access lists' },
  ];
  // Table sections, in display order.
  const PLUGIN_CATEGORIES = [
    { id: 'access', label: 'Access control' },
    { id: 'threats', label: 'Threat protection' },
    { id: 'traffic', label: 'Traffic' },
    { id: 'layer4', label: 'Layer 4' },
    { id: 'dns', label: 'DNS providers' },
  ];
  // The fixed plugins plus one caddy-dns plugin per catalogue provider.
  const supportedPlugins = () => SUPPORTED_PLUGINS.concat(dnsCatalog().map((p) => ({
    key: `dns:${p.id}`, cat: 'dns', path: p.module, label: `${p.name} DNS`, desc: `DNS-01 challenges and wildcard certificates via ${p.name}`,
  })));
  function pluginInBinary(key) {
    if (key.startsWith('dns:')) return Array.isArray(state.caps.dns_providers) && state.caps.dns_providers.includes(key.slice(4));
    return Boolean(state.caps[key]);
  }
  // Hides supported-plugin rows (and empty category headers) that don't match the search box.
  function filterSupportedPlugins() {
    const wrap = document.getElementById('supported-plugins');
    const box = document.getElementById('sp-search');
    if (!wrap || !box) return;
    const terms = box.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const shown = new Set();
    wrap.querySelectorAll('tr.sp-row').forEach((tr) => {
      const text = tr.textContent.toLowerCase();
      const ok = terms.every((t) => text.includes(t));
      tr.classList.toggle('hidden', !ok);
      if (ok) shown.add(tr.dataset.cat);
    });
    wrap.querySelectorAll('tr.sp-cat').forEach((tr) => tr.classList.toggle('hidden', !shown.has(tr.dataset.cat)));
    const empty = wrap.querySelector('#sp-empty');
    if (empty) empty.classList.toggle('hidden', shown.size > 0);
  }
  async function loadSupportedPlugins() {
    const wrap = document.getElementById('supported-plugins');
    if (!wrap) return;
    const editable = canEditGlobal();
    let list = [];
    try { list = (await API.get('/api/plugins')) || []; } catch { /* none */ }
    const added = new Map(list.map((p) => [modBase(p.module_path), p]));
    wrap.innerHTML = `<div class="table-wrap"><table class="table-compact sp-table">
      <thead><tr><th class="center">Include</th><th>Plugin</th><th>Enables</th><th>Current Caddy</th></tr></thead>
      <tbody>${PLUGIN_CATEGORIES.map((c) => {
        const rows = supportedPlugins().filter((q) => q.cat === c.id);
        if (!rows.length) return '';
        return `<tr class="sp-cat" data-cat="${c.id}"><th colspan="4">${esc(c.label)} <span class="muted small">(${rows.length})</span></th></tr>${rows.map((q) => {
        const inList = added.has(modBase(q.path));
        const inBin = pluginInBinary(q.key);
        return `<tr class="sp-row" data-cat="${c.id}"><td class="center"><input type="checkbox" class="sp-chk" data-path="${esc(q.path)}" ${checked(inList)} ${editable ? '' : 'disabled'}></td>
          <td class="sp-name"><strong>${esc(q.label)}</strong> <span class="muted mono small" title="${esc(q.path)}">${esc(q.path.split('@')[0].replace(/^github\.com\//, ''))}</span></td><td class="small sp-desc" title="${esc(q.desc)}">${esc(q.desc)}</td>
          <td class="nowrap">${inBin ? '<span class="badge badge-sm badge-accent">installed</span>' : '<span class="badge badge-sm badge-muted">not installed</span>'}</td></tr>`;
      }).join('')}`;
      }).join('')}</tbody></table></div>
      <p class="muted hidden" id="sp-empty">No plugins match the search.</p>
      <p class="muted small">Ticked plugins are in the next build. Every feature works without them: options that need a plugin are shown greyed out with its name until a Caddy with it is running.</p>`;
    filterSupportedPlugins();
    // Quick picks: add (or remove) many supported plugins at once.
    const quick = () => document.querySelectorAll('.sp-quick-btn, #supported-plugins .sp-chk');
    const bulk = async (want, btn) => {
      quick().forEach((b) => { b.disabled = true; });
      let addedN = 0;
      let removedN = 0;
      const errs = [];
      for (const q of supportedPlugins()) {
        const ex = added.get(modBase(q.path));
        try {
          if (want(q) && !ex) {
            const [p, v] = q.path.split('@');
            await API.post('/api/plugins', { module_path: p, version: v || '' });
            addedN++;
          } else if (!want(q) && ex && btn === 'none') {
            await API.del(`/api/plugins/${ex.id}`);
            removedN++;
          }
        } catch (err) { errs.push(`${q.label}: ${err.message}`); }
      }
      if (errs.length) Toast.show(errs.join('; '), 'error');
      else Toast.show(btn === 'none' ? `Removed ${removedN} plugin${removedN === 1 ? '' : 's'} from the build list` : `Added ${addedN} plugin${addedN === 1 ? '' : 's'} to the build list`, 'success');
      await loadSupportedPlugins();
      document.querySelectorAll('.sp-quick-btn').forEach((b) => { b.disabled = false; });
      loadPluginsList();
    };
    if (editable) {
      document.getElementById('sp-all-features').onclick = async () => {
        let dns = '';
        try { dns = ((await API.get('/api/tls')) || {}).dns_provider || ''; } catch { /* no access to TLS settings */ }
        bulk((q) => !q.key.startsWith('dns:') || q.key === `dns:${dns}`, 'features');
      };
      document.getElementById('sp-all').onclick = () => bulk(() => true, 'all');
      document.getElementById('sp-none').onclick = () => bulk(() => false, 'none');
    }
    wrap.querySelectorAll('.sp-chk').forEach((c) => {
      c.onchange = async () => {
        const path = c.dataset.path;
        try {
          if (c.checked) {
            const [p, v] = path.split('@');
            await API.post('/api/plugins', { module_path: p, version: v || '' });
          } else {
            const ex = added.get(modBase(path));
            if (ex) await API.del(`/api/plugins/${ex.id}`);
          }
          loadPluginsList();
        } catch (err) { Toast.show(err.message, 'error'); c.checked = !c.checked; }
      };
    });
  }

  async function renderTLS() {
    const main = pageRoot('tls');
    main.innerHTML = '<div class="card"><p class="muted">Loading TLS configuration...</p></div>';
    try {
      const [tc, provs] = await Promise.all([API.get('/api/tls'), API.get('/api/dns-providers').catch(() => [])]);
      const editable = canEditFeature('tls');
      const typeName = (k) => ((dnsCatalog().find((p) => p.id === k) || {}).name || k);
      main.innerHTML = `${tabPluginBanners(provs.map((p) => `dns:${p.provider}`))}
        <div class="card">
          <div class="card-header"><div><h3>Global TLS, ACME &amp; DNS-01</h3>
            <p class="muted">Used by every host whose certificate source is "Automatic". Hosts can override TLS versions and on-demand issuance in their Certificates &amp; TLS tab.</p></div>
            <span id="tls-acme-state" class="nowrap"></span></div>
          <form id="tls-form"><fieldset ${editable ? '' : 'disabled'} class="plain-fieldset">
            ${sectionHtml({ title: 'ACME Issuance', body: `<div class="form-row">
              <div class="form-group"><label for="tls-email">ACME Registration Email</label><input type="email" id="tls-email" value="${esc(tc.acme_email)}" placeholder="admin@example.com"></div>
              <div class="form-group"><label for="tls-ca">Certificate Authority</label>
                <select id="tls-ca">${opt('local', 'None: local certificates only', tc.cert_authority)}${opt('production', "Let's Encrypt (production)", tc.cert_authority)}${opt('staging', "Let's Encrypt (staging)", tc.cert_authority)}${opt('zerossl', 'ZeroSSL', tc.cert_authority)}</select></div>
            </div>
            <div class="form-group"><label for="tls-dns-default">Default DNS-01 Provider${infoHtml('Used for every automatic certificate and for wildcards set to the default. Add providers in the card below.')}</label>
              <select id="tls-dns-default" data-search>${opt('0', 'None (HTTP-01 / TLS-ALPN-01)', String(tc.dns_provider_id || 0))}${provs.map((p) => opt(String(p.id), `${p.name} (${typeName(p.provider)})${hasDNSModule(p.provider) ? '' : ' - plugin missing'}`, String(tc.dns_provider_id || 0))).join('')}</select></div>
            <div class="form-group"><label for="tls-resolvers">DNS Resolvers${infoHtml("Name servers Caddy asks during TLS work, such as checking that a DNS-01 challenge record has propagated. IP addresses separated by spaces, each with an optional :port (53 when left out), e.g. 1.1.1.1 8.8.8.8. Blank uses the operating system's resolvers. Caddy's tls_resolvers option; needs Caddy 2.11.2 or newer.")}</label>
              <input type="text" id="tls-resolvers" class="mono" value="${esc((tc.resolvers || []).join(' '))}" placeholder="Blank = operating system resolvers"></div>` })}
            ${sectionHtml({ title: 'Certificate Lifetime & Renewal', body: `<div class="form-row">
              <div class="form-group tls-le-only"><label for="tls-profile">Let's Encrypt Certificate Lifetime${infoHtml("Shorter certificates limit the damage if a key leaks. Caddy renews them automatically (a 6-day certificate after about 4 days), so Caddy must be running and able to reach Let's Encrypt. Short-lived certificates have no OCSP or CRL entries. Needs Caddy 2.10 or newer.")}</label>
                <select id="tls-profile">${opt('', 'Classic: 90 days (default)', tc.acme_profile || '')}${opt('tlsserver', 'TLS server profile (Let\'s Encrypt\'s newer default)', tc.acme_profile || '')}${opt('shortlived', 'Short-lived: about 6 days', tc.acme_profile || '')}</select></div>
              <div class="form-group"><label for="tls-renew-ratio">Renewal Threshold${infoHtml("Renew certificates when this share of their lifetime is left. Caddy's renewal_window_ratio, for every certificate Caddy manages (Let's Encrypt, ZeroSSL, wildcards and the local CA): 0.5 renews a 90-day certificate with 45 days left. Blank keeps Caddy's default of a third. Imported certificates can't be renewed by Caddy; CMDdy warns before they expire.")}</label>
                <input type="number" id="tls-renew-ratio" min="0.05" max="0.9" step="0.05" value="${tc.renewal_window_ratio ? esc(tc.renewal_window_ratio) : ''}" placeholder="0.33 (Caddy default)"></div>
            </div>` })}
            ${sectionHtml({ title: 'TLS Versions', body: `<div class="form-group"><label for="tls-protocols">Allowed TLS Versions${infoHtml('For every host set to "Inherit global" in its Certificates & TLS tab. Caddy\'s default allows TLS 1.2 and 1.3.')}</label>
              <select id="tls-protocols">${opt('', 'Caddy default (TLS 1.2 and 1.3)', tc.tls_protocols || '')}${opt('tls1.2-tls1.3', 'TLS 1.2 and 1.3 (explicit)', tc.tls_protocols || '')}${opt('tls1.3', 'TLS 1.3 only', tc.tls_protocols || '')}${opt('tls1.2', 'TLS 1.2 only', tc.tls_protocols || '')}</select></div>` })}
            ${sectionHtml({ title: 'On-Demand TLS', info: 'Caddy obtains a host\'s certificate during the first TLS handshake for one of its names instead of at startup. Useful for wildcard hostnames without DNS-01 and for many hostnames. CMDdy approves only names of hosts that use on-demand TLS.', body: `
              <label class="toggle-label block"><input type="checkbox" id="tls-ondemand" ${checked(tc.on_demand)}> Use on-demand TLS for hosts that inherit this setting</label>
              <div class="form-row">
                <div class="form-group"><label for="tls-od-interval">Rate Limit Interval${infoHtml('In seconds. At most "Burst" new certificates are approved in this time. Blank (with a blank burst) = no limit. Applies to all hosts together.')}</label>
                  <input type="number" id="tls-od-interval" min="1" max="86400" step="1" value="${tc.on_demand_interval || ''}" placeholder="Seconds, e.g. 60"></div>
                <div class="form-group"><label for="tls-od-burst">Rate Limit Burst${infoHtml('How many new certificates may be approved per interval.')}</label>
                  <input type="number" id="tls-od-burst" min="1" max="10000" step="1" value="${tc.on_demand_burst || ''}" placeholder="e.g. 5"></div>
              </div>` })}
            ${editable ? '<button type="submit" class="btn btn-primary">Save TLS configuration</button>' : ''}
          </fieldset></form>
        </div>
        <div class="card" id="tls-dns-card">
          <div class="card-header"><div><h3>DNS Challenge Providers</h3>
            <p class="muted">Accounts CMDdy can use for the DNS-01 challenge (needed for wildcard certificates and hosts that aren't reachable from the internet). Add one per DNS host or account; each wildcard certificate picks which one to use.</p></div>
            ${editable ? '<button type="button" class="btn btn-primary btn-sm" id="dns-add">+ Add provider</button>' : ''}</div>
          ${provs.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Provider</th><th>Used by</th><th></th></tr></thead><tbody>${provs.map((p) => `<tr class="dns-row" data-id="${p.id}">
            <td>${esc(p.name)}${p.default ? ' <span class="badge badge-accent">default</span>' : ''}</td>
            <td>${esc(typeName(p.provider))}${hasDNSModule(p.provider) ? '' : ` ${needsBadge(`dns:${p.provider}`, false)}`}</td>
            <td>${(p.wildcards || []).length ? p.wildcards.map((w) => `<span class="badge badge-muted mono">${esc(w)}</span>`).join(' ') : '<span class="muted">no wildcards</span>'}</td>
            <td class="nowrap">${editable ? `<button type="button" class="btn btn-secondary btn-sm dns-edit" data-id="${p.id}">Edit</button> <button type="button" class="btn btn-danger btn-sm dns-del" data-id="${p.id}" data-name="${esc(p.name)}">Delete</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
    : '<p class="muted">No DNS-01 providers yet. Certificates use the HTTP-01 and TLS-ALPN-01 challenges.</p>'}
        </div>`;
      // Public certificates need an ACME email (or a DNS-01 provider); without one Caddy
      // only uses its local CA, so an instance not yet on the internet makes no requests.
      const acmeState = () => {
        const le = ['production', 'staging'].includes(document.getElementById('tls-ca').value);
        document.querySelectorAll('.tls-le-only').forEach((el) => el.classList.toggle('hidden', !le));
        const email = document.getElementById('tls-email').value.trim();
        const ca = document.getElementById('tls-ca').value;
        const dns = document.getElementById('tls-dns-default').value !== '0';
        const on = ca !== 'local' && (email || dns);
        document.getElementById('tls-acme-state').innerHTML = on
          ? `<span class="badge badge-accent">Public certificates on</span>${infoHtml(`Hosts set to Automatic get certificates from ${document.getElementById('tls-ca').selectedOptions[0].textContent}. The hostnames must reach this Caddy from the internet${dns ? ' (or pass the DNS-01 challenge)' : ' on ports 80 and 443'}.`)}`
          : `<span class="badge badge-muted">Public certificates off</span>${infoHtml(`${ca === 'local' ? 'The certificate authority is set to none.' : 'No ACME email or DNS-01 provider is set.'} Caddy won't contact Let's Encrypt or ZeroSSL: hosts set to Automatic use certificates from Caddy's local CA (browsers warn until you trust it). Enter an email and pick an authority when the instance is reachable from the internet.`)}`;
      };
      ['tls-email', 'tls-ca', 'tls-dns-default'].forEach((id) => document.getElementById(id).addEventListener('input', acmeState));
      ['tls-ca', 'tls-dns-default'].forEach((id) => document.getElementById(id).addEventListener('change', acmeState));
      acmeState();
      if (!editable) return;
      document.getElementById('dns-add').onclick = () => openDNSProviderDialog(null, renderTLS);
      main.querySelectorAll('.dns-edit').forEach((b) => { b.onclick = () => openDNSProviderDialog(provs.find((p) => String(p.id) === b.dataset.id), renderTLS); });
      main.querySelectorAll('.dns-del').forEach((b) => {
        b.onclick = async () => {
          if (!await confirmAction(`Delete the DNS-01 provider "${b.dataset.name}"? Wildcards that use it go back to the default provider.`)) return;
          try { await API.del(`/api/dns-providers/${b.dataset.id}`); Toast.show('DNS provider deleted (pending apply)', 'success'); refreshTopbarStatus(); renderTLS(); } catch (err) { Toast.show(err.message, 'error'); }
        };
      });
      document.getElementById('tls-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await API.put('/api/tls', {
            acme_email: document.getElementById('tls-email').value.trim(),
            cert_authority: document.getElementById('tls-ca').value,
            dns_provider_id: Number(document.getElementById('tls-dns-default').value) || 0,
            acme_profile: document.getElementById('tls-profile').value,
            renewal_window_ratio: Number(document.getElementById('tls-renew-ratio').value) || 0,
            tls_protocols: document.getElementById('tls-protocols').value,
            on_demand: document.getElementById('tls-ondemand').checked,
            on_demand_interval: Number(document.getElementById('tls-od-interval').value) || 0,
            on_demand_burst: Number(document.getElementById('tls-od-burst').value) || 0,
            resolvers: document.getElementById('tls-resolvers').value.split(/[\s,]+/).filter(Boolean),
          });
          Toast.show('TLS configuration saved (pending apply)', 'success');
          refreshTopbarStatus();
          renderTLS();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
    } catch (e) {
      main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
    }
  }

  // Add or edit one DNS-01 challenge provider (type and credentials).
  function openDNSProviderDialog(p, onSaved) {
    const isNew = !p;
    p = p || { name: '', provider: '', credentials: '{}' };
    let creds = {};
    try { creds = JSON.parse(p.credentials || '{}'); } catch { /* none */ }
    const types = dnsCatalog().map((c) => [c.id, c.name]).concat(p.provider && !dnsCatalog().some((c) => c.id === p.provider) ? [[p.provider, p.provider]] : []);
    const ov = openOverlay(isNew ? 'Add DNS-01 provider' : `Edit DNS-01 provider: ${esc(p.name)}`, `<form id="dnsp-form">
      <div class="form-row">
        <div class="form-group"><label for="dnsp-name">Name</label><input type="text" id="dnsp-name" maxlength="80" value="${esc(p.name)}" placeholder="e.g. Cloudflare (main account)"></div>
        <div class="form-group"><label for="dnsp-type">Provider</label><select id="dnsp-type" data-search><option value="">Pick a provider...</option>${types.map(([k, l]) => `<option value="${esc(k)}" ${p.provider === k ? 'selected' : ''} ${hasDNSModule(k) ? '' : needsAttr(`dns:${k}`, false)}>${esc(l)}${hasDNSModule(k) ? '' : ` (needs caddy-dns/${esc(k)})`}</option>`).join('')}</select></div>
      </div>
      <div id="dnsp-plugin"></div>
      <div id="dnsp-creds"></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="dnsp-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add provider' : 'Save provider'}</button></div>
    </form>`, { large: true });
    const type = ov.$('#dnsp-type');
    const renderCreds = () => {
      const fields = dnsProviderFields(type.value);
      ov.$('#dnsp-plugin').innerHTML = type.value && !hasDNSModule(type.value) ? `<p class="muted small">${needsBadge(`dns:${type.value}`, false)} Challenges with this provider fail until Caddy is built with its plugin (Build Center).</p>` : '';
      ov.$('#dnsp-creds').innerHTML = fields.length === 0 ? '' : `<div class="form-row">${fields.map((f) => `
        <div class="form-group"><label>${esc(f.label)}${f.optional ? ' <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button>' : ''}</label>
        <input type="${f.secret ? 'password' : 'text'}" class="dns-cred-input" data-key="${esc(f.key)}" value="${esc(type.value === p.provider ? (creds[f.key] || '') : '')}" autocomplete="off"></div>`).join('')}</div>`;
    };
    type.onchange = renderCreds;
    renderCreds();
    ov.$('#dnsp-cancel').onclick = ov.close;
    ov.$('#dnsp-form').onsubmit = async (e) => {
      e.preventDefault();
      const out = {};
      ov.$$('.dns-cred-input').forEach((inp) => { if (inp.value.trim()) out[inp.dataset.key] = inp.value.trim(); });
      const body = { name: ov.$('#dnsp-name').value.trim(), provider: type.value, credentials: JSON.stringify(out) };
      try {
        if (isNew) await API.post('/api/dns-providers', body); else await API.put(`/api/dns-providers/${p.id}`, body);
        ov.close();
        Toast.show('DNS provider saved (pending apply)', 'success');
        refreshTopbarStatus();
        if (onSaved) onSaved();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  function statsInfoText(info) {
    const r = (info && info.rows) || {};
    return `Stored: ${formatNum(r.m || 0)} minute, ${formatNum(r.h || 0)} hour, ${formatNum(r.d || 0)} day and ${formatNum(r.w || 0)} week rows${info && info.oldest ? `, oldest ${formatTime(info.oldest)}` : ''}. Database size ${formatBytes((info && info.db_bytes) || 0)}.`;
  }

  // The missing-database warning sits at the top of the GeoIP tab, like a missing plugin.
  function geoMissingBanner(geo) {
    if (geo && geo.exists) return '';
    return `<div class="tab-banners"><div class="pending-banner" id="geo-missing">No country database found at <span class="mono">${esc((geo && geo.path) || '')}</span>. Hosts with a country filter can't be applied until you download one below.</div></div>`;
  }
  function geoStatusHtml(geo) {
    if (!geo || !geo.exists) return '<p class="muted small">No country database yet.</p>';
    const src = { dbip: 'DB-IP Lite', maxmind: 'MaxMind GeoLite2' }[geo.source];
    // A file CMDdy downloaded can be fetched again from the same source, then Caddy reloads it.
    const refresh = src ? `<div class="btn-row"><button type="button" id="geo-refresh" class="btn btn-secondary btn-sm" data-source="${esc(geo.source)}" title="Download the latest ${esc(src)} database again and reload Caddy">&#8635; Refresh database</button>
      <span class="muted small">From ${esc(src)}.</span></div>` : '';
    return `<div class="info-banner">&#10003; Country database ready: <span class="mono">${esc(geo.path)}</span> (${esc(formatBytes(geo.size))}, updated ${esc(relTime(geo.modified))})</div>${refresh}`;
  }

  // ========== Global Settings ==========
  // Settings > Caddy shows the dashboard's Caddy Supervisor card on top.
  function showSettingsCaddyCards(on) {
    const top = document.getElementById('settings-caddy-top');
    if (!top) return;
    top.classList.toggle('hidden', !on);
    clearInterval(state.settingsCaddyTimer);
    if (!on) return;
    const poll = async () => {
      if (!top.isConnected) { clearInterval(state.settingsCaddyTimer); return; }
      renderSupervisorStatus(await API.get('/api/status').catch(() => null));
    };
    if (!top.dataset.bound) {
      top.dataset.bound = '1';
      bindSupervisorCard(poll);
      document.getElementById('btn-caddy-stats').onclick = openCaddyStats;
    }
    poll();
    state.settingsCaddyTimer = setInterval(() => { if (!document.hidden) poll(); }, 5000);
  }

  // ========== Error pages (Proxy Settings tab) ==========
  // A storage card (Custom HTML in the Caddyfile or in files on disk), then one card per page,
  // each with a mode dropdown and a Preview button. The pages are global: every host's
  // refusals (and names no host matches) use them.
  const ERROR_PAGE_INFO = {
    401: ['401 Unauthorized', 'Sign-in required: basic auth and sign-in rules without valid credentials.'],
    403: ['403 Forbidden', 'Refused by IP rules, LAN-only, access lists, country filters or threat blocking set to answer 403.'],
    404: ['404 Not Found', 'Missing files on static sites, and access rules set to hide the site as 404.'],
    429: ['429 Too Many Requests', 'Rate limits (Access Control > Rate Limits).'],
    500: ['500 Internal Server Error', 'Caddy hit an error of its own while handling the request.'],
    502: ['502 Bad Gateway', 'The backend could not be reached or sent an invalid response.'],
    503: ['503 Service Unavailable', 'No backend is available, or the sign-in service is down.'],
    504: ['504 Gateway Timeout', 'The backend took too long to answer.'],
  };
  const ERROR_PAGE_MODES = [['default', 'Caddy default (plain text)'], ['page', 'Built-in page'], ['html', 'Custom HTML'], ['redirect', 'Redirect']];
  const UNKNOWN_HOST_MODES = [['none', 'Caddy default (empty response)'], ['404', '404 Not Found (plain text)'], ['page', 'Built-in page'], ['html', 'Custom HTML'],
    ['redirect', 'Redirect to a custom destination'], ['444', 'No response (close the connection)']];
  function errorPageSections(p, ids) {
    return `${sectionHtml({ title: 'Page', cls: 'ep-show-page ep-show-html', info: 'Title and message of the built-in page; {{title}} and {{message}} in custom HTML. Both can use the page variables.', body: `<div class="form-row">
        <div class="form-group"><label for="${ids.title}">Title</label><input type="text" id="${ids.title}" class="ep-title" maxlength="200" value="${esc(p.title || '')}"></div>
        <div class="form-group"><label for="${ids.msg}">Message</label><input type="text" id="${ids.msg}" class="ep-msg" maxlength="2000" value="${esc(p.message || '')}"></div></div>` })}
      ${sectionHtml({ title: 'Custom HTML', cls: 'ep-show-html ep-inline', info: 'A complete HTML document. Variables such as {{host}} are filled in per request and HTML-escaped.', body: `<div class="form-group">
        <label for="${ids.html}">HTML</label><textarea id="${ids.html}" class="code-input ep-html" rows="8" spellcheck="false" placeholder="<!doctype html><h1>{{status}} {{title}}</h1>">${esc(ids.htmlValue ?? p.html ?? '')}</textarea></div>` })}
      ${sectionHtml({ title: 'Custom HTML File', cls: 'ep-show-html ep-disk', body: `<div class="form-group">
        <label for="${ids.path}">File Path${infoHtml('Full path to an .html or .htm file. Leave empty for the default file in the data folder. Caddy reads the file on every request, so edits show without an apply.')}</label>
        <input type="text" id="${ids.path}" class="ep-path mono" value="${esc(p.path || '')}" placeholder="${esc(ids.pathDefault)}" pattern=".*\\.[Hh][Tt][Mm][Ll]?" title="Full path to an .html or .htm file" ${isAdmin() ? '' : 'disabled'}></div>` })}
      ${sectionHtml({ title: 'Redirect', cls: 'ep-show-redirect', body: `<div class="form-group">
        <label for="${ids.url}">Redirect Destination${infoHtml('Visitors get a 302 redirect to this address.')}</label><input type="text" id="${ids.url}" class="ep-url mono" value="${esc(ids.urlValue ?? p.redirect_url ?? '')}" placeholder="https://example.com"></div>` })}`;
  }
  function errorPagesHtml(gs, eps) {
    const pages = Object.fromEntries(((eps && eps.pages) || []).map((p) => [p.code, p]));
    const action = gs.unknown_host_action || 'none';
    const dir = (eps && eps.dir) || '';
    const sep = dir.includes('\\') && !dir.includes('/') ? '\\' : '/';
    const pathDefault = (code) => (dir ? `${dir}${sep}${code}.html` : '');
    const storage = `<div class="card" id="ep-storage-card">
        <div class="card-header"><div><h3>Page Storage</h3><p class="muted">Where Custom HTML pages are kept. Built-in pages and redirects always live in the Caddyfile.</p></div></div>
        ${sectionHtml({ title: 'Custom HTML', body: `
          <label class="toggle-label block"><input type="checkbox" id="ep-on-disk" ${checked(eps && eps.storage === 'disk')} ${isAdmin() ? '' : 'disabled'}> Store Custom HTML Pages on Disk${infoHtml(`Caddy serves each Custom HTML page from a file, so you or another program can edit it. A missing file is created from the page's current HTML. In files, write variables as Caddy template actions between [% and %], such as [% .Req.Host | html %]. Default folder: ${dir}. Only admins can change this.`)}</label>` })}
      </div>`;
    const previewBtn = '<div class="btn-row"><button type="button" class="btn btn-secondary btn-sm ep-preview">Preview</button></div>';
    const unknown = `<div class="card ep-card" id="ep-card-unknown" data-code="unknown">
        <div class="card-header"><div><h3>Unknown Hosts</h3><p class="muted">What clients get when they request a hostname that no host matches.</p></div>${previewBtn}</div>
        ${sectionHtml({ title: 'Response', info: 'Applies to plain HTTP on every port Caddy serves, and to names under a wildcard certificate that no host uses. Other HTTPS names have no certificate, so clients see a TLS error before any response.', body: `<div class="form-group">
          <label for="gs-unknown">Response</label><select id="gs-unknown" class="ep-mode">${UNKNOWN_HOST_MODES.map(([k, l]) => opt(k, l, action)).join('')}</select></div>` })}
        ${errorPageSections(pages.unknown || {}, { title: 'ep-unknown-title', msg: 'ep-unknown-msg', html: 'gs-html', url: 'gs-redirect-url', path: 'ep-unknown-path', pathDefault: pathDefault('unknown'), htmlValue: gs.unknown_host_html || '', urlValue: gs.unknown_host_redirect_url || '' })}
      </div>`;
    const codes = Object.keys(ERROR_PAGE_INFO).map((code) => {
      const p = pages[code] || {};
      const [title, sub] = ERROR_PAGE_INFO[code];
      return `<div class="card ep-card" id="ep-card-${code}" data-code="${code}">
        <div class="card-header"><div><h3>${esc(title)}</h3><p class="muted">${esc(sub)}</p></div>${previewBtn}</div>
        ${sectionHtml({ title: 'Response', info: Number(code) >= 500 ? 'Only errors Caddy raises itself: a backend\'s own 5xx responses pass through unchanged. Where a host has the Backend Down page (Monitoring > Health Checks) or a sign-in service is down, those pages are shown instead.' : '', body: `<div class="form-group"><label for="ep-${code}-mode">Response</label>
          <select id="ep-${code}-mode" class="ep-mode">${ERROR_PAGE_MODES.map(([k, l]) => opt(k, l, p.mode || 'default')).join('')}</select></div>` })}
        ${errorPageSections(p, { title: `ep-${code}-title`, msg: `ep-${code}-msg`, html: `ep-${code}-html`, url: `ep-${code}-url`, path: `ep-${code}-path`, pathDefault: pathDefault(code) })}
      </div>`;
    }).join('');
    const vars = `<div class="card" id="ep-vars-card">
        <div class="card-header"><div><h3>Page Variables</h3><p class="muted">Use these in titles, messages and custom HTML. Caddy fills them in for each request, HTML-escaped.</p></div></div>
        <div class="table-wrap"><table class="data-table compact" data-nofilter><thead><tr><th>Variable</th><th>Meaning</th><th>Example</th></tr></thead><tbody>
          ${((eps && eps.vars) || []).map((v) => `<tr><td class="mono">{{${esc(v.name)}}} ${copyHtml(`{{${v.name}}}`, 'Copy variable')}</td><td>${esc(v.desc)}</td><td class="mono">${esc(v.sample)}</td></tr>`).join('')}
        </tbody></table></div></div>`;
    return storage + unknown + codes + vars;
  }
  // readErrorPage reads one card; unknown hosts keep their mode, HTML and redirect in the global settings.
  function readErrorPage(card) {
    const v = (sel) => (card.querySelector(sel) || {}).value || '';
    const code = card.dataset.code;
    const unknown = code === 'unknown';
    return { code, mode: unknown ? 'default' : v('.ep-mode'), title: v('.ep-title').trim(), message: v('.ep-msg').trim(),
      html: unknown ? '' : v('.ep-html'), redirect_url: unknown ? '' : v('.ep-url').trim(), path: v('.ep-path').trim() };
  }
  function readErrorPages(root) { return [...root.querySelectorAll('.ep-card')].map(readErrorPage); }
  function bindErrorPages(root) {
    const disk = root.querySelector('#ep-on-disk');
    const syncs = [];
    root.querySelectorAll('.ep-card').forEach((card) => {
      const sel = card.querySelector('.ep-mode');
      const pv = card.querySelector('.ep-preview');
      const sync = () => {
        const m = sel.value;
        const onDisk = disk.checked;
        card.querySelectorAll('.ep-show-page, .ep-show-html, .ep-show-redirect').forEach((el) => {
          const on = ((m === 'page' && el.classList.contains('ep-show-page')) || (m === 'html' && el.classList.contains('ep-show-html'))
            || (m === 'redirect' && el.classList.contains('ep-show-redirect')))
            && !(onDisk && m === 'html' && el.classList.contains('ep-show-page'))
            && !(onDisk && el.classList.contains('ep-inline')) && !(!onDisk && el.classList.contains('ep-disk'));
          el.classList.toggle('hidden', !on);
        });
        pv.disabled = (m !== 'page' && m !== 'html') || (onDisk && m === 'html');
        pv.title = !pv.disabled ? 'Show the page with sample values'
          : (m === 'html' ? 'Pages on disk are shown as Caddy serves them: open the page in a browser' : 'Choose Built-in page or Custom HTML to preview');
      };
      sel.addEventListener('change', sync);
      syncs.push(sync);
      sync();
      pv.onclick = async () => {
        const p = readErrorPage(card);
        p.mode = sel.value;
        p.html = card.querySelector('.ep-html').value;
        let r;
        try { r = await API.post('/api/settings/error-pages/preview', p); } catch (e) { Toast.show(e.message, 'error'); return; }
        openOverlay(`Preview: ${esc(card.querySelector('h3').textContent)}`, `<iframe class="ep-frame" sandbox="" title="Page preview" srcdoc="${esc(r.html || '')}"></iframe>
          <p class="muted small">Sample values stand in for the variables.</p>`, { xl: true });
      };
    });
    disk.addEventListener('change', () => syncs.forEach((f) => f()));
  }

  async function renderSettings(opts = {}) {
    const main = pageRoot('settings');
    main.innerHTML = '<div class="card"><p class="muted">Loading settings...</p></div>';
    let gs;
    try { gs = await API.get('/api/settings'); } catch (e) {
      main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const editable = canEditFeature('settings');
    const [bins, ts, geo, hs, sh, eps] = await Promise.all([
      API.get('/api/caddy/binaries').catch(() => ({ binaries: [], selected: '', yaml_bin: '' })),
      API.get('/api/threat/settings').catch(() => ({})),
      API.get('/api/geoip/status').catch(() => ({ exists: false })),
      API.get('/api/health/settings').catch(() => ({})),
      API.get('/api/stats/history/settings').catch(() => ({ settings: {}, info: { rows: {} } })),
      API.get('/api/settings/error-pages').catch(() => ({ pages: [], vars: [] })),
    ]);
    const ha = hs.http_active || {};
    const hp = hs.http_passive || {};
    const ht = hs.tcp || {};
    const hpg = hs.ping || {};
    const f2bOk = state.caps.fail2ban;
    const sc = ts.scanner || {};
    const csOk = state.caps.crowdsec || state.caps.crowdsec_l4;
    const geoOk = state.caps.geoip;
    const SAVE_TABS = ['caddy', 'errors', 'threats', 'health', 'stats', 'geoip'];
    const SET_TABS = [['caddy', 'Caddy'], ['errors', 'Error Pages'], ['threats', 'Threats'], ['health', 'Health'], ['stats', 'Stats'], ['geoip', 'GeoIP'], ['tunnel', 'SSH tunnel'], ['statsapi', 'Statistics API'], ['status', 'Status page'], ['notify', 'Notifications'], ['reqlog', 'Request history'], ['history', 'History &amp; backup'], ['webui', 'Web UI']].concat(isAdmin() ? [['sso', 'Single sign-on']] : []);
    main.innerHTML = `
      <div class="tabs settings-tabs" id="settings-tabs">${SET_TABS.map(([k, l]) => `<button type="button" class="tab-btn" data-tab="${k}">${l}</button>`).join('')}</div>
      <div id="settings-caddy-top" class="hidden">${supervisorCardHtml({ id: 'settings-supervisor-card', stats: true })}</div>
      <form id="settings-form"><fieldset ${editable ? '' : 'disabled'} class="plain-fieldset">
        <div class="tab-pane" data-pane="caddy">
        <div class="card">
          <div class="card-header"><div><h3>Caddy Process</h3>
            <p class="muted">These take effect immediately and don't need an apply.</p></div>
            ${isAdmin() ? `<div class="btn-row"><button type="button" id="gs-bin-upload" class="btn btn-secondary btn-sm" title="Use your own Caddy executable (checked before it is kept)">Upload Caddy...</button>
              <button type="button" id="gs-bin-download" class="btn btn-secondary btn-sm" title="Download a standard Caddy for ${esc(bins.target || 'this system')} from caddyserver.com">Download official Caddy</button></div>` : ''}</div>
          <fieldset class="fieldset" id="gs-binaries"><legend>Caddy Binary</legend>
            <div id="binaries-list"><p class="muted">Loading...</p></div></fieldset>
          ${sectionHtml({ title: 'Start & Restart', body: `
            <label class="toggle-label block"><input type="checkbox" id="gs-autostart" ${checked(gs.auto_start_caddy)}> Start Caddy with CMDdy${infoHtml('Runs the last applied configuration, so unapplied edits stay pending.')}</label>
            <label class="toggle-label block"><input type="checkbox" id="gs-autorestart" ${checked(gs.auto_restart_caddy)}> Restart Caddy on Crash${infoHtml('Each further attempt waits a little longer (up to 6× the delay). The count resets once Caddy has run for 2 minutes, and when you start Caddy by hand.')}</label>
            <div class="form-row gs-restart-opts">
              <div class="form-group"><label for="gs-restart-max">Restart Attempts${infoHtml('Before giving up. 0 = unlimited.')}</label>
                <input type="number" id="gs-restart-max" min="0" max="100" step="1" value="${esc(gs.restart_max_attempts ?? 5)}"></div>
              <div class="form-group"><label>Delay Before the First Restart</label>
                ${durField('gs-restart-delay', gs.restart_delay_seconds || 5, { min: 1, max: 600, placeholder: '5s' })}</div>
            </div>` })}
          ${sectionHtml({ title: 'Resources', body: `
            <div class="form-row"><div class="form-group"><label for="gs-mem-limit">Memory Limit${infoHtml('Caddy\'s soft memory limit (GOMEMLIMIT): a size such as 512MB, or a percentage of the system\'s memory such as 50%, turned into whole MB when Caddy starts. Blank = no limit. Takes effect the next time Caddy starts.')}</label>
              <input type="text" id="gs-mem-limit" class="mono" maxlength="12" placeholder="No limit" pattern="\\s*\\d{1,8}\\s*([Mm][Ii]?[Bb]|[Mm]|%)?\\s*" value="${esc(gs.caddy_mem_limit || '')}"></div></div>` })}
          ${sectionHtml({ title: 'Logging', body: `
            <label class="toggle-label block"><input type="checkbox" id="gs-logfile" ${checked(gs.caddy_log_file)}> Write Caddy's Log to a File${infoHtml('Also keeps Caddy\'s log in logs/caddy.log in the data folder (rotated at 5 MB), so it survives a restart. Read it on the Logs page.')}</label>` })}
        </div>
        <div class="card">
          <div class="card-header"><div><h3>Listening Ports</h3>
            <p class="muted">The ports Caddy serves hosts on and how plain HTTP is handled. Changing them needs an apply.</p></div></div>
          ${sectionHtml({ title: 'Ports', info: 'Hosts\' HTTP and HTTPS port checkboxes use these. Leave empty for the default. Public certificates from Let\'s Encrypt and ZeroSSL need the internet to reach Caddy on 80 or 443 (or the DNS-01 challenge); with other ports, forward 80 and 443 on your router or firewall to these ports.', body: `
            <div class="form-row">
              <div class="form-group"><label for="gs-http-port">HTTP Port</label>
                <input type="number" id="gs-http-port" min="1" max="65535" step="1" value="${gs.http_port || ''}" placeholder="${mainPorts().defHttp}"></div>
              <div class="form-group"><label for="gs-https-port">HTTPS Port</label>
                <input type="number" id="gs-https-port" min="1" max="65535" step="1" value="${gs.https_port || ''}" placeholder="${mainPorts().defHttps}"></div>
            </div>` })}
          ${sectionHtml({ title: 'HTTPS Upgrade', body: `
            <label class="toggle-label block"><input type="checkbox" id="gs-force-https" ${checked(gs.global_force_https)}> Force HTTPS for Every Host${infoHtml(`Every HTTP(S) host redirects HTTP requests to HTTPS, overriding the per-host setting. Hosts with TLS turned off are left on HTTP. Port ${mainPorts().http} redirects to ${mainPorts().https}; custom ports redirect to HTTPS on the same port.`)}</label>` })}
        </div>
        <div class="card">
          <div class="card-header"><div><h3>Trusted Proxies</h3>
            <p class="muted">Upstream proxies (a load balancer, Cloudflare, another reverse proxy) whose X-Forwarded-For header Caddy believes, so logs and client IP rules see the visitor's address. Changing them needs an apply.</p></div></div>
          ${sectionHtml({ title: 'Trusted Addresses', info: 'IP addresses or CIDR ranges, one per line. private_ranges covers every LAN and loopback range. Leave empty to trust no proxy. Only list proxies you control: anyone in these ranges can choose the client address Caddy sees.', body: `
            <div class="form-group"><label for="gs-trusted-proxies">Addresses</label>
              <textarea id="gs-trusted-proxies" rows="3" class="lines-input code-input" placeholder="private_ranges&#10;203.0.113.0/24">${esc(gs.trusted_proxies || '')}</textarea></div>` })}
        </div>
        <div class="card">
          <div class="card-header"><div><h3>Applying Changes</h3></div></div>
          ${sectionHtml({ title: 'Review', body: `
            <label class="toggle-label block"><input type="checkbox" id="gs-review" ${checked(localStorage.getItem('cmddy_review_apply') !== '0')}> Review Changes Before Applying${infoHtml('Shows the changes and checks them with Caddy before they are applied. Saved in this browser only; turn it off to apply straight away.')}</label>` })}
        </div>
        </div>
        <div class="tab-pane" data-pane="errors">

        ${errorPagesHtml(gs, eps)}
        </div>
        <div class="tab-pane" data-pane="threats">
        <div class="card" id="gs-threat-card">
          <div class="card-header"><div><h3>fail2ban Rules ${needsBadge('fail2ban', f2bOk)}</h3>
            <p class="muted">CMDdy reads Caddy's access logs and bans IPs that fail too often on hosts with fail2ban turned on (host Threat Blocking tab). Banned IPs are dropped by Caddy within a second.</p></div>
            </div>
          <fieldset class="plain-fieldset" ${f2bOk ? '' : `disabled ${needsAttr('fail2ban', false)}`}>
          <label class="toggle-label block"><input type="checkbox" id="ts-engine" ${checked(ts.engine_enabled !== false)}> Ban IPs Automatically</label>
          ${policyFieldsHtml('tp', ts.policy)}
          <div class="form-row">
            <div class="form-group"><label>A Ban Applies To</label>
              <select id="ts-scope">${opt('all', 'All fail2ban hosts', ts.ban_scope || 'all')}${opt('host', 'Only the host where it failed', ts.ban_scope)}</select></div>
            <div class="form-group"><label>Longest Ban for Repeat Offenders</label>
              ${durField('ts-maxban', ts.max_ban_time || 0, { unit: 'm', zero: 'no doubling', max: 31536000, placeholder: '0 = no doubling' })}
              <p class="muted small">Each new ban of the same IP doubles the ban length up to this limit.</p></div>
            <div class="form-group"><label>Banned Clients Get</label>
              <select id="ts-f2b-resp">${opt('abort', 'Connection closed', ts.fail2ban_response || 'abort')}${opt('403', '403 Forbidden', ts.fail2ban_response)}</select></div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>Never Ban These IPs <button type="button" class="info-btn" data-info="IP addresses or CIDR ranges, one per line." aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <textarea id="ts-ignore" rows="3" class="lines-input code-input" placeholder="198.51.100.4&#10;203.0.113.0/24">${esc(ts.ignore_ips || '')}</textarea>
              <label class="toggle-label block"><input type="checkbox" id="ts-ignore-lan" ${checked(ts.ignore_lan !== false)}> Never Ban LAN / Private Addresses</label></div>
            <div class="form-group"><label>External fail2ban Ban File <button type="button" class="info-btn" data-info="Optional" aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <input type="text" id="gs-f2b-file" value="${esc(gs.fail2ban_file || '')}" placeholder="fail2ban/banned-ips (relative to the data directory)">
              <p class="muted small">Only if you also run a separate fail2ban server: IPs it writes to this file (one per line, <span class="mono">banfile_path</span> of its caddy-banfile action) are dropped too. Hosts can override it.</p></div>
          </div>
          </fieldset>
        </div>

        <div class="card" id="gs-scan-card">
          <div class="card-header"><div><h3>Scanner Detection ${needsBadge('fail2ban', f2bOk)}</h3>
            <p class="muted">Bans clients that probe for secrets or sweep paths, hostnames and ports. Watches every HTTP host and unknown hostnames; bans apply to every fail2ban host and use the whitelist above.</p></div></div>
          <fieldset class="plain-fieldset" ${f2bOk ? '' : `disabled ${needsAttr('fail2ban', false)}`}>
          ${sectionHtml({ title: 'Detection', body: `
            <label class="toggle-label block"><input type="checkbox" id="ts-scan-on" ${checked(sc.enabled !== false)}> Ban Scanners Automatically</label>
            <div class="form-row">
              <div class="form-group"><label>Counting Window${infoHtml('Requests older than this are forgotten.')}</label>
                ${durField('ts-scan-window', sc.window || 300, { unit: 'm', min: 10, max: 86400, placeholder: '5m' })}</div>
              <div class="form-group"><label>Ban Length${infoHtml('Repeat offenders get doubled bans up to the longest ban above.')}</label>
                ${durField('ts-scan-ban', sc.ban_time ?? 86400, { unit: 'h', zero: 'permanent', max: 31536000, placeholder: '1d' })}</div>
            </div>` })}
          ${sectionHtml({ title: 'Probe Paths', info: 'Requests for files no visitor asks for (.env, .git, phpinfo, cloud keys). They count whatever the response, so apps that answer 200 for every path are covered too.', body: `
            <div class="form-row">
              <div class="form-group"><label>Probe Requests${infoHtml('Requests to probe paths before a ban. 0 = off.')}</label>
                <input type="number" id="ts-scan-probes" min="0" max="10000" step="1" value="${esc(sc.probe_hits ?? 3)}"></div>
              <div class="form-group"><label>Probe Paths${infoHtml('One per line. * is a wildcard; matching ignores case and the query string.')}</label>
                <textarea id="ts-scan-paths" rows="6" class="lines-input code-input" placeholder="*/.env*&#10;*/.git/*">${esc(sc.probe_paths ?? '')}</textarea></div>
            </div>` })}
          ${sectionHtml({ title: 'Path Sweeps', body: `
            <div class="form-group"><label>Missing Paths${infoHtml('Different paths answered 404 before a ban. Browser filler requests (favicon, manifest) are skipped. 0 = off.')}</label>
              <input type="number" id="ts-scan-404" min="0" max="10000" step="1" value="${esc(sc.not_found ?? 30)}"></div>` })}
          ${sectionHtml({ title: 'Hostname and Port Sweeps', body: `
            <div class="form-group"><label>Unknown Host Requests${infoHtml('Requests to hostnames, bare IPs or ports that no host serves before a ban. 0 = off.')}</label>
              <input type="number" id="ts-scan-unknown" min="0" max="10000" step="1" value="${esc(sc.unknown_hosts ?? 5)}"></div>
            <p class="muted small">Needs an Unknown Hosts response other than Caddy Default, so those requests reach Caddy's log. Raw TCP port scans never reach Caddy; block those with a firewall.</p>` })}
          </fieldset>
        </div>

        <div class="card" id="gs-cs-card">
          <div class="card-header"><div><h3>CrowdSec Connection ${needsBadge('crowdsec', csOk)}</h3>
            <p class="muted">Hosts with CrowdSec turned on block clients that have a ban decision in your CrowdSec Local API.</p></div>
            ${csOk ? '<button type="button" id="cs-test" class="btn btn-secondary btn-sm">Test connection</button>' : ''}</div>
          <fieldset class="plain-fieldset" ${csOk ? '' : `disabled ${needsAttr('crowdsec', false)}`}>
          <div class="form-row">
            <div class="form-group"><label>Local API URL</label>
              <input type="text" id="gs-cs-url" value="${esc(gs.crowdsec_api_url || '')}" placeholder="http://127.0.0.1:8080"></div>
            <div class="form-group"><label>Bouncer API Key <button type="button" class="info-btn" data-info="cscli bouncers add caddy" aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <input type="password" id="gs-cs-key" value="${esc(gs.crowdsec_api_key || '')}" autocomplete="new-password" placeholder="required to enable CrowdSec"></div>
            <div class="form-group"><label>Decision Pull Interval</label>
              <input type="text" id="gs-cs-ticker" value="${esc(gs.crowdsec_ticker_interval || '')}" placeholder="60s"></div>
          </div>
          <p class="muted small">To list, add and remove decisions from here, also add a machine login: <span class="mono">cscli machines add cmddy --password &lt;password&gt;</span> (the bouncer key can only read).</p>
          <div class="form-row">
            <div class="form-group"><label>Machine ID</label>
              <input type="text" id="ts-cs-machine" value="${esc(ts.crowdsec_machine_id || '')}" placeholder="cmddy" autocomplete="off"></div>
            <div class="form-group"><label>Machine Password</label>
              <input type="password" id="ts-cs-pass" value="${esc(ts.crowdsec_machine_password || '')}" autocomplete="new-password"></div>
            <div class="form-group"><label>Default Ban Length <button type="button" class="info-btn" data-info="For bans made in CMDdy." aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <select id="ts-cs-dur">${CS_DURATIONS.map(([v, l]) => opt(v, l, ts.crowdsec_ban_duration || '4h')).join('')}</select></div>
            <div class="form-group"><label>Blocked Clients Get <button type="button" class="info-btn" data-info="Closing the connection needs CrowdSec bouncer v0.13 or later." aria-label="More information" aria-expanded="false">&#9432;</button></label>
              <select id="ts-cs-resp">${opt('403', '403 Forbidden', ts.crowdsec_response || '403')}${opt('abort', 'Connection closed', ts.crowdsec_response)}</select></div>
          </div>
          <div class="form-group"><label>Never Block These IPs <button type="button" class="info-btn" data-info="IP addresses or CIDR ranges CrowdSec never blocks, one per line." aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <textarea id="ts-cs-ignore" rows="2" class="lines-input code-input" placeholder="198.51.100.4">${esc(ts.crowdsec_ignore_ips || '')}</textarea>
            <p class="muted small">Applies to every CrowdSec host. Hosts can add more.</p></div>
          <div id="cs-test-out"></div>
          </fieldset>
        </div>

        </div>
        <div class="tab-pane" data-pane="health">
        <div class="card">
          <div class="card-header"><div><h3>Backend Health Checks</h3>
            <p class="muted">Defaults for every host with a backend. Each host and route can choose its own check in its Monitoring tab.</p></div></div>
          <fieldset class="fieldset"><legend>Default Check</legend>
            <div class="form-row">
              <div class="form-group"><label>Default Check Type <button type="button" class="info-btn" data-info="Used by every host that inherits the global check." aria-label="More information" aria-expanded="false">&#9432;</button></label>
                <select id="hs-mode">${opt('tcp', 'TCP Connect (default)', hs.mode)}${opt('http_passive', 'HTTP Passive (Caddy watches live traffic)', hs.mode)}${opt('ping', 'Ping', hs.mode)}${opt('off', 'Off (only hosts that choose a check)', hs.mode)}</select>
                <p class="muted small">Layer 4 UDP hosts are off unless they choose L4 Passive; layer 4 TCP hosts get L4 Passive for HTTP Passive. HTTP Active needs a path, so it is chosen per host.</p></div>
            </div>
          </fieldset>
          <fieldset class="fieldset"><legend>HTTP Active</legend>
            <p class="muted small">Caddy requests each host's path (set on the host) and sends the host's first domain as Host header.</p>
            <div class="form-row">
              <div class="form-group"><label>Check Every <button type="button" class="info-btn" data-info="health_interval" aria-label="More information" aria-expanded="false">&#9432;</button></label>${durField('hs-ha-interval', ha.interval_sec, { min: 5, max: 86400, placeholder: '30s' })}</div>
              <div class="form-group"><label>Timeout <button type="button" class="info-btn" data-info="health_timeout" aria-label="More information" aria-expanded="false">&#9432;</button></label>${durField('hs-ha-timeout', ha.timeout_sec, { min: 1, max: 600, placeholder: '5s' })}</div>
              <div class="form-group"><label>Expected Status <button type="button" class="info-btn" data-info="health_status" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="hs-ha-status" value="${esc(ha.expect_status || '')}" placeholder="2xx"></div>
            </div>
          </fieldset>
          <fieldset class="fieldset"><legend>HTTP Passive</legend>
            <p class="muted small">No probes: Caddy marks an upstream down after failed requests. Layer 4 hosts with L4 Passive use the first two values for failed connections.</p>
            <div class="form-row">
              <div class="form-group"><label>A Failure Counts For <button type="button" class="info-btn" data-info="fail_duration" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="hs-hp-faildur" value="${esc(hp.fail_duration || '')}" placeholder="30s"></div>
              <div class="form-group"><label>Failures Before Down <button type="button" class="info-btn" data-info="max_fails" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="number" id="hs-hp-maxfails" min="1" max="100" value="${esc(hp.max_fails || 1)}"></div>
              <div class="form-group"><label>Responses That Count as Failures <button type="button" class="info-btn" data-info="unhealthy_status" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="hs-hp-unhealthy" value="${esc(hp.unhealthy_status || '')}" placeholder="5xx"></div>
            </div>
          </fieldset>
          ${[['tcp', 'TCP Connect', 'CMDdy opens a connection to each upstream port.', ht], ['ping', 'Ping', 'CMDdy pings each upstream host.', hpg]].map(([k, title, desc, d]) => `
          <fieldset class="fieldset"><legend>${title}</legend>
            <p class="muted small">${desc}</p>
            <div class="form-row">
              <div class="form-group"><label>Check Every</label>${durField(`hs-${k}-interval`, d.interval_sec, { min: 5, max: 86400, placeholder: '30s' })}</div>
              <div class="form-group"><label>Timeout</label>${durField(`hs-${k}-timeout`, d.timeout_sec, { min: 1, max: 600, placeholder: '5s' })}</div>
              <div class="form-group"><label>Failed Checks Before Down</label><input type="number" id="hs-${k}-fails" min="1" max="20" value="${esc(d.fail_threshold || 2)}"></div>
            </div>
          </fieldset>`).join('')}
        </div>
        <div class="card">
          <div class="card-header"><div><h3>Down Page and Reload</h3>
            <p class="muted">What visitors see while a backend is down, and how Caddy gets the page.</p></div>
            <a class="btn btn-secondary btn-sm" href="/api/health/preview" target="_blank" rel="noopener">Preview down page</a></div>
          <label class="toggle-label block"><input type="checkbox" id="hs-page" ${checked(hs.down_page)}> Show Backend Down Page <button type="button" class="info-btn" data-info="Visitors get an HTTP 503 page instead of Caddy's error while a backend is down." aria-label="More information" aria-expanded="false">&#9432;</button></label>
          <div class="form-row">
            <div class="form-group"><label>Show After Down For</label>${durField('hs-after', hs.down_after_sec, { zero: 'straight away', max: 86400, placeholder: '2m' })}</div>
            <div class="form-group"><label>Page Heading</label><input type="text" id="hs-title" value="${esc(hs.page_title)}"></div>
            <div class="form-group"><label>Page Auto-Refresh</label>${durField('hs-retry', hs.retry_after_sec, { zero: 'off', max: 3600, placeholder: '30s' })}</div>
          </div>
          <div class="form-group"><label>Page Message <button type="button" class="info-btn" data-info="{host} = host name, {since} = when it went down" aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <input type="text" id="hs-msg" value="${esc(hs.page_message)}"></div>
          <div class="form-group"><label>Custom Page HTML <button type="button" class="info-btn" data-info="Optional; replaces the built-in page" aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <textarea id="hs-html" rows="3" class="code-input" placeholder="<!doctype html>...">${esc(hs.page_html || '')}</textarea></div>
          <div class="form-group"><label>Reload Caddy Automatically <button type="button" class="info-btn" data-info="When a down page needs a reload." aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <select id="hs-autoapply">${opt('temp_caddyfile', 'Add the page to the running Caddyfile only (default)', hs.auto_apply || 'temp_caddyfile')}${opt('clean_only', 'Reload only if there are no other unapplied changes', hs.auto_apply)}${opt('apply_all', '⚠ Reload and apply all pending changes', hs.auto_apply)}${opt('disabled', 'Off: no automatic reload', hs.auto_apply)}</select>
            <p class="muted small" id="hs-autoapply-help"></p></div>
          <p class="muted small">Forward-auth (sign-in) servers with health checks turned on use the HTTP Active timings, and show a "sign-in unavailable" page with the same look while they are down.</p>
        </div>
        </div>
        <div class="tab-pane" data-pane="stats">

        <div class="card">
          <div class="card-header"><div><h3>Statistics History</h3>
            <p class="muted">Per-host traffic and health history. Recent periods keep full detail; older ones are condensed (minutes into hours, hours into days, days into weeks). Totals are never lost.</p></div>
            ${editable ? '<button type="button" id="sh-condense" class="btn btn-secondary btn-sm">Condense now</button>' : ''}</div>
          <div class="form-row">
            <div class="form-group"><label>Keep Minute Detail For</label>${durField('sh-min', (sh.settings.keep_minutes_hours || 0) * 3600, { unit: 'h', min: 3600, max: 336 * 3600, placeholder: '1h' })}</div>
            <div class="form-group"><label>Keep Hour Detail For</label>${durField('sh-hour', (sh.settings.keep_hours_days || 0) * 86400, { unit: 'd', min: 86400, max: 365 * 86400, placeholder: '1d' })}</div>
            <div class="form-group"><label>Keep Day Detail For</label>${durField('sh-day', (sh.settings.keep_days_days || 0) * 86400, { unit: 'd', min: 86400, max: 3650 * 86400, placeholder: '90d' })}</div>
            <div class="form-group"><label>Delete Weeks Older Than</label>${durField('sh-week', (sh.settings.keep_weeks_days || 0) * 86400, { unit: 'd', zero: 'never', max: 36500 * 86400, placeholder: '730d' })}</div>
          </div>
          <label class="toggle-label block"><input type="checkbox" id="sh-auto" ${checked(sh.settings.auto_condense)}> Condense Every Hour</label>
          <p class="muted small" id="sh-info">${statsInfoText(sh.info)}</p>
        </div>

        </div>
        <div class="tab-pane" data-pane="geoip">
        <div id="geo-db-banner">${geoMissingBanner(geo)}</div>
        <div class="card">
          <div class="card-header"><div><h3>GeoIP Database ${needsBadge('geoip', geoOk)}</h3>
            <p class="muted">Country database used by host GeoIP filters.</p></div></div>
          <fieldset class="plain-fieldset" ${geoOk ? '' : `disabled ${needsAttr('geoip', false)}`}>
          ${sectionHtml({ title: 'Database File', body: `<div id="geo-status">${geoStatusHtml(geo)}</div>
          <div class="form-group"><label>Database Path <button type="button" class="info-btn" data-info="Relative paths are inside the data directory. Leave blank to use the database downloaded below." aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <input type="text" id="gs-geoip" class="mono" value="${esc(gs.geoip_db_path)}" placeholder="blank = geoip folder in the data directory"></div>
          <div class="form-group"><label for="ts-geo-update">Automatic Updates${infoHtml('Download a database that CMDdy downloaded (DB-IP Lite or MaxMind GeoLite2) again once it is this old, then reload Caddy so it uses it. Pending edits stay unapplied. A file at your own path is never replaced. DB-IP publishes a new file monthly; MaxMind twice a week.')}</label>
            <select id="ts-geo-update">${[[0, 'Never'], [1, 'Every day'], [4, 'Every 4 days'], [7, 'Every 7 days'], [14, 'Every 14 days'], [30, 'Every 30 days']].map(([d, l]) => opt(String(d), l, String(ts.geoip_update_days || 0))).join('')}</select></div>` })}
          ${sectionHtml({ title: 'DB-IP Lite', info: 'Free, no account needed (CC BY 4.0, updated monthly).', body: `<div class="btn-row">
            <button type="button" id="geo-dl-dbip" class="btn btn-primary btn-sm">Download DB-IP Lite</button>
            <span class="muted small">No account needed.</span></div>` })}
          ${sectionHtml({ title: 'MaxMind GeoLite2', info: 'Free account at maxmind.com → GeoIP / GeoLite → Manage license keys.', body: `<div class="form-row">
            <div class="form-group"><label>MaxMind Account ID</label><input type="text" id="ts-mm-id" class="mono" value="${esc(ts.maxmind_account_id || '')}" inputmode="numeric" pattern="[0-9]+" autocomplete="off" data-lpignore="true" data-1p-ignore data-bwignore></div>
            <div class="form-group"><label>License Key</label><input type="password" id="ts-mm-key" class="mono" value="${esc(ts.maxmind_license_key || '')}" autocomplete="new-password" data-lpignore="true" data-1p-ignore data-bwignore></div>
          </div>
          <div class="btn-row"><button type="button" id="geo-dl-mm" class="btn btn-secondary btn-sm">Download GeoLite2</button></div>` })}
          ${sectionHtml({ title: 'Attribution', body: `<p class="muted small geo-attrib"><a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a> (DB-IP Lite, licensed under <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a>). This product can use GeoLite2 data created by MaxMind, available from <a href="https://www.maxmind.com" target="_blank" rel="noopener">https://www.maxmind.com</a>, under the GeoLite2 End User License Agreement. Country data is approximate.</p>` })}
          </fieldset>
        </div>
        <div class="card" id="gs-geo-filter-card">
          <div class="card-header"><div><h3 id="gs-geo-filter">Global Country Filter</h3>
          <p class="muted">Default filter for every host and route.</p></div></div>
          <fieldset class="plain-fieldset" ${geoOk ? '' : `disabled ${needsAttr('geoip', false)}`}>
          ${sectionHtml({ title: 'Country Filter', info: 'Applies to every host and route set to Inherit global (the default). A host can override it with its own list or turn it off.', body: `<div class="form-row">
            <div class="form-group"><label>Mode</label>
              <select id="gs-geoip-mode">${opt('', 'None (no global filter)', gs.geoip_mode || '')}${opt('whitelist', 'Only allow listed countries', gs.geoip_mode || '')}${opt('blacklist', 'Block listed countries', gs.geoip_mode || '')}</select></div>
            <div class="form-group"><label>Countries</label>${countryPickerHtml('gs-geoip-countries', gs.geoip_countries || '')}</div>
          </div>
          <div class="form-group"><label for="ts-geo-resp">Blocked Clients Get <button type="button" class="info-btn" data-info="Applies to every host and route country filter, global or their own." aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <select id="ts-geo-resp">${opt('403', '403 Forbidden', ts.geoip_response || '403')}${opt('abort', 'Connection closed', ts.geoip_response)}</select></div>` })}
          </fieldset>
        </div>
        </div>
        <div class="tab-pane" data-pane="status"><div id="statuspage-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="statsapi"><div id="statsapi-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="tunnel"><div id="tunnel-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="notify"><div id="notify-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="reqlog"><div id="reqlog-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="history"><div id="history-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="webui"><div id="webui-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        <div class="tab-pane" data-pane="sso"><div id="sso-pane"><div class="card"><p class="muted">Loading...</p></div></div></div>
        ${editable ? '<div class="form-actions" id="settings-save-row"><button type="submit" class="btn btn-primary">Save settings</button><span class="muted small">Saves the settings on this tab.</span></div>' : ''}
      </fieldset></form>`;
    const setTab = (tab) => {
      if (!SET_TABS.some(([k]) => k === tab)) tab = 'caddy';
      main.querySelectorAll('#settings-tabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
      main.querySelectorAll('#settings-form > fieldset > .tab-pane').forEach((pn) => pn.classList.toggle('active', pn.dataset.pane === tab));
      const sr = document.getElementById('settings-save-row');
      if (sr) sr.classList.toggle('hidden', !SAVE_TABS.includes(tab));
      if (!opts.tab) {
        localStorage.setItem('cmddy_settings_tab', tab);
        if (window.location.hash !== `#/settings/${tab}`) window.history.replaceState(null, '', `#/settings/${tab}`);
      }
      showSettingsCaddyCards(tab === 'caddy');
      if (tab === 'notify') loadNotifyPane(editable);
      if (tab === 'history') loadHistoryPane(editable);
      if (tab === 'reqlog') loadReqlogPane(editable);
      if (tab === 'tunnel') loadTunnelPane();
      if (tab === 'statsapi') loadStatsApiPane();
      if (tab === 'status') loadStatusPagePane();
      if (tab === 'webui') loadWebUIPane();
      if (tab === 'sso') loadSSOPane();
    };
    main.querySelectorAll('#settings-tabs .tab-btn').forEach((b) => { b.onclick = () => setTab(b.dataset.tab); });
    // Another page may have replaced this one while the settings were loading.
    if (!document.getElementById('settings-tabs')) return;
    if (opts.tab) document.getElementById('settings-tabs').classList.add('hidden');
    setTab(opts.tab || state.subRoute || localStorage.getItem('cmddy_settings_tab') || 'caddy');
    bindDurInputs(main);
    document.getElementById('gs-review').onchange = (e) => localStorage.setItem('cmddy_review_apply', e.target.checked ? '1' : '0');
    bindErrorPages(main);
    const upBtn = document.getElementById('gs-bin-upload');
    if (upBtn) {
      upBtn.onclick = () => openUploadCaddy(bins.target, () => renderSettings(opts));
      document.getElementById('gs-bin-download').onclick = (e) => downloadOfficialCaddy(e.target, () => renderSettings(opts));
    }
    loadBinaries();
    if (state.scrollToBinaries) {
      state.scrollToBinaries = false;
      const t = document.getElementById('gs-binaries');
      if (t && t.scrollIntoView) setTimeout(() => t.scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
    }
    const syncRestart = () => document.querySelectorAll('.gs-restart-opts').forEach((el) => el.classList.toggle('hidden', !document.getElementById('gs-autorestart').checked));
    document.getElementById('gs-autorestart').onchange = syncRestart;
    syncRestart();
    if (!editable) return;
    const readThreat = () => ({
      engine_enabled: document.getElementById('ts-engine').checked,
      policy: readPolicy(main, 'tp'),
      ban_scope: document.getElementById('ts-scope').value,
      max_ban_time: readDur(main, 'ts-maxban'),
      fail2ban_response: document.getElementById('ts-f2b-resp').value,
      ignore_ips: document.getElementById('ts-ignore').value.trim(),
      ignore_lan: document.getElementById('ts-ignore-lan').checked,
      scanner: {
        enabled: document.getElementById('ts-scan-on').checked,
        window: readDur(main, 'ts-scan-window', { blank: 300 }),
        ban_time: readDur(main, 'ts-scan-ban', { blank: 0 }),
        probe_hits: Number(document.getElementById('ts-scan-probes').value) || 0,
        probe_paths: document.getElementById('ts-scan-paths').value.trim(),
        not_found: Number(document.getElementById('ts-scan-404').value) || 0,
        unknown_hosts: Number(document.getElementById('ts-scan-unknown').value) || 0,
      },
      crowdsec_machine_id: document.getElementById('ts-cs-machine').value.trim(),
      crowdsec_machine_password: document.getElementById('ts-cs-pass').value,
      crowdsec_ignore_ips: document.getElementById('ts-cs-ignore').value.trim(),
      crowdsec_ban_duration: document.getElementById('ts-cs-dur').value,
      crowdsec_response: document.getElementById('ts-cs-resp').value,
      geoip_response: document.getElementById('ts-geo-resp').value,
      geoip_update_days: Number(document.getElementById('ts-geo-update').value) || 0,
      maxmind_account_id: document.getElementById('ts-mm-id').value.trim(),
      maxmind_license_key: document.getElementById('ts-mm-key').value.trim(),
    });
    const geoDownload = async (btn, source, reload = false) => {
      btn.disabled = true;
      const label = btn.textContent;
      btn.textContent = 'Downloading...';
      try {
        if (source === 'maxmind') await API.put('/api/threat/settings', readThreat());
        const st = await API.post('/api/geoip/download', { source, reload });
        document.getElementById('geo-status').innerHTML = geoStatusHtml(st);
        document.getElementById('geo-db-banner').innerHTML = geoMissingBanner(st);
        const gp = document.getElementById('gs-geoip');
        const cur = await API.get('/api/settings').catch(() => null);
        if (cur) gp.value = cur.geoip_db_path || '';
        state.caps.geoip_db = st;
        if (st.reload_error) Toast.show(`GeoIP database downloaded, but Caddy did not reload: ${st.reload_error}`, 'warning', 9000);
        else if (st.reloaded) Toast.show('GeoIP database refreshed and Caddy reloaded.', 'success');
        else Toast.show(reload ? 'GeoIP database refreshed. Caddy reads it when it next starts or applies.' : 'GeoIP database downloaded. Apply to use it.', 'success');
        refreshTopbarStatus();
      } catch (err) { Toast.show(err.message, 'error', 9000); }
      btn.disabled = false;
      btn.textContent = label;
    };
    const num = (id) => Number(document.getElementById(id).value) || 0;
    const val = (id) => document.getElementById(id).value;
    const AUTO_APPLY_HELP = {
      temp_caddyfile: 'Caddy reloads the running Caddyfile with only the down page added. Other unapplied changes stay unapplied.',
      clean_only: 'Caddy reloads only when no other host has unapplied changes; otherwise you apply yourself.',
      apply_all: 'Danger: the reload also applies every other saved but unapplied change.',
      disabled: 'No automatic reload. Apply yourself to show a page the running configuration lacks.',
    };
    const syncAutoApply = () => {
      const sel = document.getElementById('hs-autoapply');
      const help = document.getElementById('hs-autoapply-help');
      if (!sel || !help) return;
      help.textContent = AUTO_APPLY_HELP[sel.value] || '';
      help.classList.toggle('text-danger', sel.value === 'apply_all');
      sel.classList.toggle('input-invalid', sel.value === 'apply_all');
    };
    document.getElementById('hs-autoapply')?.addEventListener('change', syncAutoApply);
    syncAutoApply();
    const probeIn = (k) => ({ interval_sec: readDur(main, `hs-${k}-interval`, { blank: 30 }), timeout_sec: readDur(main, `hs-${k}-timeout`, { blank: 5 }), fail_threshold: num(`hs-${k}-fails`) || 2 });
    const readHealthSettings = () => ({
      mode: val('hs-mode'),
      http_active: { interval_sec: readDur(main, 'hs-ha-interval', { blank: 30 }), timeout_sec: readDur(main, 'hs-ha-timeout', { blank: 5 }), expect_status: val('hs-ha-status').trim() },
      http_passive: { fail_duration: val('hs-hp-faildur').trim(), max_fails: num('hs-hp-maxfails'), unhealthy_status: val('hs-hp-unhealthy').trim() },
      tcp: probeIn('tcp'), ping: probeIn('ping'),
      down_page: document.getElementById('hs-page').checked, down_after_sec: readDur(main, 'hs-after'),
      page_title: val('hs-title').trim(), page_message: val('hs-msg').trim(), page_html: val('hs-html'), retry_after_sec: readDur(main, 'hs-retry'), auto_apply: val('hs-autoapply'),
    });
    const readHistorySettings = () => ({
      keep_minutes_hours: Math.max(1, Math.round(readDur(main, 'sh-min', { blank: 3600 }) / 3600)),
      keep_hours_days: Math.max(1, Math.round(readDur(main, 'sh-hour', { blank: 86400 }) / 86400)),
      keep_days_days: Math.max(1, Math.round(readDur(main, 'sh-day', { blank: 86400 }) / 86400)),
      keep_weeks_days: Math.round(readDur(main, 'sh-week') / 86400),
      auto_condense: document.getElementById('sh-auto').checked,
    });
    document.getElementById('sh-condense').onclick = async (e) => {
      const btn = e.target;
      btn.disabled = true;
      try {
        await API.put('/api/stats/history/settings', readHistorySettings());
        const r = await API.post('/api/stats/history/condense', { vacuum: true });
        const x = r.result || {};
        document.getElementById('sh-info').textContent = statsInfoText(r.info);
        Toast.show(`Condensed ${formatNum(x.minutes_to_hours)} minute, ${formatNum(x.hours_to_days)} hour and ${formatNum(x.days_to_weeks)} day rows; deleted ${formatNum(x.weeks_deleted)} old rows`, 'success', 7000);
      } catch (err) { Toast.show(err.message, 'error'); }
      btn.disabled = false;
    };
    document.getElementById('geo-dl-dbip').onclick = (e) => geoDownload(e.target, 'dbip');
    document.getElementById('geo-status').onclick = (e) => {
      const btn = e.target.closest('#geo-refresh');
      if (btn) geoDownload(btn, btn.dataset.source, true);
    };
    bindCountryPicker(document, 'gs-geoip-countries');
    document.getElementById('geo-dl-mm').onclick = (e) => geoDownload(e.target, 'maxmind');
    const csTest = document.getElementById('cs-test');
    if (csTest) csTest.onclick = async () => {
      const out = document.getElementById('cs-test-out');
      out.innerHTML = '<p class="muted small">Testing (save first if you changed the URL or keys)...</p>';
      const sum = await API.get('/api/threat/summary?refresh=1').catch((err) => ({ crowdsec: { error: err.message } }));
      const cs = sum.crowdsec || {};
      out.innerHTML = !cs.configured ? '<p class="form-error">Add the Local API URL and bouncer key, then save.</p>'
        : `<p class="small">${cs.bouncer_ok ? '<span class="badge badge-accent">Bouncer key OK</span>' : '<span class="badge badge-danger">Bouncer key failed</span>'}
           ${cs.can_manage ? (cs.machine_ok ? `<span class="badge badge-accent">Machine login OK</span> ${esc(cs.decisions)} active decisions` : '<span class="badge badge-danger">Machine login failed</span>') : '<span class="badge badge-muted">No machine login</span>'}
           ${cs.error ? `<span class="form-error">${esc(cs.error)}</span>` : ''}</p>`;
    };
    trackDirty(document.getElementById('settings-form'));
    document.getElementById('settings-form').onsubmit = async (e) => {
      e.preventDefault();
      const payload = {
        global_force_https: document.getElementById('gs-force-https').checked,
        unknown_host_action: document.getElementById('gs-unknown').value || 'none',
        unknown_host_redirect_url: document.getElementById('gs-redirect-url').value.trim(),
        unknown_host_html: document.getElementById('gs-html').value,
        geoip_db_path: document.getElementById('gs-geoip').value.trim(),
        geoip_mode: document.getElementById('gs-geoip-mode').value,
        geoip_countries: document.getElementById('gs-geoip-countries').value,
        fail2ban_file: document.getElementById('gs-f2b-file').value.trim(),
        crowdsec_api_url: document.getElementById('gs-cs-url').value.trim(),
        crowdsec_api_key: document.getElementById('gs-cs-key').value.trim(),
        crowdsec_ticker_interval: document.getElementById('gs-cs-ticker').value.trim(),
        auto_start_caddy: document.getElementById('gs-autostart').checked,
        http_port: Number(document.getElementById('gs-http-port').value) || 0,
        https_port: Number(document.getElementById('gs-https-port').value) || 0,
        trusted_proxies: document.getElementById('gs-trusted-proxies').value.trim(),
        auto_restart_caddy: document.getElementById('gs-autorestart').checked,
        caddy_log_file: document.getElementById('gs-logfile').checked,
        caddy_mem_limit: document.getElementById('gs-mem-limit').value.trim(),
        restart_max_attempts: Number(document.getElementById('gs-restart-max').value) || 0,
        restart_delay_seconds: 5,
      };
      try {
        payload.restart_delay_seconds = readDur(main, 'gs-restart-delay', { blank: 5 });
        const threatIn = readThreat();
        const healthIn = readHealthSettings();
        const histIn = readHistorySettings();
        await API.put('/api/settings', payload);
        await API.put('/api/settings/error-pages', { pages: readErrorPages(main), storage: main.querySelector('#ep-on-disk').checked ? 'disk' : 'caddyfile' });
        await API.put('/api/threat/settings', threatIn);
        await API.put('/api/health/settings', healthIn);
        await API.put('/api/stats/history/settings', histIn);
        Toast.show('Settings saved', 'success');
        refreshTopbarStatus();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }



  // ========== Updates (CMDdy Settings tab) ==========
  // CMDdy's own update check: GitHub releases of the official repository, on the stable or
  // pre-release channel, checked on a schedule; notify only or install automatically.
  const UPDATE_MODES = { off: 'Off (check only when asked)', notify: 'Check and notify', auto: 'Check and install automatically' };
  const UPDATE_CHANNELS = { stable: 'Stable releases only', prerelease: 'Stable and pre-releases (beta, rc)' };
  async function renderUpdates() {
    const main = pageRoot('updates');
    main.innerHTML = '<div class="card"><p class="muted">Loading...</p></div>';
    let d;
    try { d = await API.get('/api/updates'); } catch (e) {
      main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const s = d.settings || {};
    const inst = d.install || {};
    const rel = d.latest;
    const o = (map, cur) => Object.entries(map).map(([k, l]) => `<option value="${k}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
    let badge = '<span class="badge badge-muted">Not checked yet</span>';
    if (d.error) badge = '<span class="badge badge-danger">Check failed</span>';
    else if (d.available) badge = '<span class="badge badge-warning">Update available</span>';
    else if (d.checked_at) badge = '<span class="badge badge-accent">Up to date</span>';
    if (d.installing) badge = '<span class="badge badge-warning">Installing...</span>';
    const canInstall = d.available && inst.self_update && !d.installing;
    main.innerHTML = `
      <div class="card" id="upd-status-card">
        <div class="card-header">
          <div><h3>CMDdy Version</h3>
            <p class="muted">Release builds come from <a href="https://github.com/Cerothen/CMDdy/releases" target="_blank" rel="noopener noreferrer">github.com/Cerothen/CMDdy</a>. An update downloads the archive for this system (${esc(inst.os || '')}/${esc(inst.arch || '')}), checks it against the release's SHA256SUMS, replaces the executable and restarts CMDdy (Caddy restarts with it).</p></div>
          <div class="btn-row">${badge}</div>
        </div>
        <div class="form-row">
          <div><div class="muted small">Running</div><div class="mono">${esc(d.current || '')}</div></div>
          <div><div class="muted small">Newest on this channel</div><div class="mono">${rel ? `<a href="${esc(rel.url || '#')}" target="_blank" rel="noopener noreferrer">${esc(rel.tag)}</a>${rel.prerelease ? ' <span class="badge badge-muted">pre-release</span>' : ''}` : '–'}</div></div>
          <div><div class="muted small">Last checked</div><div>${d.checked_at ? esc(relTime(d.checked_at)) : 'never'}</div></div>
          <div><div class="muted small">Next check</div><div>${d.next_check ? esc(formatTime(d.next_check)) : 'scheduled checks are off'}</div></div>
        </div>
        ${d.error ? `<p class="form-error">${esc(d.error)}</p>` : ''}
        ${d.install_error ? `<p class="form-error">Update failed: ${esc(d.install_error)}</p>` : ''}
        ${!inst.self_update ? `<p class="muted small"><strong>Updates are installed outside CMDdy here.</strong> ${esc(inst.reason || '')}</p>` : ''}
        ${!/^v?\d+\.\d+\.\d+/.test(d.current || '') ? '<p class="muted small">This is a development build, so no release counts as newer.</p>' : ''}
        <div class="form-actions">
          <button type="button" id="btn-upd-check" class="btn btn-secondary">Check for updates</button>
          <button type="button" id="btn-upd-install" class="btn btn-primary" ${canInstall ? '' : 'disabled'} title="${canInstall ? '' : esc(d.available ? (inst.reason || 'Installing...') : 'No newer release is known')}">Update now${d.available && rel ? ` to ${esc(rel.tag)}` : ''}</button>
          <span id="upd-progress" class="muted small"></span>
        </div>
        ${rel && rel.notes ? `<details${d.available ? ' open' : ''}><summary>Release notes for ${esc(rel.tag)}</summary><div class="help-doc">${renderMarkdown(rel.notes, '')}</div></details>` : ''}
      </div>
      <div class="card" id="upd-settings-card">
        <div class="card-header"><div><h3>Update Check</h3>
          <p class="muted">Automatic installs only happen where CMDdy can replace itself (an extracted release archive). Package, Flatpak and container installs are only notified. Notifications use the "${esc(NOTIFY_LABELS.update_available)}" event under Monitoring &amp; Alerts &gt; Notifications.</p></div></div>
        <form id="upd-form">
          <div class="form-row">
            <div class="form-group"><label>When a New Release Is Out</label><select id="upd-mode">${o(UPDATE_MODES, s.mode)}</select></div>
            <div class="form-group"><label>Channel</label><select id="upd-channel">${o(UPDATE_CHANNELS, s.channel)}</select></div>
            <div class="form-group"><label>Check Every <button type="button" class="info-btn" data-info="Hours, 1 to 720" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="number" id="upd-interval" min="1" max="720" value="${esc(s.interval_hours || 24)}"></div>
          </div>
          <div class="form-actions"><button type="submit" class="btn btn-primary">Save</button></div>
        </form>
      </div>
      <div class="card" id="upd-releases-card">
        <div class="card-header"><div><h3>Recent Releases</h3>
          <p class="muted">The 8 most recent releases and pre-releases from <a href="https://github.com/Cerothen/CMDdy/releases" target="_blank" rel="noopener noreferrer">GitHub</a>. Install any of them here. Older ones are a downgrade, which is not supported and might break things.</p></div></div>
        <div id="upd-releases" class="site-list"><p class="muted">Loading...</p></div>
      </div>`;
    loadReleaseList(main, d);
    main.querySelector('#upd-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await API.put('/api/updates/settings', { mode: main.querySelector('#upd-mode').value, channel: main.querySelector('#upd-channel').value, interval_hours: parseInt(main.querySelector('#upd-interval').value, 10) || 24 });
        Toast.show('Update settings saved', 'success');
        renderUpdates();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
    main.querySelector('#btn-upd-check').onclick = async (e) => {
      e.target.disabled = true;
      e.target.textContent = 'Checking...';
      try { await API.post('/api/updates/check'); } catch (err) { Toast.show(err.message, 'error'); }
      renderUpdates();
    };
    main.querySelector('#btn-upd-install').onclick = async () => {
      if (!await confirmAction(`Install CMDdy ${rel.tag} now?\n\nCMDdy and Caddy restart once the download is verified, so sites are briefly unavailable.`)) return;
      try { await API.post('/api/updates/install'); } catch (err) { Toast.show(err.message, 'error'); renderUpdates(); return; }
      watchUpdate(d.current);
    };
    if (d.installing) watchUpdate(d.current);
  }
  // The Updates tab's list of recent releases, each installable (older = downgrade, with a warning).
  async function loadReleaseList(main, d) {
    const box = main.querySelector('#upd-releases');
    let res;
    try { res = await API.get('/api/updates/releases'); } catch (e) { box.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    if (!box.isConnected) return;
    const inst = res.install || d.install || {};
    const rels = res.releases || [];
    if (!rels.length) { box.innerHTML = '<p class="muted">No releases published yet.</p>'; return; }
    box.innerHTML = rels.map((r) => `<div class="site-card rel-row${r.installed ? ' rel-current' : ''}" data-tag="${esc(r.tag)}">
        <div class="site-info">
          <div class="site-title"><a class="mono rel-link" href="${esc(r.url || '#')}" target="_blank" rel="noopener noreferrer">${esc(r.tag)}</a>
            ${r.prerelease ? '<span class="badge badge-warning">pre-release</span>' : '<span class="badge badge-accent">release</span>'}
            ${r.installed ? '<span class="badge badge-info">installed</span>' : ''}${r.older ? '<span class="badge badge-muted" title="Installing it is a downgrade">older</span>' : ''}</div>
          <div class="site-meta"><span title="${esc(formatTime(r.published))}">Published ${esc(formatTime(r.published))} (${esc(relTime(r.published))})</span></div>
          ${r.notes ? `<details class="rel-notes"><summary>Release notes</summary><div class="help-doc">${renderMarkdown(r.notes, '')}</div></details>` : ''}
        </div>
        <div class="site-actions">${!r.installed ? `<button type="button" class="btn ${r.older ? 'btn-secondary' : 'btn-primary'} btn-sm rel-install" ${inst.self_update && !d.installing ? '' : `disabled title="${esc(inst.reason || 'An update is being installed')}"`}>Install</button>` : ''}</div>
      </div>`).join('');
    box.querySelectorAll('.rel-install').forEach((b) => {
      b.onclick = async () => {
        const r = rels.find((x) => x.tag === b.closest('.rel-row').dataset.tag);
        const msg = r.older
          ? `Install CMDdy ${r.tag}? It is OLDER than the running ${res.current}.\n\nDowngrading is not supported and might break things: settings or database changes made by newer versions may not work with it. Back up the data folder first.\n\nCMDdy and Caddy restart, so sites are briefly unavailable.`
          : `Install CMDdy ${r.tag} now?\n\nCMDdy and Caddy restart once the download is verified, so sites are briefly unavailable.`;
        if (!await confirmAction(msg, { ok: r.older ? 'Downgrade' : 'Install', danger: r.older, title: r.older ? 'Downgrade CMDdy?' : 'Install release' })) return;
        try { await API.post('/api/updates/install', { tag: r.tag }); } catch (err) { Toast.show(err.message, 'error'); return; }
        watchUpdate(d.current);
      };
    });
  }

  // Follows an install until the new version answers, then reloads the page (new UI files).
  function watchUpdate(from) {
    const started = Date.now();
    stopPageTimer();
    const show = (t) => { const p = document.getElementById('upd-progress'); if (p) p.textContent = t; };
    show('Downloading and verifying...');
    const btn = document.getElementById('btn-upd-install');
    if (btn) btn.disabled = true;
    state.pageTimer = setInterval(async () => {
      if (Date.now() - started > 10 * 60 * 1000) { stopPageTimer(); show('No answer after 10 minutes: check the CMDdy log.'); return; }
      let st;
      try { st = await API.get('/api/updates'); } catch { show('Restarting...'); return; }
      if (st.current !== from) {
        stopPageTimer();
        Toast.show(`CMDdy updated to ${st.current}`, 'success');
        setTimeout(() => window.location.reload(), 1000);
      } else if (!st.installing && st.install_error) {
        stopPageTimer();
        renderUpdates();
      }
    }, 3000);
  }

  // ========== Local DNS (CMDdy Settings tab) ==========
  // Host overrides on LAN DNS servers pointing CMDdy's hostnames at its LAN IP (internal/localdns).
  function ldResultHtml(r) {
    if (!r) return '';
    if (r.error) return `<span class="badge badge-danger" title="${esc(r.error)}">Failed</span>`;
    const n = (r.added || 0) + (r.removed || 0) + (r.restored || 0);
    return `<span class="badge badge-accent" title="${esc(`${r.added} added, ${r.removed} removed, ${r.restored} restored`)}">${n ? `${n} Changed` : 'In Sync'}</span>`;
  }
  const ldHostsText = (x) => (x.host_mode === 'include' ? `Only ${x.host_ids.length}` : (x.host_ids.length ? `All but ${x.host_ids.length}` : 'All'));
  // Add or edit a server: Connection, Hosts, Schedule and Notes tabs.
  function openLocalDNSServer(ctx, srv, done) {
    const isNew = !srv;
    const s = srv ? JSON.parse(JSON.stringify(srv)) : { id: '', name: '', provider: '', enabled: true, url: '', config: {}, ipv4: '', ipv6: '', notes: '', host_mode: 'exclude', host_ids: [], interval_seconds: 900, sync_on_apply: true };
    const pv = (ctx.previews || {})[s.id];
    const hostItems = ctx.hosts.map((h) => ({ value: h.id, label: h.name, sub: (h.hostnames || '').split(/[\s,]+/).filter(Boolean).slice(0, 2).join(', ') }));
    const tabs = [['conn', 'Connection'], ['hosts', 'Hosts'], ['sched', 'Schedule'], ['notes', 'Notes']];
    const ov = openOverlay(isNew ? 'Add Server' : `Edit Server: ${esc(s.name)}`, `<form id="lds-form">
      <div class="tabs" id="lds-tabs">${tabs.map(([k, l], i) => `<button type="button" class="tab-btn${i ? '' : ' active'}" data-tab="${k}">${l}</button>`).join('')}</div>
      <div class="tab-pane active" data-pane="conn">
        <div class="form-row">
          <div class="form-group"><label for="lds-provider">Provider</label>
            <select id="lds-provider" data-search required><option value="">Pick a provider...</option>${ctx.providers.map((p) => opt(p.key, p.label, s.provider)).join('')}</select></div>
          <div class="form-group"><label for="lds-name">Name</label><input type="text" id="lds-name" value="${esc(s.name)}" maxlength="100"></div>
        </div>
        <label class="toggle-label"><input type="checkbox" id="lds-enabled" ${checked(s.enabled)}> Enabled</label>
        <div id="lds-fields"></div>
        ${sectionHtml({ title: 'Address Override', info: 'Leave blank to use the LAN Address card. Useful when this server serves a different network.', body: `<div class="form-row">
          <div class="form-group"><label for="lds-ipv4">IPv4 Address</label><input type="text" id="lds-ipv4" class="mono" value="${esc(s.ipv4)}" placeholder="LAN Address"></div>
          <div class="form-group"><label for="lds-ipv6">IPv6 Address</label><input type="text" id="lds-ipv6" class="mono" value="${esc(s.ipv6)}" placeholder="LAN Address"></div></div>` })}
      </div>
      <div class="tab-pane" data-pane="hosts">
        ${sectionHtml({ title: 'Hosts', info: 'Enabled web hosts only. Wildcards and IP addresses are skipped.', body: `<div class="form-row">
            <div class="form-group"><label for="lds-hostmode">Host Selection</label>
              <select id="lds-hostmode">${opt('exclude', 'All Hosts Except Those Picked', s.host_mode)}${opt('include', 'Only the Hosts Picked', s.host_mode)}</select></div>
            <div class="form-group"><label>Hosts</label>${pickerHtml('lds-hosts', hostItems, s.host_ids, { placeholder: 'No hosts picked', search: 'Search by host name or hostname', noun: 'hosts' })}</div>
          </div>
          ${pv ? `<p class="muted small">Synced now (saved settings): ${badgeList(pv.hostnames, { max: 6, empty: '<span class="muted">none</span>' })}${(pv.skipped || []).length ? ` · Skipped: ${badgeList(pv.skipped, { max: 3, cls: 'badge-muted' })}` : ''}</p>` : ''}` })}
      </div>
      <div class="tab-pane" data-pane="sched">
        ${sectionHtml({ title: 'Schedule', body: `<div class="form-row">
            <div class="form-group"><label for="lds-interval">Sync Interval${infoHtml('How often this server is checked and corrected.')}</label>${durField('lds-interval', s.interval_seconds, { zero: 'only by hand and after applying', min: 60, max: 604800, placeholder: '15m' })}</div>
          </div>
          <label class="toggle-label"><input type="checkbox" id="lds-onapply" ${checked(s.sync_on_apply)}> Sync After Apply${infoHtml('Sync a few seconds after the Caddy configuration is applied, so new hostnames resolve on the LAN right away.')}</label>` })}
      </div>
      <div class="tab-pane" data-pane="notes">
        ${sectionHtml({ title: 'Notes', body: `<div class="form-group"><label for="lds-notes">Notes</label><textarea id="lds-notes" rows="6" maxlength="4000">${esc(s.notes || '')}</textarea></div>` })}
      </div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="lds-test" data-footer-left>Test connection</button>
        <button type="button" class="btn btn-secondary" id="lds-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add server' : 'Save server'}</button></div>
    </form>`, { large: true });
    const showTab = (k) => {
      ov.$$('#lds-tabs .tab-btn').forEach((x) => x.classList.toggle('active', x.dataset.tab === k));
      ov.$$('#lds-form > .tab-pane').forEach((p) => p.classList.toggle('active', p.dataset.pane === k));
    };
    ov.$$('#lds-tabs .tab-btn').forEach((b) => { b.onclick = () => showTab(b.dataset.tab); });
    ov.$('#lds-form').addEventListener('invalid', (e) => { const p = e.target.closest('.tab-pane'); if (p && !p.classList.contains('active')) showTab(p.dataset.pane); }, true);
    bindPicker(ov.el, 'lds-hosts');
    bindDurInputs(ov.el);
    const byKey = Object.fromEntries(ctx.providers.map((p) => [p.key, p]));
    const drafts = { [s.provider]: { ...s.config } };
    let shown = '';
    const renderFields = () => {
      if (shown) { drafts[shown] = {}; ov.$$('#lds-fields [data-key]').forEach((el) => { drafts[shown][el.dataset.key] = el.value; }); }
      const p = byKey[ov.$('#lds-provider').value];
      const url = ov.$('#lds-url') ? ov.$('#lds-url').value : s.url;
      shown = p ? p.key : '';
      const box = ov.$('#lds-fields');
      if (!p) { box.innerHTML = '<p class="muted">Pick a provider to see its settings.</p>'; return; }
      const cfg = drafts[p.key] || {};
      box.innerHTML = sectionHtml({ title: 'Connection', info: p.info, body: `<div class="nc-fields-grid">
        <div class="form-group"><label for="lds-url">URL${infoHtml('The address of the server\'s web interface.')}</label><input type="url" id="lds-url" class="mono" required value="${esc(url)}" placeholder="${esc(p.url_example)}" autocomplete="off" spellcheck="false"></div>
        ${p.fields.map((f) => notifyFieldHtml(f, cfg[f.key] ?? f.default ?? '')).join('')}</div>` });
      ov.$('#lds-name').placeholder = p.label;
    };
    ov.$('#lds-provider').addEventListener('change', renderFields);
    renderFields();
    ov.$('#lds-cancel').onclick = () => ov.close();
    const read = () => {
      const config = {};
      ov.$$('#lds-fields [data-key]').forEach((el) => { config[el.dataset.key] = el.value; });
      return { id: s.id, name: ov.$('#lds-name').value.trim(), provider: ov.$('#lds-provider').value, enabled: ov.$('#lds-enabled').checked,
        url: ov.$('#lds-url') ? ov.$('#lds-url').value.trim() : '', config, ipv4: ov.$('#lds-ipv4').value.trim(), ipv6: ov.$('#lds-ipv6').value.trim(), notes: ov.$('#lds-notes').value,
        host_mode: ov.$('#lds-hostmode').value, host_ids: pickerValues(ov.el, 'lds-hosts').map(Number),
        interval_seconds: readDur(ov.el, 'lds-interval'), sync_on_apply: ov.$('#lds-onapply').checked };
    };
    ov.$('#lds-test').onclick = async () => {
      let body;
      try { body = read(); } catch (err) { Toast.show(err.message, 'error'); return; }
      if (!body.provider) { Toast.show('Pick a provider first', 'warning'); return; }
      try {
        const r = await API.post('/api/localdns/test', body);
        Toast.show(`Connected: the server has ${r.records} A/AAAA record${r.records === 1 ? '' : 's'} for the synced hostnames`, 'success', 6000);
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    ov.$('#lds-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const body = read();
        const saved = isNew ? await API.post('/api/localdns/servers', body) : await API.put(`/api/localdns/servers/${encodeURIComponent(s.id)}`, body);
        Toast.show(`Server "${saved.name}" saved`, 'success');
        ov.close();
        done();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }
  async function renderLocalDNS() {
    const main = pageRoot('localdns');
    main.innerHTML = `<div class="card">${skeletonHtml('form', 4)}</div>`;
    let d;
    try { d = await API.get('/api/localdns'); } catch (e) { main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const st = d.settings || {};
    const det = d.detected || {};
    const ctx = { providers: d.providers || [], hosts: d.hosts || [], previews: d.previews || {} };
    const byKey = Object.fromEntries(ctx.providers.map((p) => [p.key, p]));
    const servers = d.servers || [];
    const byId = Object.fromEntries(servers.map((x) => [x.id, x]));
    const results = d.results || {};
    const records = d.records || [];
    const count = (id) => records.filter((r) => r.server_id === id).length;
    const conflicts = Object.values(results).flatMap((r) => (r.conflicts || []).map((c) => ({ ...c, server: r.server })));
    const addBtn = (id) => `<button type="button" class="btn btn-primary btn-sm lds-add" id="${id}">+ Add Server</button>`;
    main.innerHTML = `
      <div class="card" id="ld-settings-card">
        <div class="card-header"><div><h3>LAN Address</h3><p class="muted">CMDdy keeps an A (and optionally AAAA) host override on each DNS server below for its synced hostnames, pointing at this address. It only changes or removes records it created. Each server picks its own hosts and schedule.</p></div></div>
        <form id="ld-form">
          ${det.container && st.ip_mode !== 'manual' ? '<div class="info-banner warn-banner">CMDdy runs in a container, so the detected address is probably the container\'s own. Enter the host\'s LAN address instead.</div>' : ''}
          <div class="form-row">
            <div class="form-group"><label for="ld-ipmode">IP Mode${infoHtml('Detected: the address of the network interface CMDdy\'s default route uses, checked on every sync.')}</label>
              <select id="ld-ipmode">${opt('auto', `Detected (${det.ipv4 || 'none found'})`, st.ip_mode)}${opt('manual', 'Entered', st.ip_mode)}</select></div>
            <div class="form-group"><label for="ld-ipv4">IPv4 Address</label><input type="text" id="ld-ipv4" class="mono" value="${esc(st.ipv4 || '')}" placeholder="${esc(det.ipv4 || '192.168.1.10')}"></div>
            <div class="form-group"><label for="ld-ipv6">IPv6 Address${infoHtml('Optional. When set, an AAAA record is kept beside each A record.')}</label><input type="text" id="ld-ipv6" class="mono" value="${esc(st.ipv6 || '')}" placeholder="fd00::10"></div>
          </div>
          <div class="form-actions"><button type="submit" class="btn btn-primary">Save settings</button></div>
        </form>
      </div>
      <div class="card" id="ld-servers-card">
        <div class="card-header"><div><h3>DNS Servers</h3><p class="muted">Failed syncs send the "${esc(NOTIFY_SHORT.local_dns)}" notification event.</p></div>
          <div class="btn-row">${servers.length ? '<button type="button" class="btn btn-secondary btn-sm" id="ld-sync-all">Sync all now</button>' : ''}${addBtn('lds-add')}</div></div>
        ${servers.length ? `<div class="table-wrap"><table class="ld-table">
          <thead><tr><th>Name</th><th>Provider</th><th>URL</th><th>Hosts</th><th>Records</th><th>Last Sync</th><th>Status</th><th></th></tr></thead>
          <tbody>${servers.map((x, i) => `<tr data-id="${esc(x.id)}">
            <td><strong>${esc(x.name)}</strong>${x.notes ? `<div class="muted small">${esc(x.notes.split('\n')[0])}</div>` : ''}</td>
            <td>${esc(byKey[x.provider] ? byKey[x.provider].label : x.provider)}</td>
            <td class="mono small">${esc(x.url)}</td>
            <td class="nowrap">${esc(ldHostsText(x))}${x.interval_seconds ? '' : ' <span class="badge badge-muted" title="No sync interval">Manual</span>'}</td>
            <td>${count(x.id)}</td>
            <td class="nowrap small">${x.last_sync ? `${timeHtml(x.last_sync, relTime(x.last_sync))} ${x.last_error ? `<span class="badge badge-danger" title="${esc(x.last_error)}">Failed</span>` : ldResultHtml(results[x.id])}` : '<span class="muted">never</span>'}</td>
            <td>${x.enabled ? '<span class="badge badge-accent">Enabled</span>' : '<span class="badge badge-muted">Disabled</span>'}</td>
            <td class="nowrap row-actions"><button type="button" class="btn btn-secondary btn-sm lds-sync">Sync now</button><button type="button" class="btn btn-secondary btn-sm lds-edit">Edit</button>
              ${menuHtml(`lds-menu-${i}`, [{ cls: 'lds-test', label: 'Test Connection' }, { cls: 'lds-toggle', label: x.enabled ? 'Disable' : 'Enable' }, { cls: 'lds-del', label: 'Delete', danger: true }])}</td>
          </tr>`).join('')}</tbody></table></div>` : emptyHtml('No DNS servers yet: add one to keep its host overrides in sync.', addBtn('lds-add2'))}
      </div>
      ${foldCardHtml({ id: 'ld-records-card', title: 'Managed Records', sub: `${records.length} created by CMDdy`, body: records.length ? `<div class="table-wrap"><table>
          <thead><tr><th>Hostname</th><th>Server</th><th>Type</th><th>Value</th><th>Created</th></tr></thead>
          <tbody>${records.map((r) => `<tr><td class="mono">${esc(r.hostname)}</td><td>${esc(r.server)}</td><td>${esc(r.type)}</td><td class="mono">${esc(r.value)}</td><td class="nowrap small">${timeHtml(r.created_at, relTime(r.created_at))}</td></tr>`).join('')}</tbody></table></div>` : emptyHtml('CMDdy has not created any records yet.') })}
      ${conflicts.length ? foldCardHtml({ id: 'ld-conflicts-card', title: 'Not Managed by CMDdy', sub: 'Records for synced hostnames that CMDdy did not create are left alone', open: true, body: `<div class="table-wrap"><table>
          <thead><tr><th>Hostname</th><th>Server</th><th>Type</th><th>Value</th><th>Status</th></tr></thead>
          <tbody>${conflicts.map((c) => `<tr><td class="mono">${esc(c.host)}</td><td>${esc(c.server)}</td><td>${esc(c.type)}</td><td class="mono">${esc(c.value)}</td>
            <td>${c.same ? '<span class="badge badge-muted" title="It already points at CMDdy\'s address">Already Set</span>' : '<span class="badge badge-warning" title="Delete it on the server to let CMDdy manage this hostname">Conflict</span>'}</td></tr>`).join('')}</tbody></table></div>` }) : ''}`;
    bindMenus(main);
    const form = main.querySelector('#ld-form');
    trackDirty(form);
    form.onsubmit = async (e) => {
      e.preventDefault();
      const body = { ip_mode: main.querySelector('#ld-ipmode').value, ipv4: main.querySelector('#ld-ipv4').value.trim(), ipv6: main.querySelector('#ld-ipv6').value.trim() };
      try { await API.put('/api/localdns/settings', body); Toast.show('LAN address saved', 'success'); delete form.dataset.dirty; renderLocalDNS(); } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    const reload = () => renderLocalDNS();
    const syncMsg = (list) => {
      const bad = list.filter((r) => r.error);
      if (bad.length) Toast.show(`${bad[0].server}: ${bad[0].error}`, 'error', 8000);
      else Toast.show(`Synced ${list.length} server${list.length === 1 ? '' : 's'}`, 'success');
    };
    main.querySelectorAll('.lds-add').forEach((b) => { b.onclick = () => openLocalDNSServer(ctx, null, reload); });
    const all = main.querySelector('#ld-sync-all');
    if (all) all.onclick = async () => { try { syncMsg((await API.post('/api/localdns/sync', {})).results || []); } catch (err) { Toast.show(err.message, 'error'); } reload(); };
    main.querySelectorAll('.ld-table tbody tr').forEach((tr) => {
      const x = byId[tr.dataset.id];
      const on = (sel, fn) => { const el = tr.querySelector(sel); if (el) el.onclick = fn; };
      on('.lds-edit', () => openLocalDNSServer(ctx, x, reload));
      on('.lds-sync', async () => { try { syncMsg((await API.post('/api/localdns/sync', { id: x.id })).results || []); } catch (err) { Toast.show(err.message, 'error'); } reload(); });
      on('.lds-test', async () => {
        try { const r = await API.post('/api/localdns/test', x); Toast.show(`Connected to "${x.name}" (${r.records} record${r.records === 1 ? '' : 's'} for the synced hostnames)`, 'success'); } catch (err) { Toast.show(err.message, 'error', 7000); }
      });
      on('.lds-toggle', async () => {
        try { await API.put(`/api/localdns/servers/${encodeURIComponent(x.id)}`, { ...x, enabled: !x.enabled }); Toast.show(`Server "${x.name}" ${x.enabled ? 'disabled' : 'enabled'}`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
      });
      on('.lds-del', async () => {
        if (!await confirmAction('Delete this DNS server from CMDdy?', { target: x.name })) return;
        const n = count(x.id);
        const purge = n > 0 && await confirmAction(`Remove the ${n} record${n === 1 ? '' : 's'} CMDdy created on it too? Cancel keeps them on the server.`, { target: x.name, ok: 'Remove records' });
        try { await API.del(`/api/localdns/servers/${encodeURIComponent(x.id)}${purge ? '?purge=1' : ''}`); Toast.show(`Server "${x.name}" deleted`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error', 7000); }
      });
    });
  }

  // ========== Dynamic DNS (CMDdy Settings tab) ==========
  // Public IP lookups (internal/ddns/lookup.go) and DDNS updaters (internal/ddns/updaters.go).
  const DD_KIND = { http: 'Web Request', tunnel: 'SSH Tunnel End' };
  const DD_EXTRACT = { auto: 'Auto', regex: 'Regex', json: 'JSON Path' };
  const DD_METHOD = { libdns: 'DNS Host API', dyndns2: 'DynDNS2', http: 'Custom URL' };
  const ddField = (f, value) => notifyFieldHtml({ key: f.key, label: toProperCase(f.label), required: !f.optional,
    type: f.secret && f.key !== 'headers' ? 'password' : (['headers', 'body'].includes(f.key) ? 'textarea' : 'text') }, value);
  const hdrText = (h) => Object.entries(h || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
  const hdrMap = (t) => Object.fromEntries(String(t || '').split('\n').map((l) => l.split(/:(.*)/s)).filter((p) => p.length > 1 && p[0].trim()).map((p) => [p[0].trim(), p[1].trim()]));
  function openDDNSLookup(l, done) {
    const isNew = !l;
    const x = l ? JSON.parse(JSON.stringify(l)) : { id: '', name: '', kind: 'http', family: 4, url: '', method: 'GET', headers: {}, body: '', extract: 'auto', pattern: '', allow_internal: false, enabled: true, timeout_seconds: 10 };
    const ov = openOverlay(isNew ? 'Add Lookup' : `Edit Lookup: ${esc(x.name)}`, `<form id="ddl-form">
      ${sectionHtml({ title: 'Lookup', body: `<div class="form-row">
          <div class="form-group"><label for="ddl-name">Name</label><input type="text" id="ddl-name" required maxlength="100" value="${esc(x.name)}"></div>
          <div class="form-group"><label for="ddl-kind">Type${infoHtml('Web Request: CMDdy asks the URL itself. SSH Tunnel End: the tunnel\'s server asks it (curl, wget, python3, python2 or python, whichever it has), so the answer is the public address of the tunnel; without any of them the server\'s own address is used.')}</label>
            <select id="ddl-kind">${Object.entries(DD_KIND).map(([k, v]) => opt(k, v, x.kind)).join('')}</select></div>
          <div class="form-group"><label for="ddl-family">IP Version</label><select id="ddl-family">${opt(4, 'IPv4', x.family)}${opt(6, 'IPv6', x.family)}</select></div>
        </div>
        <div class="form-group"><label for="ddl-url">URL</label><input type="url" id="ddl-url" class="mono" required value="${esc(x.url)}" placeholder="https://api.ipify.org" autocomplete="off" spellcheck="false"></div>
        <div class="form-row ddl-web">
          <div class="form-group"><label for="ddl-method">Method</label><select id="ddl-method">${opt('GET', 'GET', x.method)}${opt('POST', 'POST', x.method)}</select></div>
          <div class="form-group"><label for="ddl-timeout">Timeout (Seconds)</label><input type="number" id="ddl-timeout" min="1" max="60" step="1" required value="${esc(x.timeout_seconds)}"></div>
        </div>
        <div class="form-row ddl-web">
          <div class="form-group"><label for="ddl-headers">Headers${infoHtml('One per line, e.g. Authorization: Bearer token. Stored encrypted.')}</label><textarea id="ddl-headers" rows="2" class="mono small" spellcheck="false">${esc(hdrText(x.headers))}</textarea></div>
          <div class="form-group"><label for="ddl-body">Body${infoHtml('Sent with POST.')}</label><textarea id="ddl-body" rows="2" class="mono small" spellcheck="false">${esc(x.body)}</textarea></div>
        </div>` })}
      ${sectionHtml({ title: 'Reading the IP', body: `<div class="form-row">
          <div class="form-group"><label for="ddl-extract">Read IP With${infoHtml('Auto: an answer that is just the IP, a JSON field named ip, query or address, or else the first IP of the right version in the text.')}</label>
            <select id="ddl-extract">${Object.entries(DD_EXTRACT).map(([k, v]) => opt(k, v, x.extract)).join('')}</select></div>
          <div class="form-group"><label for="ddl-pattern" id="ddl-pattern-label">Pattern</label><input type="text" id="ddl-pattern" class="mono" value="${esc(x.pattern)}" spellcheck="false" autocomplete="off"></div>
        </div>
        <label class="toggle-label"><input type="checkbox" id="ddl-internal" ${checked(x.allow_internal)}> Allow Internal IPs${infoHtml('Off: private, loopback, link-local and carrier-grade NAT (100.64.0.0/10) answers are refused, and the URL may not point at such an address. Turn on for a router status page or a lab network.')}</label>
        <label class="toggle-label"><input type="checkbox" id="ddl-enabled" ${checked(x.enabled)}> Enabled</label>
        <div id="ddl-result"></div>` })}
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="ddl-test" data-footer-left>Test lookup</button>
        <button type="button" class="btn btn-secondary" id="ddl-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add lookup' : 'Save lookup'}</button></div>
    </form>`, { large: true });
    const sync = () => {
      const web = ov.$('#ddl-kind').value === 'http';
      ov.$$('.ddl-web').forEach((el) => el.classList.toggle('hidden', !web));
      const ex = ov.$('#ddl-extract').value;
      const pat = ov.$('#ddl-pattern');
      pat.disabled = ex === 'auto';
      pat.required = ex !== 'auto';
      pat.placeholder = ex === 'regex' ? 'ip=(\\S+)' : (ex === 'json' ? 'data.ip' : '');
      ov.$('#ddl-pattern-label').firstChild.nodeValue = ex === 'json' ? 'JSON Path' : (ex === 'regex' ? 'Regex' : 'Pattern');
    };
    ov.$('#ddl-kind').onchange = sync;
    ov.$('#ddl-extract').onchange = sync;
    sync();
    ov.$('#ddl-cancel').onclick = () => ov.close();
    const read = () => ({ id: x.id, name: ov.$('#ddl-name').value.trim(), kind: ov.$('#ddl-kind').value, family: Number(ov.$('#ddl-family').value),
      url: ov.$('#ddl-url').value.trim(), method: ov.$('#ddl-kind').value === 'http' ? ov.$('#ddl-method').value : 'GET', headers: hdrMap(ov.$('#ddl-headers').value),
      body: ov.$('#ddl-body').value, extract: ov.$('#ddl-extract').value, pattern: ov.$('#ddl-pattern').value.trim(),
      allow_internal: ov.$('#ddl-internal').checked, enabled: ov.$('#ddl-enabled').checked, timeout_seconds: Number(ov.$('#ddl-timeout').value) || 10 });
    ov.$('#ddl-test').onclick = async () => {
      const box = ov.$('#ddl-result');
      try {
        const r = await API.post('/api/ddns/lookups/test', read());
        box.innerHTML = `<p>${r.error ? `<span class="badge badge-danger">Failed</span> ${esc(r.error)}` : `<span class="badge badge-accent">${esc(r.ip)}</span>`}</p>
          ${r.raw ? `<details${r.error ? ' open' : ''}><summary class="small">Answer</summary><pre class="mono small">${esc(r.raw)}</pre></details>` : ''}`;
        Toast.show(r.error ? 'The lookup did not return an IP' : `Lookup returned ${r.ip}`, r.error ? 'warning' : 'success');
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    ov.$('#ddl-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const body = read();
        const saved = isNew ? await API.post('/api/ddns/lookups', body) : await API.put(`/api/ddns/lookups/${encodeURIComponent(x.id)}`, body);
        Toast.show(`Lookup "${saved.name}" saved`, 'success');
        ov.close();
        done();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }
  function openDDNSUpdater(ctx, u, done) {
    const isNew = !u;
    const x = u ? JSON.parse(JSON.stringify(u)) : { id: '', name: '', enabled: true, method: 'libdns', dns_provider_id: 0, provider: '', config: {}, zone: '', ttl: 300, lookup_id: '', records: [], notes: '' };
    const recs = (t) => (x.records || []).filter((r) => r.type === t).map((r) => r.name);
    const nameItems = (ctx.hostnames || []).map((h) => ({ value: h.name, label: h.name, sub: h.host }));
    const recPicker = (id, t) => pickerHtml(id, nameItems, recs(t), { placeholder: 'No records', search: 'Search hostnames, or type another and press Enter', noun: 'records', custom: FQDN_WILD });
    const credVal = x.method === 'libdns' && x.dns_provider_id ? `cert:${x.dns_provider_id}` : 'static';
    const ov = openOverlay(isNew ? 'Add Updater' : `Edit Updater: ${esc(x.name)}`, `<form id="ddu-form">
      ${sectionHtml({ title: 'Updater', body: `<div class="form-row">
          <div class="form-group"><label for="ddu-name">Name</label><input type="text" id="ddu-name" required maxlength="100" value="${esc(x.name)}"></div>
          <div class="form-group"><label for="ddu-method">Method${infoHtml('DNS Host API: the DNS host\'s own API, through the libdns libraries. DynDNS2: the /nic/update protocol (No-IP, Dynu and many others). Custom URL: any web request, with {ip}, {ip4}, {ip6}, {hostname} and {type} filled in.')}</label>
            <select id="ddu-method">${Object.entries(DD_METHOD).map(([k, v]) => opt(k, v, x.method)).join('')}</select></div>
        </div>
        <label class="toggle-label"><input type="checkbox" id="ddu-enabled" ${checked(x.enabled)}> Enabled</label>` })}
      <div id="ddu-conn"></div>
      ${sectionHtml({ title: 'Records', info: 'Pick hostnames of your hosts, or type any other full host name and press Enter. CMDdy only writes these records.', body: `<div class="form-row">
          <div class="form-group"><label>IPv4 Records${infoHtml('A records.')}</label>${recPicker('ddu-a', 'A')}</div>
          <div class="form-group"><label>IPv6 Records${infoHtml('AAAA records.')}</label>${recPicker('ddu-aaaa', 'AAAA')}</div>
        </div>
        <div class="form-row">
          <div class="form-group"><label for="ddu-lookup">IP Lookup${infoHtml('Which lookup supplies the address. Default: the lookups in their order (the SSH tunnel\'s server first while the tunnel is enabled).')}</label>
            <select id="ddu-lookup" data-search>${opt('', 'Lookups in Order', x.lookup_id)}${ctx.lookups.map((l) => opt(l.id, `${l.name} (IPv${l.family})`, x.lookup_id)).join('')}</select></div>
          <div class="form-group ddu-ttl"><label for="ddu-ttl">TTL (Seconds)</label><input type="number" id="ddu-ttl" min="60" max="86400" step="1" required value="${esc(x.ttl)}"></div>
        </div>` })}
      ${sectionHtml({ title: 'Notes', body: `<div class="form-group"><label for="ddu-notes">Notes</label><textarea id="ddu-notes" rows="2" maxlength="4000">${esc(x.notes || '')}</textarea></div>` })}
      <div id="ddu-preview"></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="ddu-test" data-footer-left>Preview</button>
        <button type="button" class="btn btn-secondary" id="ddu-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add updater' : 'Save updater'}</button></div>
    </form>`, { large: true });
    bindPicker(ov.el, 'ddu-a');
    bindPicker(ov.el, 'ddu-aaaa');
    const byKey = Object.fromEntries(ctx.providers.map((p) => [p.id, p]));
    const drafts = {};
    let shown = '';
    const draftKey = () => `${ov.$('#ddu-method').value}/${ov.$('#ddu-provider') ? ov.$('#ddu-provider').value : ''}`;
    const renderConn = () => {
      if (shown) { drafts[shown] = {}; ov.$$('#ddu-conn [data-key]').forEach((el) => { drafts[shown][el.dataset.key] = el.value; }); }
      const method = ov.$('#ddu-method').value;
      const cred = ov.$('#ddu-cred') ? ov.$('#ddu-cred').value : credVal;
      const prov = ov.$('#ddu-provider') ? ov.$('#ddu-provider').value : x.provider;
      const zone = ov.$('#ddu-zone') ? ov.$('#ddu-zone').value : x.zone;
      const saved = (key) => (method === x.method && (method !== 'libdns' || key === `${method}/${x.provider}`) ? x.config : {});
      let body = '';
      if (method === 'libdns') {
        body = `<div class="form-row">
          <div class="form-group"><label for="ddu-cred">Credentials${infoHtml('Reuse a DNS provider set up under Certificates (DNS-01), or enter credentials for this updater only.')}</label>
            <select id="ddu-cred" data-search>${ctx.certs.map((c) => opt(`cert:${c.id}`, `Certificates: ${c.name}`, cred)).join('')}${opt('static', 'Enter Credentials', cred)}</select></div>
          <div class="form-group"><label for="ddu-zone">Zone${infoHtml('The domain the records are in, e.g. example.com.')}</label><input type="text" id="ddu-zone" class="mono" required value="${esc(zone)}" placeholder="example.com" data-v="isFQDN" spellcheck="false"></div>
        </div>`;
        if (cred === 'static') {
          body += `<div class="form-group"><label for="ddu-provider">DNS Host</label><select id="ddu-provider" data-search required><option value="">Pick a DNS host...</option>${ctx.providers.map((p) => opt(p.id, p.name, prov)).join('')}</select></div>`;
          const p = byKey[prov];
          const key = `libdns/${prov}`;
          const cfg = drafts[key] || saved(key);
          if (p) body += `<div class="nc-fields-grid">${p.fields.map((f) => ddField(f, cfg[f.key] ?? '')).join('')}</div>`;
        }
      } else {
        const cfg = drafts[`${method}/`] || saved(`${method}/`);
        body = `<div class="nc-fields-grid">${(ctx.methodFields[method] || []).map((f) => ddField(f, cfg[f.key] ?? (f.key === 'method' ? 'GET' : ''))).join('')}</div>`;
        if (method === 'dyndns2') body += '<p class="muted small">Server URL blank: No-IP (https://dynupdate.no-ip.com).</p>';
      }
      ov.$('#ddu-conn').innerHTML = sectionHtml({ title: 'Connection', body });
      ov.$('.ddu-ttl').classList.toggle('hidden', method !== 'libdns');
      shown = draftKey();
      ['#ddu-cred', '#ddu-provider'].forEach((s) => { const el = ov.$(s); if (el) el.onchange = renderConn; });
    };
    ov.$('#ddu-method').onchange = renderConn;
    renderConn();
    ov.$('#ddu-cancel').onclick = () => ov.close();
    const read = () => {
      const method = ov.$('#ddu-method').value;
      const cred = ov.$('#ddu-cred') ? ov.$('#ddu-cred').value : 'static';
      const config = {};
      ov.$$('#ddu-conn [data-key]').forEach((el) => { config[el.dataset.key] = el.value; });
      return { id: x.id, name: ov.$('#ddu-name').value.trim(), enabled: ov.$('#ddu-enabled').checked, method,
        dns_provider_id: method === 'libdns' && cred.startsWith('cert:') ? Number(cred.slice(5)) : 0,
        provider: method === 'libdns' && ov.$('#ddu-provider') ? ov.$('#ddu-provider').value : '',
        config, zone: ov.$('#ddu-zone') ? ov.$('#ddu-zone').value.trim() : '', ttl: Number(ov.$('#ddu-ttl').value) || 300,
        lookup_id: ov.$('#ddu-lookup').value, notes: ov.$('#ddu-notes').value,
        records: pickerValues(ov.el, 'ddu-a').map((name) => ({ name, type: 'A' })).concat(pickerValues(ov.el, 'ddu-aaaa').map((name) => ({ name, type: 'AAAA' }))) };
    };
    ov.$('#ddu-test').onclick = async () => {
      try {
        const r = await API.post('/api/ddns/updaters/preview', read());
        ov.$('#ddu-preview').innerHTML = sectionHtml({ title: 'Records It Sets', body: `<pre class="mono small">${esc((r.records || []).join('\n'))}</pre>` });
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    ov.$('#ddu-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const body = read();
        const saved = isNew ? await API.post('/api/ddns/updaters', body) : await API.put(`/api/ddns/updaters/${encodeURIComponent(x.id)}`, body);
        Toast.show(`Updater "${saved.name}" saved`, 'success');
        ov.close();
        done();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }
  async function renderDDNS() {
    const main = pageRoot('ddns');
    main.innerHTML = `<div class="card">${skeletonHtml('form', 4)}</div>`;
    let d;
    try { d = await API.get('/api/ddns'); } catch (e) { main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    const st = d.settings || {};
    const lookups = d.lookups || [];
    const updaters = d.updaters || [];
    const lres = d.lookup_results || {};
    const tun = d.tunnel || {};
    const provName = Object.fromEntries((d.providers || []).map((p) => [p.id, p.name]));
    const certName = Object.fromEntries((d.cert_providers || []).map((c) => [c.id, c.name]));
    const ctx = { providers: d.providers || [], certs: d.cert_providers || [], methodFields: d.method_fields || {}, lookups, hostnames: d.hostnames || [] };
    const lById = Object.fromEntries(lookups.map((l) => [l.id, l]));
    const uById = Object.fromEntries(updaters.map((u) => [u.id, u]));
    const how = (u) => (u.method === 'libdns' ? (u.dns_provider_id ? `${provName[(d.cert_providers || []).find((c) => c.id === u.dns_provider_id)?.provider] || 'DNS Host'} (Certificates: ${certName[u.dns_provider_id] || '?'})` : provName[u.provider] || u.provider) : DD_METHOD[u.method]);
    const addL = (id) => `<button type="button" class="btn btn-primary btn-sm ddl-add" id="${id}">+ Add Lookup</button>`;
    const addU = (id) => `<button type="button" class="btn btn-primary btn-sm ddu-add" id="${id}">+ Add Updater</button>`;
    main.innerHTML = `
      <div class="card" id="dd-status-card">
        <div class="card-header"><div><h3>Public IP</h3><p class="muted">${tun.enabled ? `The SSH tunnel is enabled, so its server is asked first (${tun.connected ? 'connected' : 'not connected right now'}).` : 'Found with the lookups below, in their order.'}</p></div>
          <div class="btn-row"><button type="button" class="btn btn-secondary btn-sm" id="dd-check">Check IP now</button><button type="button" class="btn btn-primary btn-sm" id="dd-update-all">Update all now</button></div></div>
        <div class="form-row">
          <div><div class="muted small">IPv4</div><div class="mono">${d.ipv4 ? `${esc(d.ipv4)} ${copyHtml(d.ipv4)}` : '–'}</div></div>
          <div><div class="muted small">IPv6</div><div class="mono">${d.ipv6 ? `${esc(d.ipv6)} ${copyHtml(d.ipv6)}` : '–'}</div></div>
        </div>
        <form id="dd-form">
          ${sectionHtml({ title: 'Schedule', body: `<div class="form-row">
              <div class="form-group"><label for="dd-interval">Check Interval${infoHtml('How often the public IP is looked up. Records are only sent when it changed.')}</label>${durField('dd-interval', st.interval_seconds, { zero: 'only by hand', min: 60, max: 86400, placeholder: '5m' })}</div>
              <div class="form-group"><label for="dd-drift">Re-Send Every (Hours)${infoHtml('Send every record again this often, in case it was changed at the DNS host. 0 = never.')}</label><input type="number" id="dd-drift" min="0" max="720" step="1" required value="${esc(st.drift_hours)}"></div>
              <div class="form-group"><label for="dd-hist">Keep IP History (Days)</label><input type="number" id="dd-hist" min="1" max="3650" step="1" required value="${esc(st.history_days)}"></div>
            </div>
            <label class="toggle-label"><input type="checkbox" id="dd-cross" ${checked(st.cross_check)}> Cross-Check${infoHtml('Two lookups must return the same IP before records are updated.')}</label>` })}
          <div class="form-actions"><button type="submit" class="btn btn-primary">Save settings</button></div>
        </form>
      </div>
      <div class="card" id="dd-lookups-card">
        <div class="card-header"><div><h3>IP Lookup Providers</h3><p class="muted">Tried top to bottom per IP version; the first good answer wins. SSH Tunnel End lookups are used only while the tunnel is enabled, and then first.</p></div>${addL('ddl-add')}</div>
        ${lookups.length ? `<div class="table-wrap"><table class="dd-lookups" data-nofilter>
          <thead><tr><th>Name</th><th>Type</th><th>IP Version</th><th>URL</th><th>Last Answer</th><th>Status</th><th></th></tr></thead>
          <tbody>${lookups.map((l, i) => { const r = lres[l.id]; return `<tr data-id="${esc(l.id)}">
            <td><strong>${esc(l.name)}</strong>${l.allow_internal ? ' <span class="badge badge-muted">Internal IPs</span>' : ''}</td><td>${esc(DD_KIND[l.kind] || l.kind)}</td><td>IPv${l.family}</td>
            <td class="mono small">${esc(l.url)}</td>
            <td class="nowrap small">${r ? (r.error ? `<span class="badge badge-danger" title="${esc(r.error)}">Failed</span>` : `<span class="mono">${esc(r.ip)}</span>`) : '<span class="muted">–</span>'}</td>
            <td>${l.enabled ? '<span class="badge badge-accent">Enabled</span>' : '<span class="badge badge-muted">Disabled</span>'}</td>
            <td class="nowrap row-actions"><button type="button" class="btn btn-secondary btn-sm ddl-test">Test</button><button type="button" class="btn btn-secondary btn-sm ddl-edit">Edit</button>
              ${menuHtml(`ddl-menu-${i}`, [i > 0 ? { cls: 'ddl-up', label: 'Move Up' } : null, i < lookups.length - 1 ? { cls: 'ddl-down', label: 'Move Down' } : null, { cls: 'ddl-toggle', label: l.enabled ? 'Disable' : 'Enable' }, { cls: 'ddl-del', label: 'Delete', danger: true }])}</td>
          </tr>`; }).join('')}</tbody></table></div>` : emptyHtml('No IP lookups: add one so CMDdy can find its public IP.', addL('ddl-add2'))}
      </div>
      <div class="card" id="dd-updaters-card">
        <div class="card-header"><div><h3>DDNS Updaters</h3><p class="muted">IP changes send the "${esc(NOTIFY_SHORT.ip_changed)}" notification event; failed updates send "${esc(NOTIFY_SHORT.ddns_failed)}".</p></div>${addU('ddu-add')}</div>
        ${updaters.length ? `<div class="table-wrap"><table class="dd-updaters">
          <thead><tr><th>Name</th><th>Method</th><th>Records</th><th>Last Update</th><th>Status</th><th></th></tr></thead>
          <tbody>${updaters.map((u, i) => `<tr data-id="${esc(u.id)}">
            <td><strong>${esc(u.name)}</strong>${u.notes ? `<div class="muted small">${esc(u.notes.split('\n')[0])}</div>` : ''}</td>
            <td>${esc(how(u))}</td>
            <td>${badgeList((u.records || []).map((r) => `${r.name} ${r.type}`), { max: 3 })}</td>
            <td class="nowrap small">${u.last_update ? `${timeHtml(u.last_update, relTime(u.last_update))} <span class="mono">${esc([u.last_ipv4, u.last_ipv6].filter(Boolean).join(', '))}</span>` : '<span class="muted">never</span>'}${u.last_error ? ` <span class="badge badge-danger" title="${esc(u.last_error)}">Failed</span>` : ''}</td>
            <td>${u.enabled ? '<span class="badge badge-accent">Enabled</span>' : '<span class="badge badge-muted">Disabled</span>'}</td>
            <td class="nowrap row-actions"><button type="button" class="btn btn-secondary btn-sm ddu-run">Update now</button><button type="button" class="btn btn-secondary btn-sm ddu-edit">Edit</button>
              ${menuHtml(`ddu-menu-${i}`, [{ cls: 'ddu-toggle', label: u.enabled ? 'Disable' : 'Enable' }, { cls: 'ddu-del', label: 'Delete', danger: true }])}</td>
          </tr>`).join('')}</tbody></table></div>` : emptyHtml('No DDNS updaters yet: add one to keep DNS records pointing at your public IP.', addU('ddu-add2'))}
      </div>
      ${foldCardHtml({ id: 'dd-history-card', title: 'Recent IP Changes', body: (d.history || []).length ? `<div class="table-wrap"><table data-nofilter>
          <thead><tr><th>Time</th><th>IP Version</th><th>Old</th><th>New</th><th>Source</th></tr></thead>
          <tbody>${d.history.map((h) => `<tr><td class="nowrap small">${timeHtml(h.time, formatTime(h.time))}</td><td>IPv${h.family}</td><td class="mono">${esc(h.old || '–')}</td><td class="mono">${esc(h.new)}</td><td>${esc(h.source)}</td></tr>`).join('')}</tbody></table></div>` : emptyHtml('No IP seen yet.') })}`;
    bindMenus(main);
    bindDurInputs(main);
    const reload = () => renderDDNS();
    const form = main.querySelector('#dd-form');
    trackDirty(form);
    form.onsubmit = async (e) => {
      e.preventDefault();
      let body;
      try {
        body = { interval_seconds: readDur(main, 'dd-interval'), drift_hours: Number(main.querySelector('#dd-drift').value),
          history_days: Number(main.querySelector('#dd-hist').value), cross_check: main.querySelector('#dd-cross').checked };
      } catch (err) { Toast.show(err.message, 'error'); return; }
      try { await API.put('/api/ddns/settings', body); Toast.show('Dynamic DNS settings saved', 'success'); delete form.dataset.dirty; reload(); } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    const runMsg = (list) => {
      const bad = (list || []).filter((r) => r.error);
      if (bad.length) Toast.show(`${bad[0].name}: ${bad[0].error}`, 'error', 8000);
      else Toast.show(list && list.length ? `Updated ${list.length} updater${list.length === 1 ? '' : 's'}` : 'Nothing to update', 'success');
    };
    main.querySelector('#dd-check').onclick = async () => {
      try {
        const r = await API.post('/api/ddns/check', {});
        if ((r.errors || []).length) Toast.show(r.errors.join('\n'), 'warning', 8000);
        else Toast.show(`Public IP: ${[r.ipv4, r.ipv6].filter(Boolean).join(', ') || 'none'}`, 'success');
      } catch (err) { Toast.show(err.message, 'error'); }
      reload();
    };
    main.querySelector('#dd-update-all').onclick = async () => { try { runMsg((await API.post('/api/ddns/update', {})).results); } catch (err) { Toast.show(err.message, 'error'); } reload(); };
    main.querySelectorAll('.ddl-add').forEach((b) => { b.onclick = () => openDDNSLookup(null, reload); });
    main.querySelectorAll('.ddu-add').forEach((b) => { b.onclick = () => openDDNSUpdater(ctx, null, reload); });
    const order = lookups.map((l) => l.id);
    const move = async (id, by) => {
      const i = order.indexOf(id);
      const j = i + by;
      if (j < 0 || j >= order.length) return;
      [order[i], order[j]] = [order[j], order[i]];
      try { await API.post('/api/ddns/lookups/order', { ids: order }); Toast.show('Lookup order saved', 'success'); } catch (err) { Toast.show(err.message, 'error'); }
      reload();
    };
    main.querySelectorAll('.dd-lookups tbody tr').forEach((tr) => {
      const l = lById[tr.dataset.id];
      const on = (sel, fn) => { const el = tr.querySelector(sel); if (el) el.onclick = fn; };
      on('.ddl-edit', () => openDDNSLookup(l, reload));
      on('.ddl-test', async () => {
        try { const r = await API.post('/api/ddns/lookups/test', l); Toast.show(r.error ? `${l.name}: ${r.error}` : `${l.name}: ${r.ip}`, r.error ? 'warning' : 'success', 7000); } catch (err) { Toast.show(err.message, 'error', 7000); }
      });
      on('.ddl-up', () => move(l.id, -1));
      on('.ddl-down', () => move(l.id, 1));
      on('.ddl-toggle', async () => {
        try { await API.put(`/api/ddns/lookups/${encodeURIComponent(l.id)}`, { ...l, enabled: !l.enabled }); Toast.show(`Lookup "${l.name}" ${l.enabled ? 'disabled' : 'enabled'}`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
      });
      on('.ddl-del', async () => {
        if (!await confirmAction('Delete this IP lookup?', { target: l.name })) return;
        try { await API.del(`/api/ddns/lookups/${encodeURIComponent(l.id)}`); Toast.show(`Lookup "${l.name}" deleted`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
      });
    });
    main.querySelectorAll('.dd-updaters tbody tr').forEach((tr) => {
      const u = uById[tr.dataset.id];
      const on = (sel, fn) => { const el = tr.querySelector(sel); if (el) el.onclick = fn; };
      on('.ddu-edit', () => openDDNSUpdater(ctx, u, reload));
      on('.ddu-run', async () => { try { runMsg((await API.post('/api/ddns/update', { id: u.id })).results); } catch (err) { Toast.show(err.message, 'error'); } reload(); });
      on('.ddu-toggle', async () => {
        try { await API.put(`/api/ddns/updaters/${encodeURIComponent(u.id)}`, { ...u, enabled: !u.enabled }); Toast.show(`Updater "${u.name}" ${u.enabled ? 'disabled' : 'enabled'}`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
      });
      on('.ddu-del', async () => {
        if (!await confirmAction('Delete this DDNS updater? Its records stay at the DNS host.', { target: u.name })) return;
        try { await API.del(`/api/ddns/updaters/${encodeURIComponent(u.id)}`); Toast.show(`Updater "${u.name}" deleted`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
      });
    });
  }

  // ========== Notifications (Monitoring & Alerts tab) ==========
  const NOTIFY_LABELS = {
    backend_down: 'A backend goes down', backend_up: 'A backend comes back up',
    auth_down: 'A sign-in (forward auth) server goes down', auth_up: 'A sign-in server comes back up',
    cert_expiry: 'A certificate is close to expiry and not renewed', new_ban: 'New fail2ban bans (sent as a digest)',
    caddy_crash: 'Caddy crashes or stops restarting', apply_failed: 'Applying the configuration fails', caddyfile_changed: 'The Caddyfile was changed outside CMDdy', tunnel: 'The SSH tunnel drops, reconnects or is refused',
    error_spike: 'A host suddenly returns many server errors (5xx)', maintenance: 'A host goes into or out of maintenance',
    update_available: 'A new CMDdy release is available (Settings > Updates)',
    local_dns: 'A Local DNS server sync fails (CMDdy Settings > Local DNS)',
    ip_changed: 'The public IP changes (CMDdy Settings > Dynamic DNS)', ddns_failed: 'A DDNS update fails',
    system_cpu: 'CPU use on the server stays high', system_memory: 'Memory use on the server stays high', system_disk: 'A disk on the server is nearly full',
  };
  const NOTIFY_SHORT = {
    backend_down: 'Backend Down', backend_up: 'Backend Up', auth_down: 'Sign-In Down', auth_up: 'Sign-In Up', cert_expiry: 'Certificate Expiry',
    new_ban: 'New Bans', caddy_crash: 'Caddy Crash', apply_failed: 'Apply Failed', caddyfile_changed: 'Caddyfile Changed', tunnel: 'SSH Tunnel',
    error_spike: '5xx Spike', maintenance: 'Maintenance', update_available: 'Update Available', local_dns: 'Local DNS', ip_changed: 'IP Changed', ddns_failed: 'DDNS Failed',
    system_cpu: 'High CPU', system_memory: 'High Memory', system_disk: 'Storage Nearly Full', test: 'Test',
  };
  const NOTIFY_COLOURS = { '': 'None', accent: 'Accent', info: 'Info', warning: 'Warning', danger: 'Danger', pending: 'Pending', muted: 'Muted' };
  const URL_OPTS = esc(JSON.stringify({ isURL: { require_tld: false, require_protocol: true, protocols: ['http', 'https'] } }));
  const ncDot = (c) => (c ? `<span class="nc-dot nc-${esc(c)}" aria-hidden="true"></span>` : '');

  // One provider setting (fields come from GET /api/notify, see internal/notify/providers.go).
  function notifyFieldHtml(f, value) {
    const id = `ncf-${f.key}`;
    const common = `id="${id}" data-key="${esc(f.key)}" ${f.required ? 'required' : ''} ${f.placeholder ? `placeholder="${esc(f.placeholder)}"` : ''}`;
    const dv = f.v ? `data-v="${esc(f.v)}" ${f.v === 'isURL' ? `data-v-opts="${URL_OPTS}"` : ''}` : '';
    let ctl;
    if (f.type === 'select') ctl = `<select ${common}>${(f.options || []).map(([k, l]) => opt(k, l, value)).join('')}</select>`;
    else if (f.type === 'textarea') ctl = `<textarea ${common} rows="3" class="mono small" spellcheck="false">${esc(value)}</textarea>`;
    else if (f.type === 'password') ctl = `<input type="password" ${common} value="${esc(value)}" autocomplete="new-password">`;
    else if (f.type === 'number') ctl = `<input type="number" ${common} value="${esc(value)}" min="1" max="65535" step="1">`;
    else ctl = `<input type="${['url', 'email', 'tel'].includes(f.type) ? f.type : 'text'}" ${common} ${dv} value="${esc(value)}" autocomplete="off" spellcheck="false"${['url', 'email', 'tel'].includes(f.type) || /id|key|token|host/i.test(f.key) ? ' class="mono"' : ''}>`;
    return `<div class="form-group${f.type === 'textarea' ? ' nc-wide' : ''}"><label for="${id}">${esc(f.label)}${infoHtml(f.info)}</label>${ctl}</div>`;
  }

  // "When to Notify" for one channel, or (bulk) with "No Change" for every setting.
  function notifyWhenHtml(w, bulk) {
    const kinds = Object.keys(NOTIFY_LABELS);
    const val = (x) => (bulk ? '' : x);
    const ph = bulk ? 'placeholder="No change"' : 'required';
    const events = bulk
      ? `<div class="nc-bulk-grid">${kinds.map((k) => `<div class="form-group"><label for="nw-ev-${k}">${esc(NOTIFY_SHORT[k])}${infoHtml(NOTIFY_LABELS[k])}</label>
          <select id="nw-ev-${k}" class="nw-ev" data-kind="${k}">${opt('', 'No Change', '')}${opt('1', 'Enabled', '')}${opt('0', 'Disabled', '')}</select></div>`).join('')}</div>`
      : `<div class="check-grid">${kinds.map((k) => `<label class="toggle-label"><input type="checkbox" class="nw-ev" value="${k}" ${checked((w.events || []).includes(k))}> ${esc(NOTIFY_LABELS[k])}</label>`).join('')}</div>`;
    return sectionHtml({ title: 'Events', info: bulk ? 'No Change keeps each channel\'s own setting.' : 'This channel is sent the events ticked here.', body: events })
      + sectionHtml({ title: 'Thresholds', body: `<div class="form-row">
          <div class="form-group"><label for="nw-certdays">Certificate Expiry Warning (Days)${infoHtml('Warn this many days before a certificate that is not renewed expires. Certificates are checked twice a day.')}</label><input type="number" id="nw-certdays" min="1" max="365" step="1" value="${esc(val(w.cert_days))}" ${ph}></div>
          <div class="form-group"><label for="nw-repeat">Repeat Window${infoHtml('Repeats of the same event (same host or certificate) are held back this long. "Back up" messages always follow a "down" message.')}</label>${durField('nw-repeat', bulk ? null : w.repeat_seconds, { zero: 'send every time', max: 86400 * 7, placeholder: bulk ? 'No change' : '15m' })}</div>
          <div class="form-group"><label for="nw-digest">Collect New Bans For${infoHtml('New bans are collected and sent as one message.')}</label>${durField('nw-digest', bulk ? null : w.ban_digest_seconds, { min: 10, max: 86400, placeholder: bulk ? 'No change' : '5m' })}</div>
        </div>
        <div class="form-row">
          <div class="form-group"><label for="nw-spike-n">5xx Spike Threshold${infoHtml('At least this many 5xx responses from a host in 5 minutes. Checked every minute.')}</label><input type="number" id="nw-spike-n" min="1" max="100000" step="1" value="${esc(val(w.spike_errors))}" ${ph}></div>
          <div class="form-group"><label for="nw-spike-pct">5xx Spike Share (%)${infoHtml('...and at least this share of the host\'s requests.')}</label><input type="number" id="nw-spike-pct" min="1" max="100" step="1" value="${esc(val(w.spike_percent))}" ${ph}></div>
        </div>
        <div class="form-row">
          <div class="form-group"><label for="nw-cpu">High CPU (%)${infoHtml('CPU use of the server, all cores together, checked every minute. A message is sent once it stays at or above this for the time below, and again when it is back to normal.')}</label><input type="number" id="nw-cpu" min="1" max="100" step="1" value="${esc(val(w.cpu_percent))}" ${ph}></div>
          <div class="form-group"><label for="nw-mem">High Memory (%)${infoHtml('Memory in use on the server, checked every minute, with the same lasting time as CPU.')}</label><input type="number" id="nw-mem" min="1" max="100" step="1" value="${esc(val(w.mem_percent))}" ${ph}></div>
          <div class="form-group"><label for="nw-sustain">High Use Lasting${infoHtml('How long CPU or memory use must stay high before a message is sent.')}</label>${durField('nw-sustain', bulk ? null : w.sustain_seconds, { min: 60, max: 86400, placeholder: bulk ? 'No change' : '5m' })}</div>
          <div class="form-group"><label for="nw-disk">Storage Nearly Full (%)${infoHtml('Warn when a disk of the server (the data folder\'s included) is this full.')}</label><input type="number" id="nw-disk" min="1" max="100" step="1" value="${esc(val(w.disk_percent))}" ${ph}></div>
        </div>` });
  }

  // Reads notifyWhenHtml; bulk returns only the settings that change.
  function readNotifyWhen(root, bulk) {
    const num = (id) => { const v = root.querySelector(`#${id}`).value.trim(); return v === '' ? null : Number(v); };
    if (!bulk) {
      return { events: [...root.querySelectorAll('.nw-ev:checked')].map((x) => x.value), cert_days: num('nw-certdays'),
        repeat_seconds: readDur(root, 'nw-repeat'), ban_digest_seconds: readDur(root, 'nw-digest', { blank: 300 }),
        spike_errors: num('nw-spike-n'), spike_percent: num('nw-spike-pct'), cpu_percent: num('nw-cpu'), mem_percent: num('nw-mem'),
        disk_percent: num('nw-disk'), sustain_seconds: readDur(root, 'nw-sustain', { blank: 300 }) };
    }
    const out = { events: {} };
    root.querySelectorAll('.nw-ev').forEach((s) => { if (s.value !== '') out.events[s.dataset.kind] = s.value === '1'; });
    const set = (k, v) => { if (v !== null && v !== -1) out[k] = v; };
    set('cert_days', num('nw-certdays'));
    set('spike_errors', num('nw-spike-n'));
    set('spike_percent', num('nw-spike-pct'));
    set('cpu_percent', num('nw-cpu'));
    set('mem_percent', num('nw-mem'));
    set('disk_percent', num('nw-disk'));
    set('sustain_seconds', readDur(root, 'nw-sustain', { blank: -1 }));
    set('repeat_seconds', readDur(root, 'nw-repeat', { blank: -1 }));
    set('ban_digest_seconds', readDur(root, 'nw-digest', { blank: -1 }));
    return out;
  }

  // Sent notifications, paged; channelId '' = every channel.
  async function loadNotifyHistory(box, channelId, page = 0) {
    let d;
    try { d = await API.get(`/api/notify/history?page=${page + 1}${channelId ? `&channel=${encodeURIComponent(channelId)}` : ''}`); } catch (e) { box.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
    const pid = `nh-pager-${channelId ? 'one' : 'all'}`;
    box.innerHTML = d.items.length ? `<div class="table-wrap"><table data-nofilter><thead><tr><th>Time</th>${channelId ? '' : '<th>Channel</th>'}<th>Event</th><th>Title</th><th>Result</th></tr></thead>
      <tbody>${d.items.map((r) => `<tr><td class="nowrap small">${timeHtml(r.time, formatTime(r.time))}</td>${channelId ? '' : `<td>${esc(r.channel)}</td>`}
        <td><span class="badge badge-muted">${esc(NOTIFY_SHORT[r.kind] || r.kind)}</span></td><td title="${esc(r.message)}">${esc(r.title)}</td>
        <td>${r.error ? `<span class="form-error small">${esc(r.error)}</span>` : '<span class="badge badge-accent">Sent</span>'}</td></tr>`).join('')}</tbody></table></div>
      ${pagerHtml(pid, d.page - 1, d.pages, d.total)}` : emptyHtml('Nothing sent yet.');
    bindPager(box, pid, (n) => loadNotifyHistory(box, channelId, n));
  }

  // Add or edit a channel: Connection, When to Notify, Notes & Colour and History tabs.
  function openNotifyChannel(ctx, ch, done) {
    const isNew = !ch;
    const c = ch ? JSON.parse(JSON.stringify(ch)) : { id: '', name: '', provider: '', enabled: true, config: {}, notes: '', colour: '', when: JSON.parse(JSON.stringify(ctx.defaults)) };
    const byKey = Object.fromEntries(ctx.providers.map((p) => [p.key, p]));
    const groups = [...new Set(ctx.providers.map((p) => p.group))];
    const tabs = [['conn', 'Connection'], ['when', 'When to Notify'], ['notes', 'Notes & Colour']].concat(isNew ? [] : [['hist', 'History']]);
    const ov = openOverlay(isNew ? 'Add Provider' : `Edit Channel: ${esc(c.name)}`, `<form id="nc-form">
      <div class="tabs" id="nc-tabs">${tabs.map(([k, l], i) => `<button type="button" class="tab-btn${i ? '' : ' active'}" data-tab="${k}">${l}</button>`).join('')}</div>
      <div class="tab-pane active" data-pane="conn">
        <div class="form-row">
          <div class="form-group"><label for="nc-provider">Provider${infoHtml('Every service supported by the notify library, or a raw HTTP request for any other API.')}</label>
            <select id="nc-provider" data-search required><option value="">Pick a provider...</option>${groups.map((g) => `<optgroup label="${esc(g)}">${ctx.providers.filter((p) => p.group === g).map((p) => opt(p.key, p.label, c.provider)).join('')}</optgroup>`).join('')}</select></div>
          <div class="form-group"><label for="nc-name">Name</label><input type="text" id="nc-name" value="${esc(c.name)}" maxlength="100" placeholder="e.g. On-call phone"></div>
        </div>
        <label class="toggle-label"><input type="checkbox" id="nc-enabled" ${checked(c.enabled)}> Enabled</label>
        <div id="nc-fields"></div>
      </div>
      <div class="tab-pane" data-pane="when">${notifyWhenHtml(c.when, false)}</div>
      <div class="tab-pane" data-pane="notes">
        ${sectionHtml({ title: 'Colour', body: `<div class="form-group"><label for="nc-colour">Colour${infoHtml('Tags the channel in the channel list.')}</label>
          <select id="nc-colour">${Object.entries(NOTIFY_COLOURS).map(([k, l]) => opt(k, l, c.colour)).join('')}</select> <span id="nc-colour-dot">${ncDot(c.colour)}</span></div>` })}
        ${sectionHtml({ title: 'Notes', body: `<div class="form-group"><label for="nc-notes">Notes${infoHtml('Free text for you and other admins, e.g. who receives this channel.')}</label><textarea id="nc-notes" rows="6" maxlength="4000">${esc(c.notes || '')}</textarea></div>` })}
      </div>
      ${isNew ? '' : `<div class="tab-pane" data-pane="hist"><div id="nc-hist">${skeletonHtml('table', 4)}</div></div>`}
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="nc-test" data-footer-left>Send test</button>
        <button type="button" class="btn btn-secondary" id="nc-cancel">Cancel</button>${ctx.editable ? `<button type="submit" class="btn btn-primary">${isNew ? 'Add channel' : 'Save channel'}</button>` : ''}</div>
    </form>`, { large: true });
    const form = ov.$('#nc-form');
    let histLoaded = false;
    const showTab = (k) => {
      ov.$$('#nc-tabs .tab-btn').forEach((x) => x.classList.toggle('active', x.dataset.tab === k));
      ov.$$('#nc-form > .tab-pane').forEach((p) => p.classList.toggle('active', p.dataset.pane === k));
      if (k === 'hist' && !histLoaded) { histLoaded = true; loadNotifyHistory(ov.$('#nc-hist'), c.id); }
    };
    ov.$$('#nc-tabs .tab-btn').forEach((b) => { b.onclick = () => showTab(b.dataset.tab); });
    // A wrong field on a hidden tab: show that tab so the browser can point at it.
    form.addEventListener('invalid', (e) => { const p = e.target.closest('.tab-pane'); if (p && !p.classList.contains('active')) showTab(p.dataset.pane); }, true);
    // Values typed for one provider are kept while another is picked.
    const drafts = { [c.provider]: { ...c.config } };
    let shown = '';
    const renderFields = () => {
      if (shown) { drafts[shown] = {}; ov.$$('#nc-fields [data-key]').forEach((el) => { drafts[shown][el.dataset.key] = el.value; }); }
      const p = byKey[ov.$('#nc-provider').value];
      shown = p ? p.key : '';
      const box = ov.$('#nc-fields');
      if (!p) { box.innerHTML = `<p class="muted">Pick a provider to see its settings.</p>`; return; }
      const cfg = drafts[p.key] || {};
      box.innerHTML = sectionHtml({ title: 'Connection', info: p.info, body: `<div class="nc-fields-grid">${p.fields.map((f) => notifyFieldHtml(f, cfg[f.key] ?? f.default ?? '')).join('')}</div>` });
      ov.$('#nc-name').placeholder = p.label;
    };
    ov.$('#nc-provider').addEventListener('change', renderFields);
    renderFields();
    bindDurInputs(ov.el);
    ov.$('#nc-colour').onchange = (e) => { ov.$('#nc-colour-dot').innerHTML = ncDot(e.target.value); };
    ov.$('#nc-cancel').onclick = () => ov.close();
    const read = () => {
      const config = {};
      ov.$$('#nc-fields [data-key]').forEach((el) => { config[el.dataset.key] = el.value; });
      return { id: c.id, name: ov.$('#nc-name').value.trim(), provider: ov.$('#nc-provider').value, enabled: ov.$('#nc-enabled').checked,
        config, notes: ov.$('#nc-notes').value, colour: ov.$('#nc-colour').value, when: readNotifyWhen(ov.el, false) };
    };
    ov.$('#nc-test').onclick = async () => {
      let body;
      try { body = read(); } catch (err) { Toast.show(err.message, 'error'); return; }
      if (!body.provider) { showTab('conn'); Toast.show('Pick a provider first', 'warning'); return; }
      try {
        await API.post('/api/notify/test', body);
        Toast.show('Test message sent', 'success');
        if (histLoaded) loadNotifyHistory(ov.$('#nc-hist'), c.id);
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
    form.onsubmit = async (e) => {
      e.preventDefault();
      let body;
      try { body = read(); } catch (err) { showTab('when'); Toast.show(err.message, 'error'); return; }
      try {
        const saved = isNew ? await API.post('/api/notify/channels', body) : await API.put(`/api/notify/channels/${encodeURIComponent(c.id)}`, body);
        Toast.show(`Channel "${saved.name}" saved`, 'success');
        ov.close();
        done();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }

  // Bulk "When to Notify": only the settings changed here are applied to the channels.
  function openNotifyBulkWhen(ids, names, done) {
    const n = ids.length;
    const ov = openOverlay(`When to Notify for ${n} Channel${n === 1 ? '' : 's'}`, `<form id="nw-bulk-form">
      <p class="muted">Applies to ${badgeList(names, { max: 4 })}. Settings left at No Change, or blank, keep each channel's own value.</p>
      ${notifyWhenHtml({}, true)}
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="nw-cancel">Cancel</button><button type="submit" class="btn btn-primary">Apply to ${n} channel${n === 1 ? '' : 's'}</button></div>
    </form>`, { large: true });
    bindDurInputs(ov.el);
    ov.$('#nw-cancel').onclick = () => ov.close();
    ov.$('#nw-bulk-form').onsubmit = async (e) => {
      e.preventDefault();
      let patch;
      try { patch = readNotifyWhen(ov.el, true); } catch (err) { Toast.show(err.message, 'error'); return; }
      try {
        const r = await API.post('/api/notify/channels/when', { ids, ...patch });
        Toast.show(`When to Notify updated on ${r.updated} channel${r.updated === 1 ? '' : 's'}`, 'success');
        ov.close();
        done();
      } catch (err) { Toast.show(err.message, 'error', 7000); }
    };
  }

  async function loadNotifyPane(editable) {
    const pane = document.getElementById('notify-pane');
    if (!pane || pane.dataset.loaded) return;
    pane.dataset.loaded = '1';
    pane.innerHTML = `<div class="card">${skeletonHtml('table', 4)}</div>`;
    const render = async () => {
      let data;
      try { data = await API.get('/api/notify'); } catch (e) { pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; delete pane.dataset.loaded; return; }
      const ctx = { providers: data.providers || [], defaults: data.defaults, editable };
      const byKey = Object.fromEntries(ctx.providers.map((p) => [p.key, p]));
      const list = data.channels || [];
      const byId = Object.fromEntries(list.map((c) => [c.id, c]));
      const addBtn = (id) => (editable ? `<button type="button" class="btn btn-primary btn-sm nc-add" id="${id}">+ Add Provider</button>` : '');
      pane.innerHTML = `
        <div class="card" id="nc-card">
          <div class="card-header"><div><h3>Channels</h3><p class="muted">Each channel sends through one provider, with its own When to Notify settings.</p></div>${addBtn('nc-add')}</div>
          ${editable && list.length ? `<div class="bulk-bar" id="nc-bulk-bar">
            <label class="toggle-label"><input type="checkbox" id="nc-bulk-all"> <span id="nc-bulk-count">Select channels for bulk actions</span></label>
            <span class="bulk-actions hidden" id="nc-bulk-actions">
              <div class="menu-wrap bulk-menu"><button type="button" class="btn btn-primary btn-sm menu-btn" aria-haspopup="true" aria-expanded="false" aria-controls="nc-bulk-menu">Bulk Actions &#9662;</button>
                <div class="menu-pop hidden" role="menu" id="nc-bulk-menu">
                  <button type="button" role="menuitem" class="menu-item" data-nbulk="when">Edit When to Notify</button>
                  <button type="button" role="menuitem" class="menu-item" data-nbulk="enable">Enable</button>
                  <button type="button" role="menuitem" class="menu-item" data-nbulk="disable">Disable</button>
                  <div class="menu-sep" role="separator"></div>
                  <button type="button" role="menuitem" class="menu-item menu-danger" data-nbulk="delete">Delete</button>
                </div></div>
              <button type="button" class="btn btn-ghost btn-sm" id="nc-bulk-clear">Clear selection</button>
            </span>
          </div>` : ''}
          ${list.length ? `<div class="table-wrap"><table class="nc-table">
            <thead><tr>${editable ? '<th class="col-sel"></th>' : ''}<th>Name</th><th>Provider</th><th>Events</th><th>Status</th><th>Last Sent</th><th></th></tr></thead>
            <tbody>${list.map((c, i) => `<tr data-id="${esc(c.id)}">
              ${editable ? `<td class="col-sel"><input type="checkbox" class="nc-sel" data-id="${esc(c.id)}" aria-label="Select ${esc(c.name)}"></td>` : ''}
              <td>${ncDot(c.colour)}<strong>${esc(c.name)}</strong>${c.notes ? `<div class="muted small">${esc(c.notes.split('\n')[0])}</div>` : ''}</td>
              <td>${esc(byKey[c.provider] ? byKey[c.provider].label : c.provider)}</td>
              <td>${badgeList((c.when.events || []).map((k) => NOTIFY_SHORT[k] || k), { max: 3, empty: '<span class="muted small">none</span>' })}</td>
              <td>${c.enabled ? '<span class="badge badge-accent">Enabled</span>' : '<span class="badge badge-muted">Disabled</span>'}</td>
              <td class="nowrap small">${c.last_sent ? `${timeHtml(c.last_sent, formatTime(c.last_sent))}${c.last_error ? ` <span class="badge badge-danger" title="${esc(c.last_error)}">Failed</span>` : ''}` : '<span class="muted">never</span>'}</td>
              <td class="nowrap row-actions"><button type="button" class="btn btn-secondary btn-sm nc-edit">${editable ? 'Edit' : 'View'}</button>${editable ? `<button type="button" class="btn btn-secondary btn-sm nc-test">Send test</button>
                ${menuHtml(`nc-menu-${i}`, [{ cls: 'nc-toggle', label: c.enabled ? 'Disable' : 'Enable' }, { cls: 'nc-hist', label: 'History' }, { cls: 'nc-del', label: 'Delete', danger: true }])}` : ''}</td>
            </tr>`).join('')}</tbody></table></div>` : emptyHtml('No channels yet: add a provider to receive notifications.', addBtn('nc-add2'))}
        </div>
        <div class="card" id="nh-card">
          <div class="card-header"><div><h3>Notification History</h3><p class="muted">Every message sent, kept for the time set here.</p></div></div>
          ${sectionHtml({ title: 'Retention', body: `<div class="form-row"><div class="form-group"><label for="nh-days">Keep History (Days)${infoHtml('Sent notifications older than this are deleted once a day.')}</label>
            <input type="number" id="nh-days" min="1" max="3650" step="1" required value="${esc(data.history_days)}" ${editable ? '' : 'disabled'}></div></div>
            ${editable ? '<div class="form-actions"><button type="button" class="btn btn-primary" id="nh-save">Save retention</button></div>' : ''}` })}
        </div>
        ${foldCardHtml({ id: 'nt-recent-card', title: 'Recently Sent', body: `<div id="nh-all">${skeletonHtml('table', 4)}</div>` })}`;
      bindMenus(pane);
      const reload = () => render();
      const putChannel = (c, patch) => API.put(`/api/notify/channels/${encodeURIComponent(c.id)}`, { ...c, ...patch });
      pane.querySelectorAll('.nc-add').forEach((b) => { b.onclick = () => openNotifyChannel(ctx, null, reload); });
      pane.querySelectorAll('.nc-table tbody tr').forEach((tr) => {
        const c = byId[tr.dataset.id];
        const on = (sel, fn) => { const el = tr.querySelector(sel); if (el) el.onclick = fn; };
        on('.nc-edit', () => openNotifyChannel(ctx, c, reload));
        on('.nc-hist', () => { openNotifyChannel(ctx, c, reload); document.querySelector('#nc-tabs [data-tab="hist"]').click(); });
        on('.nc-test', async () => {
          try { await API.post('/api/notify/test', c); Toast.show(`Test message sent to "${c.name}"`, 'success'); } catch (err) { Toast.show(err.message, 'error', 7000); }
          reload();
        });
        on('.nc-toggle', async () => {
          try { await putChannel(c, { enabled: !c.enabled }); Toast.show(`Channel "${c.name}" ${c.enabled ? 'disabled' : 'enabled'}`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
        });
        on('.nc-del', async () => {
          if (!await confirmAction('Delete this notification channel and its history?', { target: c.name })) return;
          try { await API.del(`/api/notify/channels/${encodeURIComponent(c.id)}`); Toast.show(`Channel "${c.name}" deleted`, 'success'); reload(); } catch (err) { Toast.show(err.message, 'error'); }
        });
      });
      // Bulk selection.
      const sels = () => [...pane.querySelectorAll('.nc-sel:checked')].map((x) => byId[x.dataset.id]);
      const syncBulk = () => {
        const n = sels().length;
        const cnt = pane.querySelector('#nc-bulk-count');
        if (!cnt) return;
        cnt.textContent = n ? `${n} selected` : 'Select channels for bulk actions';
        pane.querySelector('#nc-bulk-actions').classList.toggle('hidden', n === 0);
        const all = pane.querySelector('#nc-bulk-all');
        const total = pane.querySelectorAll('.nc-sel').length;
        all.checked = n > 0 && n === total;
        all.indeterminate = n > 0 && n < total;
      };
      pane.querySelectorAll('.nc-sel').forEach((x) => { x.onchange = syncBulk; });
      const bulkAll = pane.querySelector('#nc-bulk-all');
      if (bulkAll) bulkAll.onchange = () => { pane.querySelectorAll('.nc-sel').forEach((x) => { x.checked = bulkAll.checked; }); syncBulk(); };
      const clear = pane.querySelector('#nc-bulk-clear');
      if (clear) clear.onclick = () => { pane.querySelectorAll('.nc-sel').forEach((x) => { x.checked = false; }); syncBulk(); };
      pane.querySelectorAll('[data-nbulk]').forEach((b) => {
        b.onclick = async () => {
          const chosen = sels();
          if (!chosen.length) return;
          const act = b.dataset.nbulk;
          if (act === 'when') { openNotifyBulkWhen(chosen.map((c) => c.id), chosen.map((c) => c.name), reload); return; }
          if (act === 'delete' && !await confirmAction(`Delete ${chosen.length} notification channel${chosen.length === 1 ? '' : 's'} and their history?`, { target: chosen.map((c) => c.name).join(', ') })) return;
          let ok = 0;
          for (const c of chosen) {
            try {
              if (act === 'delete') await API.del(`/api/notify/channels/${encodeURIComponent(c.id)}`);
              else await putChannel(c, { enabled: act === 'enable' });
              ok++;
            } catch (err) { Toast.show(`${c.name}: ${err.message}`, 'error', 7000); }
          }
          if (ok) Toast.show(`${ok} channel${ok === 1 ? '' : 's'} ${act === 'delete' ? 'deleted' : `${act}d`}`, 'success');
          reload();
        };
      });
      const save = pane.querySelector('#nh-save');
      if (save) save.onclick = async () => {
        const el = pane.querySelector('#nh-days');
        if (!el.reportValidity()) return;
        try { const r = await API.put('/api/notify/retention', { days: Number(el.value) }); Toast.show(`Notification history kept for ${r.days} days`, 'success'); } catch (err) { Toast.show(err.message, 'error'); }
      };
      const recent = pane.querySelector('#nt-recent-card');
      const loadRecent = () => { if (recent.open && !recent.dataset.ld) { recent.dataset.ld = '1'; loadNotifyHistory(pane.querySelector('#nh-all'), ''); } };
      recent.addEventListener('toggle', loadRecent);
      loadRecent();
    };
    await render();
  }

  // ========== Config history & backup (Global Settings tab) ==========
  // Reset to a fresh install: confirmed with the admin's two-factor code, or their
  // password when they have no two-factor sign-in.
  async function openResetDialog() {
    let tfa = false;
    try { tfa = Boolean((await API.get('/api/me/2fa')).enabled); } catch { /* fall back to the password */ }
    const ov = openOverlay('Reset CMDdy to a fresh install', `
      <p><strong>Everything in the data directory is deleted</strong>: all hosts, routes, users, settings, statistics, configuration history, certificates, Caddy builds and logs. CMDdy then restarts as a new installation with the setup guide. config.yaml (and the superuser sign-in in it) is kept.</p>
      <p class="form-error">This can't be undone. Download a full backup first if you may need anything back.</p>
      <div class="form-group"><label for="rs-secret">${tfa ? 'Code from your authenticator app' : 'Your password'}</label>
        <input id="rs-secret" type="${tfa ? 'text' : 'password'}" ${tfa ? 'inputmode="numeric" autocomplete="one-time-code" maxlength="12"' : 'autocomplete="current-password"'}></div>
      <div id="rs-err" class="small" role="alert"></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="rs-cancel">Cancel</button><button type="button" class="btn btn-danger" id="rs-go" disabled>Delete everything and reset</button></div>`, {});
    const input = ov.$('#rs-secret');
    const go = ov.$('#rs-go');
    input.oninput = () => { go.disabled = !input.value.trim(); };
    input.focus();
    ov.$('#rs-cancel').onclick = ov.close;
    const submit = async () => {
      if (go.disabled) return;
      go.disabled = true;
      ov.$('#rs-err').innerHTML = '';
      try {
        await API.post('/api/system/reset', tfa ? { code: input.value.trim() } : { password: input.value });
      } catch (e) { ov.$('#rs-err').innerHTML = `<span class="form-error">${esc(e.message)}</span>`; go.disabled = false; return; }
      ov.close();
      Toast.show('CMDdy is resetting and will restart as a new installation...', 'success', 15000);
      // Wait for the restart, then load the sign-in page of the new installation.
      const started = Date.now();
      const wait = async () => {
        try { const r = await fetch('/api/sso/providers', { cache: 'no-store' }); if (r.ok && Date.now() - started > 3000) { window.location.href = '/'; return; } } catch { /* restarting */ }
        if (Date.now() - started < 120000) setTimeout(wait, 1500); else window.location.href = '/';
      };
      setTimeout(wait, 2000);
    };
    go.onclick = submit;
    input.onkeydown = (e) => { if (e.key === 'Enter') submit(); };
  }

  let historyPage = 1;
  async function loadHistoryPane(editable, page) {
    const pane = document.getElementById('history-pane');
    if (!pane) return;
    if (page) historyPage = page;
    let data;
    try { data = await API.get(`/api/snapshots?page=${historyPage}&per_page=20`); } catch (e) { pane.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`; return; }
    historyPage = data.page || 1;
    const list = data.snapshots || [];
    const first = (historyPage - 1) * (data.per_page || 20);
    pane.innerHTML = `
      <div class="card">
        <div class="card-header"><div><h3>Configuration History</h3>
          <p class="muted">Every successful Apply saves the Caddyfile and all host, route, auth and global settings. The newest ${esc(data.keep)} are kept; pinned snapshots don't count toward that and are never removed automatically. Restoring brings the settings back as unapplied changes, so you can review them before applying. The current state is saved first, so a restore can be undone too.</p></div>
          ${editable ? '<button type="button" id="hist-snap" class="btn btn-secondary btn-sm">Save snapshot now</button>' : ''}</div>
        ${isAdmin() ? `<div class="form-row hist-keep-row"><div class="form-group"><label for="hist-keep">Snapshots to Keep</label>
          <div class="copy-row"><input type="number" id="hist-keep" min="1" max="1000" value="${esc(data.keep)}"><button type="button" class="btn btn-secondary btn-sm" id="hist-keep-save">Save</button></div>
          <div class="muted small">${esc(data.total)} saved, ${esc(data.pinned || 0)} pinned. Older unpinned snapshots beyond the limit are removed.</div></div></div>` : ''}
        ${list.length ? `<div class="table-wrap"><table>
          <thead><tr><th></th><th>Saved</th><th>What</th><th>By</th><th>Hosts</th><th></th></tr></thead>
          <tbody>${list.map((x) => `<tr data-name="${esc(x.name)}" class="${x.pinned ? 'hist-pinned' : ''}">
            <td>${editable ? `<button type="button" class="btn btn-ghost btn-sm hist-pin" aria-pressed="${x.pinned ? 'true' : 'false'}" title="${x.pinned ? 'Unpin: count toward the limit again' : 'Pin: keep for good, outside the limit'}">${x.pinned ? '&#128204;' : '&#9675;'}</button>` : (x.pinned ? '&#128204;' : '')}</td>
            <td class="nowrap" title="${esc(x.name)}">${esc(formatTime(x.time))}<div class="muted small">${esc(relTime(x.time))}</div></td>
            <td>${esc(x.note || '')} ${x.pinned ? '<span class="badge badge-accent">Pinned</span>' : ''} ${x.current ? '<span class="badge badge-accent">Running now</span>' : ''} ${x.has_db ? '' : '<span class="badge badge-muted" title="Only the Caddyfile was saved">Caddyfile only</span>'}</td>
            <td>${esc(x.by || '')}</td><td>${esc(x.hosts ?? '')}</td>
            <td class="nowrap"><button type="button" class="btn btn-secondary btn-sm hist-view">View changes</button>
              ${isAdmin() && x.has_db ? '<button type="button" class="btn btn-warning btn-sm hist-restore">Restore</button>' : ''}
              ${editable ? '<button type="button" class="btn btn-ghost btn-sm hist-del" title="Delete this snapshot">&#10005;</button>' : ''}</td></tr>`).join('')}</tbody></table></div>
          <div class="pager" id="hist-pager"><span class="muted small">${(first + 1).toLocaleString()}–${(first + list.length).toLocaleString()} of ${Number(data.total).toLocaleString()}</span>
            <button type="button" class="btn btn-secondary btn-sm" id="hist-prev" ${historyPage <= 1 ? 'disabled' : ''}>Previous</button>
            <span class="muted small">Page ${historyPage} of ${data.pages || 1}</span>
            <button type="button" class="btn btn-secondary btn-sm" id="hist-next" ${historyPage >= (data.pages || 1) ? 'disabled' : ''}>Next</button></div>`
        : '<p class="muted">No snapshots yet. One is saved the next time you apply.</p>'}
      </div>
      ${isAdmin() ? `<div class="card">
        <div class="card-header"><div><h3>Full Backup</h3>
          <p class="muted">One zip with the database (hosts, users, settings, statistics), config.yaml, the applied Caddyfile, basic auth and ban files and Caddy's certificates. Caddy binaries and build folders are left out.</p></div></div>
        <div class="checkbox-row">
          <label class="toggle-label"><input type="checkbox" id="bk-history"> Include Configuration History</label>
          <label class="toggle-label"><input type="checkbox" id="bk-geoip"> Include GeoIP Database</label>
          <button type="button" id="bk-go" class="btn btn-primary btn-sm">Download full backup</button>
        </div>
        <p class="muted small">To restore on a new machine: stop CMDdy, unzip, copy the files in <span class="mono">data/</span> into the data directory and config.yaml next to the program, then start it.</p>
      </div>
      <div class="card card-danger" id="reset-card">
        <div class="card-header"><div><h3>Reset to a Fresh Install</h3>
          <p class="muted">Deletes everything in the data directory (the database with all hosts, users, settings, statistics and history, certificates, Caddy builds and logs) and restarts CMDdy as a new installation with the setup guide. config.yaml and its superuser sign-in are kept. This can't be undone: download a full backup first.</p></div>
          <button type="button" id="reset-go" class="btn btn-danger btn-sm">Reset CMDdy...</button></div>
      </div>` : ''}`;
    const keepSave = document.getElementById('hist-keep-save');
    if (keepSave) keepSave.onclick = async () => {
      const n = parseInt(document.getElementById('hist-keep').value, 10);
      if (!(n >= 1 && n <= 1000)) { Toast.show('Enter a number from 1 to 1000', 'error'); return; }
      if (n < data.keep && !await confirmAction(`Keep only the newest ${n} unpinned snapshots? Older unpinned ones are deleted now.`)) return;
      try { await API.put('/api/snapshots/settings', { keep: n }); Toast.show('Saved', 'success'); loadHistoryPane(editable); } catch (e) { Toast.show(e.message, 'error'); }
    };
    const prev = document.getElementById('hist-prev');
    if (prev) prev.onclick = () => loadHistoryPane(editable, historyPage - 1);
    const next = document.getElementById('hist-next');
    if (next) next.onclick = () => loadHistoryPane(editable, historyPage + 1);
    const reset = document.getElementById('reset-go');
    if (reset) reset.onclick = openResetDialog;
    const snap = document.getElementById('hist-snap');
    if (snap) snap.onclick = async () => {
      const note = await promptText('Note for this snapshot (optional)', '', { title: 'Save snapshot', ok: 'Save snapshot' });
      if (note === null) return;
      try { await API.post('/api/snapshots', { note }); Toast.show('Snapshot saved', 'success'); loadHistoryPane(editable); } catch (e) { Toast.show(e.message, 'error'); }
    };
    pane.querySelectorAll('tr[data-name]').forEach((tr) => {
      const name = tr.dataset.name;
      const x = list.find((y) => y.name === name);
      tr.querySelector('.hist-view').onclick = async () => {
        try {
          const d = await API.get(`/api/snapshots/${encodeURIComponent(name)}`);
          const ov = openOverlay(`Snapshot ${esc(formatTime(x.time))}`, `
            <p class="muted">Changes from this snapshot to the Caddyfile running now (<span class="diff-count-add">+${formatNum(d.diff.added)}</span> / <span class="diff-count-del">&minus;${formatNum(d.diff.removed)}</span>). Lines marked &minus; are in the snapshot only.</p>
            ${diffHtml(d.diff, { empty: 'Same as the running Caddyfile.' })}
            ${d.redacted ? '<p class="muted small">Credentials in this snapshot are shown as [redacted]; restoring it puts the real values back.</p>' : ''}
            <details><summary>Full Caddyfile of this snapshot</summary><pre class="log-viewer output-pre">${esc(d.caddyfile)}</pre></details>
            <div class="modal-footer"><button type="button" class="btn btn-secondary" id="sv-dl">Download Caddyfile</button><button type="button" class="btn btn-primary" id="sv-close">Close</button></div>`, { xl: true });
          ov.$('#sv-close').onclick = ov.close;
          ov.$('#sv-dl').onclick = () => {
            const url = URL.createObjectURL(new window.Blob([d.caddyfile], { type: 'text/plain' }));
            const a = document.createElement('a'); a.href = url; a.download = `Caddyfile-${name}`; document.body.appendChild(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 2000);
          };
        } catch (e) { Toast.show(e.message, 'error'); }
      };
      const rs = tr.querySelector('.hist-restore');
      if (rs) rs.onclick = async () => {
        if (!await confirmAction(`Restore the hosts, routes, auth and global settings from ${formatTime(x.time)}?\n\nThe current state is saved as a snapshot first. Nothing changes in Caddy until you review and apply. Users, bans and statistics are not touched.`)) return;
        rs.disabled = true;
        try {
          await API.post(`/api/snapshots/${encodeURIComponent(name)}/restore`);
          Toast.show('Settings restored. Review and apply them to use them.', 'success', 7000);
          refreshTopbarStatus();
          loadHistoryPane(editable);
          applyConfig(null);
        } catch (e) { Toast.show(e.message, 'error', 8000); rs.disabled = false; }
      };
      const pin = tr.querySelector('.hist-pin');
      if (pin) pin.onclick = async () => {
        try { await API.post(`/api/snapshots/${encodeURIComponent(name)}/pin`, { pinned: !x.pinned }); loadHistoryPane(editable); } catch (e) { Toast.show(e.message, 'error'); }
      };
      const del = tr.querySelector('.hist-del');
      if (del) del.onclick = async () => {
        if (!await confirmAction('Delete this snapshot?')) return;
        try { await API.del(`/api/snapshots/${encodeURIComponent(name)}`); loadHistoryPane(editable); } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
    const bk = document.getElementById('bk-go');
    if (bk) bk.onclick = async () => {
      bk.disabled = true;
      const label = bk.textContent;
      bk.textContent = 'Preparing...';
      try {
        await API.download(`/api/backup?history=${document.getElementById('bk-history').checked ? 1 : 0}&geoip=${document.getElementById('bk-geoip').checked ? 1 : 0}`, 'cmddy-backup.zip');
      } catch (e) { Toast.show(e.message, 'error'); }
      bk.disabled = false;
      bk.textContent = label;
    };
  }

  // ========== Logs page ==========
  let logsPageStop = null;
  function closeLogsPageStream() {
    if (logsPageStop) { logsPageStop(); logsPageStop = null; }
  }
  function parseLogLine(line) {
    const c = line.content || '';
    const o = { time: line.time, stream: line.stream, raw: c, level: line.stream === 'stderr' ? 'info' : 'info', logger: '', msg: c, host: '', kind: 'caddy' };
    if (c.startsWith('[supervisor]')) { o.kind = 'supervisor'; o.level = line.stream === 'stderr' ? 'warn' : 'info'; return o; }
    if (c[0] === '{') {
      try {
        const j = JSON.parse(c);
        o.level = j.level || 'info';
        o.logger = j.logger || '';
        o.msg = j.msg || '';
        if (j.request) {
          o.host = (j.request.host || '').replace(/:\d+$/, '');
          o.msg = `${j.request.method || ''} ${j.request.uri || ''} → ${j.status ?? ''}${j.request.remote_ip ? ` from ${j.request.remote_ip}` : ''}`;
          if (j.status >= 500) o.level = o.level === 'info' ? 'error' : o.level;
          else if (j.status >= 400 && o.level === 'info') o.level = 'warn';
        } else if (j.error) o.msg += `: ${j.error}`;
        if (o.logger.startsWith('http.log.access')) o.kind = 'access';
        else if (o.logger === 'admin.api') o.kind = 'admin';
        if (j.upstream || (j.request && j.request.host === undefined && j.host)) o.host = o.host || j.host || '';
        if (!o.host && j.request === undefined && typeof j.host === 'string') o.host = j.host;
      } catch { /* plain text */ }
    } else if (/\berror\b/i.test(c)) o.level = 'error';
    return o;
  }
  const LEVEL_RANK = { debug: 0, info: 1, warn: 2, error: 3, fatal: 4, panic: 4 };
  // logSeverity maps a raw log line to info, warn or error for colouring.
  function logSeverity(line) {
    const lv = String(parseLogLine(line).level || 'info').toLowerCase();
    if (lv === 'error' || lv === 'fatal' || lv === 'panic' || lv === 'dpanic') return 'error';
    if (lv === 'warn' || lv === 'warning') return 'warn';
    return 'info';
  }

  // The Logs page: Audit Log, Caddy Logs and Tunnel Logs tabs.
  const LOG_TABS = [['audit', 'Audit Log', 'audit'], ['caddy', 'Caddy Logs', 'logs'], ['tunnel', 'Tunnel Logs', 'logs']];
  function renderLogs() {
    const main = document.getElementById('main-content');
    const tabs = LOG_TABS.filter((t) => featLevel(t[2]) !== 'none');
    main.innerHTML = `<div class="tabs settings-tabs" id="logs-tabs">${tabs.map(([k, l]) => `<button type="button" class="tab-btn" data-tab="${k}">${l}</button>`).join('')}<a class="cat-help" href="#/help/docs/monitoring.md#logs" title="Open the built-in help for this page">&#10067; Help</a></div>
      <div id="logs-pane"></div>`;
    const setTab = (k) => {
      const tab = tabs.find((t) => t[0] === k) || tabs[0];
      if (!tab) return;
      closeLogsPageStream();
      main.querySelectorAll('#logs-tabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab[0]));
      localStorage.setItem('cmddy_logs_tab', tab[0]);
      if (window.location.hash !== `#/logs/${tab[0]}`) window.history.replaceState(null, '', `#/logs/${tab[0]}`);
      const pane = document.getElementById('logs-pane');
      pane.dataset.tab = tab[0];
      if (tab[0] === 'audit') renderAudit(pane);
      else if (tab[0] === 'tunnel') renderTunnelLogs(pane);
      else renderCaddyLogs(pane);
    };
    main.querySelectorAll('#logs-tabs .tab-btn').forEach((b) => { b.onclick = () => setTab(b.dataset.tab); });
    setTab(state.subRoute || localStorage.getItem('cmddy_logs_tab') || (tabs[0] && tabs[0][0]));
  }

  async function renderCaddyLogs(pane) {
    const hosts = await API.get('/api/hosts').catch(() => []);
    if (!pane.isConnected || pane.dataset.tab !== 'caddy') return;
    const names = new Set();
    (hosts || []).forEach((h) => String(h.hostnames || '').split(/[\s,]+/).filter(Boolean).forEach((n) => names.add(n.replace(/^https?:\/\//, '').replace(/[:/].*$/, '').toLowerCase())));
    logViewer(pane, {
      title: 'Caddy Logs',
      desc: 'The last 5,000 lines from Caddy and the supervisor, live. Filters apply as you type; Download saves what is shown.',
      hosts: [...names].sort(),
      kinds: [['', 'All'], ['noadmin', 'All but admin API chatter'], ['access', 'Access log (requests)'], ['caddy', 'Caddy messages'], ['supervisor', 'Supervisor']],
      kind: 'noadmin',
      file: 'caddy-logs',
      load: async () => ((await API.get('/api/caddy/logs?last=5000')) || []).map(parseLogLine),
      live: (push) => {
        const es = new EventSource('/api/caddy/logs/stream');
        es.onmessage = (evt) => { try { push([parseLogLine(JSON.parse(evt.data))]); } catch { /* skip */ } };
        return () => es.close();
      },
    });
  }

  // parseTunnelLine turns a tunnel log line into the viewer's shape: lines the manager
  // writes start with [tunnel]; the rest come from the SSH client.
  function parseTunnelLine(l) {
    const t = String(l.text || '');
    let level = 'info';
    if (/\b(error|failed|fatal|denied|refused|not allowed|unreachable)\b/i.test(t)) level = 'error';
    else if (/\b(warn(ing)?|disconnected|reconnecting|above|timed? ?out|waiting)\b/i.test(t)) level = 'warn';
    return { time: l.time, stream: 'tunnel', raw: t, level, logger: '', msg: t, host: '', kind: t.startsWith('[tunnel]') ? 'manager' : 'ssh' };
  }
  function renderTunnelLogs(pane) {
    let last = '';
    const fetchLines = async (q) => {
      const r = await API.get(`/api/settings/tunnel/logs?${q}`);
      const ls = (r && r.lines) || [];
      if (ls.length) last = ls[ls.length - 1].time;
      return ls.map(parseTunnelLine);
    };
    logViewer(pane, {
      title: 'Tunnel Logs',
      desc: 'The SSH tunnel\'s log, live. Turn on Write the Tunnel Log to a File in the tunnel settings to keep more than the last 300 lines across restarts.',
      kinds: [['', 'All'], ['manager', 'Tunnel manager'], ['ssh', 'SSH client']],
      kind: '',
      file: 'tunnel-logs',
      load: () => fetchLines('last=5000'),
      live: (push) => {
        let busy = false;
        const t = setInterval(async () => {
          if (busy) return;
          busy = true;
          try { const add = await fetchLines(last ? `since=${encodeURIComponent(last)}&last=5000` : 'last=5000'); if (add.length) push(add); } catch { /* retry next tick */ }
          busy = false;
        }, 3000);
        return () => clearInterval(t);
      },
    });
  }

  // logViewer draws a filterable, live log view (Caddy and tunnel logs share it).
  async function logViewer(pane, o) {
    pane.innerHTML = `
      <div class="card">
        <div class="card-header"><div><h3>${esc(o.title)}</h3>
          <p class="muted">${esc(o.desc)}</p></div>
          <div class="btn-row"><label class="toggle-label"><input type="checkbox" id="lg-live" checked> Live</label>
            <label class="toggle-label"><input type="checkbox" id="lg-scroll" checked> Auto-Scroll</label>
            <button type="button" id="lg-dl" class="btn btn-secondary btn-sm">Download</button></div></div>
        <div class="form-row logs-filters">
          ${o.hosts ? `<div class="form-group"><label>Host</label><select id="lg-host" data-search>${opt('', 'All hosts', '')}${o.hosts.map((n) => opt(n, n, '')).join('')}</select></div>` : ''}
          <div class="form-group"><label>Lowest Level</label><select id="lg-level">${opt('debug', 'Everything', 'info')}${opt('info', 'Info and above', 'info')}${opt('warn', 'Warnings and errors', 'info')}${opt('error', 'Errors only', 'info')}</select></div>
          <div class="form-group"><label>Type</label><select id="lg-kind">${o.kinds.map(([v, l]) => opt(v, l, o.kind)).join('')}</select></div>
          <div class="form-group lg-text"><label>Contains</label><input type="search" id="lg-text" placeholder="text, IP, path or /regex/"></div>
        </div>
        <p class="muted small" id="lg-count"></p>
        <div id="lg-view" class="log-viewer logs-page-viewer"></div>
      </div>`;
    let lines = [];
    const view = document.getElementById('lg-view');
    const $v = (id) => document.getElementById(id);
    const matcher = () => {
      const host = $v('lg-host') ? $v('lg-host').value : '';
      const min = LEVEL_RANK[$v('lg-level').value] ?? 1;
      const kind = $v('lg-kind').value;
      const raw = $v('lg-text').value.trim();
      let re = null;
      if (/^\/.+\/[a-z]*$/.test(raw)) { try { const i = raw.lastIndexOf('/'); re = new RegExp(raw.slice(1, i), raw.slice(i + 1) || 'i'); } catch { re = null; } }
      const text = raw.toLowerCase();
      return (l) => {
        if (host && l.host !== host && !l.raw.includes(`"${host}`)) return false;
        if ((LEVEL_RANK[l.level] ?? 1) < min) return false;
        if (kind === 'noadmin' && l.kind === 'admin') return false;
        if (kind && kind !== 'noadmin' && l.kind !== kind) return false;
        if (re) return re.test(l.raw);
        if (text && !l.raw.toLowerCase().includes(text) && !l.msg.toLowerCase().includes(text)) return false;
        return true;
      };
    };
    const rowHtml = (l) => {
      const t = l.time ? new Date(l.time).toLocaleString() : '';
      const lv = l.level === 'fatal' || l.level === 'panic' ? 'error' : l.level;
      return `<div class="log-line log-lv-${esc(lv)}" title="${esc(l.raw)}"><span class="log-time">${esc(t)}</span><span class="log-level">${esc(l.level.toUpperCase())}</span>${l.host ? `<span class="log-host">${esc(l.host)}</span>` : ''}<span class="log-msg">${esc(l.logger ? `${l.logger}: ` : '')}${esc(l.msg)}</span></div>`;
    };
    const redraw = () => {
      const m = matcher();
      const shown = lines.filter(m);
      view.innerHTML = shown.slice(-2000).map(rowHtml).join('') || '<p class="muted">No lines match.</p>';
      $v('lg-count').textContent = `${formatNum(shown.length)} of ${formatNum(lines.length)} lines${shown.length > 2000 ? ' (showing the newest 2,000; Download has all)' : ''}`;
      if ($v('lg-scroll').checked) view.scrollTop = view.scrollHeight;
    };
    ['lg-host', 'lg-level', 'lg-kind'].forEach((id) => { if ($v(id)) $v(id).onchange = redraw; });
    let tmr = null;
    $v('lg-text').oninput = () => { window.clearTimeout(tmr); tmr = setTimeout(redraw, 200); };
    $v('lg-dl').onclick = () => {
      const m = matcher();
      const txt = lines.filter(m).map((l) => `${l.time || ''} ${l.stream} ${l.raw}`).join('\n');
      const url = URL.createObjectURL(new window.Blob([txt + '\n'], { type: 'text/plain' }));
      const a = document.createElement('a'); a.href = url; a.download = `${o.file}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.log`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    };
    try { lines = await o.load(); } catch (e) { view.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
    if (!view.isConnected) return;
    redraw();
    const startLive = () => {
      closeLogsPageStream();
      let pending = [];
      let flushT = null;
      logsPageStop = o.live((batch) => {
        pending.push(...batch);
        if (flushT) return;
        flushT = setTimeout(() => {
          flushT = null;
          if (!view.isConnected) { closeLogsPageStream(); return; }
          const m = matcher();
          lines.push(...pending);
          if (lines.length > 5000) lines = lines.slice(-5000);
          const add = pending.filter(m);
          pending = [];
          if (!add.length) return;
          const empty = view.querySelector('p.muted');
          if (empty) empty.remove();
          view.insertAdjacentHTML('beforeend', add.map(rowHtml).join(''));
          while (view.childElementCount > 2000) view.firstElementChild.remove();
          $v('lg-count').textContent = `${formatNum(lines.filter(m).length)} of ${formatNum(lines.length)} lines`;
          if ($v('lg-scroll').checked) view.scrollTop = view.scrollHeight;
        }, 300);
      });
    };
    $v('lg-live').onchange = (e) => { if (e.target.checked) startLive(); else closeLogsPageStream(); };
    startLive();
  }

  // ========== Plugin gating ==========
  const PLUGIN_HINTS = {
    l4: 'github.com/mholt/caddy-l4',
    geoip: 'github.com/porech/caddy-maxmind-geolocation',
    fail2ban: 'github.com/Javex/caddy-fail2ban',
    crowdsec: 'github.com/hslatman/caddy-crowdsec-bouncer/http',
    crowdsec_l4: 'github.com/hslatman/caddy-crowdsec-bouncer/layer4',
    security: 'github.com/greenpau/caddy-security',
    ratelimit: 'github.com/mholt/caddy-ratelimit',
    remote_host: 'github.com/muety/caddy-remote-host',
    waf: 'github.com/corazawaf/coraza-caddy/v2',
  };
  function pluginName(key) {
    if (key.startsWith('dns:')) return `github.com/caddy-dns/${key.slice(4)}`;
    return (state.caps.plugin_hints || {})[key] || PLUGIN_HINTS[key] || key;
  }
  // Short plugin name for badges and option labels: caddy-l4, caddy-security, caddy-dns/cloudflare.
  function pluginShort(key) {
    const parts = pluginName(key).replace(/^github\.com\//, '').split('/');
    return parts[0] === 'caddy-dns' ? parts.join('/') : parts.slice(1).join('/') || parts[0];
  }
  // The one way a missing plugin is reported: a "Needs <plugin>" badge (the full module path
  // and what to do are in its tooltip), what happens meanwhile, and a link to the Build Center.
  // What a missing plugin turns off, for the banner at the top of a global settings tab.
  const PLUGIN_EFFECT = {
    fail2ban: 'fail2ban options are turned off, and hosts that use it are applied without it, until Caddy is built with it.',
    crowdsec: 'CrowdSec options are turned off, and hosts that use it are applied without it, until Caddy is built with it.',
    waf: 'These options are turned off, and hosts with the firewall on are applied without it, until Caddy includes the plugin.',
    geoip: 'Country filters are turned off, and left out of the Caddyfile, until Caddy is built with it.',
    security: 'New portals and policies can be added once Caddy is built with it; hosts that use a policy answer "sign-in unavailable" (503) until then.',
    ratelimit: 'These options are turned off, and saved limits are left out of the Caddyfile, until Caddy is built with it.',
  };
  const DNS_EFFECT = 'DNS-01 challenges and wildcard certificates that use this provider fail until Caddy is built with it.';
  // tabPluginBanners: one banner per missing plugin, shown at the top of a global settings tab
  // (never part way down the options). Keys are plugin keys or dns:<provider>.
  function tabPluginBanners(keys) {
    const missing = [...new Set(keys.filter(Boolean))].filter((k) => (k.startsWith('dns:') ? !hasDNSModule(k.slice(4)) : !capOk(k)));
    return missing.length ? `<div class="tab-banners">${missing.map((k) => pluginMissingBanner(k, k.startsWith('dns:') ? DNS_EFFECT : (PLUGIN_EFFECT[k] || 'These options are turned off until Caddy is built with it.'))).join('')}</div>` : '';
  }
  function pluginMissingBanner(key, effect) {
    return `<div class="pending-banner plugin-banner">${needsBadge(key, false)} <span>${effect}</span> <a href="#/build">Build Center</a></div>`;
  }
  function pluginTip(key) {
    return `Needs the ${pluginName(key)} plugin in Caddy. Add it in the Build Center and build Caddy to use this.`;
  }
  // title attribute for a control that needs a plugin (empty when the plugin is present).
  function needsAttr(key, have) { return have ? '' : `title="${esc(pluginTip(key))}"`; }
  function needsBadge(key, have) {
    return have ? '<span class="badge badge-accent">plugin available</span>'
      : `<span class="badge badge-warning plugin-missing" title="${esc(pluginTip(key))}">Needs ${esc(pluginShort(key))}</span>`;
  }
  // Is a plugin feature available? crowdsec counts the HTTP or the layer-4 bouncer.
  function capOk(key) {
    if (key === 'crowdsec') return Boolean(state.caps.crowdsec || state.caps.crowdsec_l4);
    return Boolean(state.caps[key]);
  }
  // Attributes for a fieldset whose options need a plugin: disabled while the plugin is
  // missing, unless the feature is already in use (so it can still be turned off).
  function pluginGate(key, inUse) {
    return capOk(key) || inUse ? '' : `disabled ${needsAttr(key, false)}`;
  }
  // " Needs <plugin>" badge after a label, only when the plugin is missing.
  function needsInline(key) { return capOk(key) ? '' : ` ${needsBadge(key, false)}`; }
  function hasDNSModule(name) {
    if (!name) return true;
    const list = state.caps.dns_providers;
    return !Array.isArray(list) || list.includes(name);
  }

  // ========== Threat blocking helpers ==========
  function durText(sec) {
    let s = Math.max(0, Math.round(Number(sec) || 0));
    if (s === 0) return '0s';
    const parts = [];
    for (const [u, n] of [['d', 86400], ['h', 3600], ['m', 60], ['s', 1]]) {
      if (s >= n) { parts.push(`${Math.floor(s / n)}${u}`); s %= n; }
      if (parts.length === 2) break;
    }
    return parts.join(' ');
  }
  function timeLeft(iso) {
    if (!iso) return '<span class="badge badge-danger">Permanent</span>';
    const left = (new Date(iso).getTime() - Date.now()) / 1000;
    if (left <= 0) return '<span class="muted">expired</span>';
    return `<span title="${esc(formatTime(iso))}">${esc(durText(left))} left</span>`;
  }
  const BAN_DURATIONS = [['900', '15 minutes'], ['3600', '1 hour'], ['21600', '6 hours'], ['86400', '1 day'], ['604800', '7 days'], ['2592000', '30 days'], ['0', 'Permanent']];
  const CS_DURATIONS = [['1h', '1 hour'], ['4h', '4 hours'], ['24h', '1 day'], ['168h', '7 days'], ['720h', '30 days']];

  function banStatus(b) {
    if (b.unbanned_at) return `<span class="badge badge-muted" title="${esc(formatTime(b.unbanned_at))}">Lifted${b.unbanned_by ? ` by ${esc(b.unbanned_by)}` : ''}</span>`;
    if (b.expires_at && new Date(b.expires_at).getTime() <= Date.now()) return '<span class="badge badge-muted">Expired</span>';
    return timeLeft(b.expires_at);
  }

  function bansTableHtml(bans, opts = {}) {
    if (!bans.length) return `<p class="muted">${esc(opts.empty || 'No active bans.')}</p>`;
    return `<div class="table-wrap"><table class="bans-table" ${opts.nofilter ? 'data-nofilter' : ''}>
      <thead><tr><th>IP address</th>${opts.hideHost ? '' : '<th>Applies to</th>'}<th>Reason</th><th>Banned</th><th>Ban length</th><th>Status</th><th></th></tr></thead>
      <tbody>${bans.map((b) => {
        const active = !b.unbanned_at && (!b.expires_at || new Date(b.expires_at).getTime() > Date.now());
        const len = b.expires_at ? durText((new Date(b.expires_at) - new Date(b.created_at)) / 1000) : 'permanent';
        return `<tr data-ban="${b.id}">
          <td class="mono">${esc(b.ip)}</td>
          ${opts.hideHost ? '' : `<td>${b.host_id ? esc(b.host_name || `host #${b.host_id}`) : '<span class="badge badge-info">All hosts</span>'}</td>`}
          <td class="small">${esc(b.reason)} ${b.source === 'manual' || b.source === 'scanner' ? `<span class="badge badge-muted">${esc(b.source)}</span>` : ''}</td>
          <td class="small nowrap" title="${esc(formatTime(b.created_at))}">${esc(relTime(b.created_at))}</td>
          <td class="small">${esc(len)}</td>
          <td class="small nowrap">${banStatus(b)}</td>
          <td class="nowrap">${active && (opts.canEdit || canUnban()) ? '<button type="button" class="btn btn-secondary btn-sm btn-unban">Unban</button>' : ''}
            ${active && opts.extend && b.expires_at ? menuHtml(`ban-menu-${b.id}`, BAN_DURATIONS.map(([v, l]) => ({ label: v === '0' ? 'Make Permanent' : `Extend by ${l}`, cls: 'ban-ext', part: v })), 'Extend Ban') : ''}</td>
        </tr>`;
      }).join('')}</tbody></table></div>`;
  }
  function bindBansTable(root, bans, reload) {
    root.querySelectorAll('.btn-unban').forEach((btn) => {
      btn.onclick = async () => {
        const id = Number(btn.closest('tr').dataset.ban);
        const b = bans.find((x) => x.id === id);
        btn.disabled = true;
        try {
          await API.post('/api/threat/unban', { id });
          Toast.show(`Unbanned ${b ? b.ip : ''}. Caddy picks this up within a second.`, 'success');
          reload();
        } catch (e) { Toast.show(e.message, 'error'); btn.disabled = false; }
      };
    });
    root.querySelectorAll('.ban-ext').forEach((item) => {
      item.onclick = async () => {
        const id = Number(item.closest('tr').dataset.ban);
        const b = bans.find((x) => x.id === id);
        const dur = Number(item.dataset.part);
        try {
          await API.post('/api/threat/bans', { id, duration: dur, extend: true });
          Toast.show(dur ? `Extended the ban on ${b ? b.ip : ''}` : `${b ? b.ip : 'The IP'} is now banned permanently`, 'success');
          reload();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
  }
  function banFormHtml(prefix, hosts, fixedHostID) {
    return `<div class="ban-form form-row">
      <div class="form-group"><label>IP address to ban</label><input type="text" id="${prefix}-ip" class="mono" placeholder="203.0.113.7"></div>
      ${fixedHostID === undefined ? `<div class="form-group"><label>Applies to</label><select id="${prefix}-host">
        ${opt('0', 'All hosts', '0')}${hosts.filter((h) => h.type !== 'l4').map((h) => opt(String(h.id), h.name, '')).join('')}</select></div>` : ''}
      <div class="form-group"><label>Ban for</label><select id="${prefix}-dur">${BAN_DURATIONS.map(([v, l]) => opt(v, l, '86400')).join('')}</select></div>
      <div class="form-group"><label>Reason (optional)</label><input type="text" id="${prefix}-reason" placeholder="manual ban"></div>
      <div class="form-group ban-btn"><label>&nbsp;</label><button type="button" id="${prefix}-go" class="btn btn-danger">Ban IP</button></div>
    </div>`;
  }
  function bindBanForm(root, prefix, fixedHostID, reload) {
    const $ = (s) => root.querySelector(s);
    const go = $(`#${prefix}-go`);
    if (!go) return;
    go.onclick = async () => {
      const ip = $(`#${prefix}-ip`).value.trim();
      if (!ip) { Toast.show('Enter an IP address', 'error'); return; }
      go.disabled = true;
      try {
        await API.post('/api/threat/bans', {
          ip, host_id: fixedHostID !== undefined ? fixedHostID : Number($(`#${prefix}-host`).value),
          duration: Number($(`#${prefix}-dur`).value), reason: $(`#${prefix}-reason`).value.trim(),
        });
        Toast.show(`${ip} banned`, 'success');
        $(`#${prefix}-ip`).value = '';
        $(`#${prefix}-reason`).value = '';
        reload();
      } catch (e) { Toast.show(e.message, 'error', 7000); }
      go.disabled = false;
    };
  }

  function policyFieldsHtml(prefix, p) {
    const pol = p || {};
    return `<div class="form-row">
        <div class="form-group"><label>Allowed failures</label>
          <input type="number" id="${prefix}-retry" min="1" max="1000" value="${esc(pol.max_retry || 5)}">
          <p class="muted small">Failures from one IP before it is banned.</p></div>
        <div class="form-group"><label>Counting window</label>
          ${durField(`${prefix}-find`, pol.find_time || 600, { unit: 'm', min: 60, max: 604800, placeholder: '10m' })}
          <p class="muted small">Failures older than this are forgotten.</p></div>
        <div class="form-group"><label>Ban length</label>
          ${durField(`${prefix}-ban`, pol.ban_time ?? 3600, { unit: 'm', zero: 'permanent', max: 31536000, placeholder: '1h' })}
          <p class="muted small">0 bans permanently.</p></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Status codes that count as a failure (one per line)</label>
          <textarea id="${prefix}-codes" rows="3" class="lines-input code-input" placeholder="401&#10;403&#10;4xx">${esc(pol.status_codes ?? '401\n403')}</textarea>
          <p class="muted small">401/403 catch failed logins. <span class="mono">4xx</span> counts every client error (also 404 scans).</p></div>
        <div class="form-group"><label>Paths that count as a failure (one per line, optional)</label>
          <textarea id="${prefix}-paths" rows="3" class="lines-input code-input" placeholder="/wp-login.php&#10;/.env&#10;/admin/*">${esc(pol.paths || '')}</textarea>
          <p class="muted small">Any request to these counts, whatever the response. <span class="mono">*</span> is a wildcard.</p></div>
      </div>`;
  }
  function readPolicy(root, prefix) {
    const v = (s) => root.querySelector(`#${prefix}-${s}`).value;
    return {
      max_retry: Number(v('retry')) || 5,
      find_time: readDur(root, `${prefix}-find`, { blank: 600 }),
      ban_time: readDur(root, `${prefix}-ban`, { blank: 0 }),
      status_codes: v('codes').trim(),
      paths: v('paths').trim(),
    };
  }

  // ========== Threat Blocking page ==========
  async function renderThreats() {
    const main = pageRoot('threats');
    const canEditAll = canEditFeature('threats');
    const editable = canEditAnyHost();
    const f2bOk = state.caps.fail2ban;
    const csOk = state.caps.crowdsec || state.caps.crowdsec_l4;
    const tHosts = (await API.get('/api/hosts').catch(() => [])).filter((h) => h.type !== 'l4');
    main.innerHTML = `
      <div class="stats-grid" id="thr-tiles"></div>
      <div class="card" id="thr-test-card">
        <div class="card-header"><div><h3>Why Was This Blocked?</h3>
          <p class="muted">Pick a host and enter a client IP (and optionally a path, method and country) to see, rule by rule in Caddy's order, whether the request gets through: firewall, bans, CrowdSec, IP and LAN rules, GeoIP, access lists, rate limits, maintenance and down pages, sign-in, routes and backend health. Uses the saved settings.</p></div></div>
        <div class="form-row"><div class="form-group"><label>Host</label><select id="thr-t-host" data-search>${tHosts.map((h) => opt(h.id, `${h.name} (${String(h.hostnames || '').split(/[\s,]+/)[0] || 'no hostname'})`, '')).join('')}</select></div></div>
        ${tHosts.length ? requestTesterHtml('thr-t') : '<p class="muted">No HTTP hosts yet.</p>'}
      </div>
      <div class="card" id="thr-watch-card">
        <div class="card-header"><div><h3>Watching</h3>
          <p class="muted">IPs with recent failures that have not reached the limit yet.</p></div></div>
        <div id="thr-watch"><p class="muted">Loading...</p></div>
      </div>
      <div class="card" id="thr-cs-card" ${csOk ? '' : needsAttr('crowdsec', false)}>
        <div class="card-header"><div><h3>CrowdSec Decisions ${needsBadge('crowdsec', csOk)}</h3>
          <p class="muted" id="thr-cs-status">Checking CrowdSec...</p></div>
          <button type="button" id="thr-cs-refresh" class="btn btn-secondary btn-sm">Refresh</button></div>
        <fieldset class="plain-fieldset" id="thr-cs-tools" ${csOk ? '' : 'disabled'}>
          <div class="form-row">
            <div class="form-group"><label>Look Up an IP</label><input type="text" id="thr-cs-lookup-ip" class="mono" placeholder="203.0.113.7"></div>
            <div class="form-group ban-btn"><label>&nbsp;</label><button type="button" id="thr-cs-lookup" class="btn btn-secondary">Check</button></div>
          </div>
          <div id="thr-cs-lookup-res"></div>
          ${editable ? `<div class="form-row">
            <div class="form-group"><label>Ban an IP or Range</label><input type="text" id="thr-cs-ban-ip" class="mono" placeholder="203.0.113.7 or 203.0.113.0/24"></div>
            <div class="form-group"><label>For</label><select id="thr-cs-ban-dur">${CS_DURATIONS.map(([v, l]) => opt(v, l, '4h')).join('')}</select></div>
            <div class="form-group"><label>Reason</label><input type="text" id="thr-cs-ban-reason" placeholder="manual ban"></div>
            <div class="form-group ban-btn"><label>&nbsp;</label><button type="button" id="thr-cs-ban" class="btn btn-danger">Ban</button></div>
          </div>` : ''}
        </fieldset>
        <div id="thr-cs-list"></div>
      </div>
      <div class="card" id="thr-waf-card"><p class="muted">Loading the firewall...</p></div>
      <div class="card" id="thr-waf-events"><p class="muted">Loading firewall events...</p></div>
      <div class="card" id="thr-f2b-card">
        <div class="card-header"><div><h3>fail2ban Bans ${needsBadge('fail2ban', f2bOk)}</h3>
          <p class="muted">CMDdy watches Caddy's access logs and bans IPs that fail too often on hosts with fail2ban turned on. Rules and whitelists are on the <a href="#/threats/fail2ban">fail2ban tab</a> (and per host).</p></div>
          <div class="btn-row"><button type="button" id="thr-refresh" class="btn btn-secondary btn-sm" disabled title="Turns on when the ban list changes">Refresh</button></div></div>
        ${editable ? `<fieldset class="plain-fieldset" ${f2bOk ? '' : `disabled ${needsAttr('fail2ban', false)}`}>${banFormHtml('thr-ban', [], undefined)}</fieldset>` : ''}
        <div class="form-row" id="thr-ban-filters">
          <div class="form-group"><label for="thr-f-status">Status</label><select id="thr-f-status">${[['active', 'Active'], ['ended', 'Lifted or Expired'], ['all', 'All']].map(([v, l]) => opt(v, l, 'active')).join('')}</select></div>
          <div class="form-group"><label for="thr-f-host">Applies To</label><select id="thr-f-host" data-search>${opt('', 'Any', '')}${opt('0', 'All Hosts', '')}${tHosts.map((h) => opt(String(h.id), h.name, '')).join('')}</select></div>
          <div class="form-group"><label for="thr-f-source">Source</label><select id="thr-f-source">${[['', 'Any'], ['auto', 'Failed Requests'], ['scanner', 'Scanner'], ['manual', 'Manual']].map(([v, l]) => opt(v, l, '')).join('')}</select></div>
          <div class="form-group"><label for="thr-f-len">Ban Length</label><select id="thr-f-len">${[['', 'Any'], ['temp', 'Temporary'], ['perm', 'Permanent']].map(([v, l]) => opt(v, l, '')).join('')}</select></div>
          <div class="form-group"><label for="thr-f-q">Search</label><input type="search" id="thr-f-q" placeholder="IP address or reason"></div>
        </div>
        <div id="thr-bans">${skeletonHtml('table', 4)}</div>
      </div>`;
    loadWAFCard(canEditAll);
    loadWAFEvents();
    bindRequestTester(main, 'thr-t', () => Number((document.getElementById('thr-t-host') || {}).value) || 0);

    let hosts = [];
    const $ = (id) => document.getElementById(id);
    // The bans table only redraws on a user action; background checks light up Refresh
    // when the list changed, so rows never jump while someone reads or clicks them.
    let shown = null;
    let banPage = 0;
    const banKey = (list) => list.map((b) => `${b.id}:${b.expires_at || ''}:${b.unbanned_at || ''}`).join(',');
    const banMode = () => ($('thr-f-status').value === 'active' ? '' : '?history=1');
    const setRefresh = (on) => {
      const btn = $('thr-refresh');
      btn.disabled = !on;
      btn.classList.toggle('btn-primary', on);
      btn.classList.toggle('btn-secondary', !on);
    };
    const drawBans = () => {
      const el = $('thr-bans');
      const st = $('thr-f-status').value;
      const host = $('thr-f-host').value;
      const src = $('thr-f-source').value;
      const len = $('thr-f-len').value;
      const q = $('thr-f-q').value.trim().toLowerCase();
      const now = Date.now();
      const all = shown || [];
      const list = all.filter((b) => {
        const active = !b.unbanned_at && (!b.expires_at || new Date(b.expires_at).getTime() > now);
        return !(st === 'ended' && active)
          && (host === '' || String(b.host_id || 0) === host)
          && (!src || (b.source || 'auto') === src)
          && !(len === 'perm' && b.expires_at) && !(len === 'temp' && !b.expires_at)
          && (!q || `${b.ip} ${b.reason || ''} ${b.host_name || ''}`.toLowerCase().includes(q));
      });
      const per = 25;
      const pages = Math.max(1, Math.ceil(list.length / per));
      banPage = Math.min(banPage, pages - 1);
      const empty = all.length ? 'No bans match the filters.' : (st === 'active' ? 'No active bans.' : 'No bans recorded yet.');
      el.morphHTML = bansTableHtml(list.slice(banPage * per, (banPage + 1) * per), { canEdit: editable, extend: editable, nofilter: true, empty })
        + pagerHtml('thr-bans-pg', banPage, pages, list.length);
      bindBansTable(el, list, loadBans);
      bindMenus(el);
      bindPager(el, 'thr-bans-pg', (n) => { banPage = n; drawBans(); });
    };
    const loadSummary = async () => {
      const sum = await API.get('/api/threat/summary').catch(() => null);
      if (!sum || state.currentRoute !== 'threats') return;
      $('thr-tiles').morphHTML = threatTilesHtml(sum);
      const watch = ((sum.fail2ban || {}).watching || []);
      $('thr-watch').morphHTML = watch.length ? `<div class="table-wrap"><table><thead><tr><th>IP address</th><th>Host</th><th>Failures</th></tr></thead><tbody>
        ${watch.map((w) => `<tr><td class="mono">${esc(w.ip)}</td><td>${esc((sum.host_names || {})[w.host_id] || `#${w.host_id}`)}</td><td>${esc(w.failures)} of ${esc(w.max_retry)}</td></tr>`).join('')}
        </tbody></table></div>` : '<p class="muted">Nobody is close to a ban right now.</p>';
      csStatusLine(sum.crowdsec || {});
    };
    const loadBans = async () => {
      const [bans, hl] = await Promise.all([
        API.get(`/api/threat/bans${banMode()}`).catch((e) => { Toast.show(e.message, 'error'); return null; }),
        hosts.length ? Promise.resolve(hosts) : API.get('/api/hosts').catch(() => []),
      ]);
      if (state.currentRoute !== 'threats') return;
      hosts = hl || [];
      const hostSel = $('thr-ban-host');
      if (hostSel && hostSel.options.length <= 1) {
        hosts.filter((h) => h.type !== 'l4' && h.can_edit !== false).forEach((h) => hostSel.add(new window.Option(h.name, String(h.id))));
        if (!canEditAll) hostSel.remove(0);
      }
      if (bans) { shown = bans; setRefresh(false); drawBans(); }
      loadSummary();
    };
    const checkBans = async () => {
      loadSummary();
      const mode = banMode();
      const bans = await API.get(`/api/threat/bans${mode}`).catch(() => null);
      if (bans && shown && mode === banMode() && state.currentRoute === 'threats' && banKey(bans) !== banKey(shown)) setRefresh(true);
    };
    const csStatusLine = (cs) => {
      const s = $('thr-cs-status');
      if (!s) return;
      if (!cs.configured) { s.innerHTML = 'Not set up. Add the Local API URL and bouncer key on the <a href="#/threats/crowdsec">CrowdSec tab</a>.'; return; }
      const parts = [cs.bouncer_ok ? '<span class="badge badge-accent">Local API reachable</span>' : '<span class="badge badge-danger">Local API unreachable</span>'];
      if (cs.machine_ok) parts.push(`<strong>${esc(cs.decisions)}</strong> active local decisions`);
      else parts.push('Listing, banning and unbanning need a CrowdSec machine login (CrowdSec tab).');
      if (cs.error) parts.push(`<span class="form-error">${esc(cs.error)}</span>`);
      s.innerHTML = parts.join(' · ');
    };
    const loadCS = async () => {
      if (!csOk) { $('thr-cs-list').innerHTML = ''; return; }
      const el = $('thr-cs-list');
      el.innerHTML = '<p class="muted">Loading decisions...</p>';
      const sum = await API.get('/api/threat/summary?refresh=1').catch(() => null);
      if (sum) csStatusLine(sum.crowdsec || {});
      if (!sum || !sum.crowdsec || !sum.crowdsec.machine_ok) { el.innerHTML = ''; return; }
      try {
        const list = await API.get('/api/threat/crowdsec/decisions');
        el.innerHTML = list.length ? `<div class="table-wrap"><table class="bans-table"><thead><tr><th>Value</th><th>Scenario</th><th>Origin</th><th>Type</th><th>Time left</th><th></th></tr></thead><tbody>
          ${list.map((d) => `<tr data-id="${d.id}"><td class="mono">${esc(d.value)} <span class="muted small">${esc(d.scope)}</span>${d.country ? ` <span class="badge badge-muted">${esc(d.country)}</span>` : ''}</td>
            <td class="small">${esc(d.scenario)}</td><td class="small">${esc(d.origin)}</td><td class="small">${esc(d.type)}</td><td class="small">${esc(d.duration)}</td>
            <td>${editable || canUnban() ? '<button type="button" class="btn btn-secondary btn-sm btn-cs-del">Remove</button>' : ''}</td></tr>`).join('')}
          </tbody></table></div>` : '<p class="muted">No active local decisions. (Community blocklist entries are not listed.)</p>';
        el.querySelectorAll('.btn-cs-del').forEach((b) => {
          b.onclick = async () => {
            b.disabled = true;
            try { await API.post('/api/threat/crowdsec/unban', { id: Number(b.closest('tr').dataset.id) }); Toast.show('Decision removed', 'success'); loadCS(); } catch (e) { Toast.show(e.message, 'error'); b.disabled = false; }
          };
        });
      } catch (e) { el.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
    };

    $('thr-f-status').onchange = () => { banPage = 0; loadBans(); };
    ['thr-f-host', 'thr-f-source', 'thr-f-len'].forEach((id) => { $(id).onchange = () => { banPage = 0; drawBans(); }; });
    $('thr-f-q').oninput = () => { banPage = 0; drawBans(); };
    $('thr-refresh').onclick = loadBans;
    $('thr-cs-refresh').onclick = loadCS;
    bindBanForm(main, 'thr-ban', undefined, loadBans);
    $('thr-cs-lookup').onclick = async () => {
      const ip = $('thr-cs-lookup-ip').value.trim();
      const out = $('thr-cs-lookup-res');
      try {
        const r = await API.get(`/api/threat/crowdsec/lookup?ip=${encodeURIComponent(ip)}`);
        out.innerHTML = r.decisions.length
          ? `<div class="pending-banner"><strong>${esc(ip)}</strong> is blocked by CrowdSec: ${r.decisions.map((d) => `${esc(d.scenario || d.origin)} (${esc(d.duration)} left)`).join(', ')}
             ${editable || canUnban() ? '<button type="button" class="btn btn-secondary btn-sm" id="thr-cs-unban-ip">Unban this IP</button>' : ''}</div>`
          : `<div class="info-banner"><strong>${esc(ip)}</strong> has no CrowdSec ban decision.${r.whitelisted ? ' It is on the CrowdSec whitelist.' : ''}</div>`;
        const ub = document.getElementById('thr-cs-unban-ip');
        if (ub) ub.onclick = async () => {
          try { const res = await API.post('/api/threat/crowdsec/unban', { ip }); Toast.show(`Removed ${res.deleted} decision(s) for ${ip}`, 'success'); out.innerHTML = ''; loadCS(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      } catch (e) { out.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
    };
    const csBan = document.getElementById('thr-cs-ban');
    if (csBan) csBan.onclick = async () => {
      const ip = $('thr-cs-ban-ip').value.trim();
      if (!ip) { Toast.show('Enter an IP or range', 'error'); return; }
      try {
        await API.post('/api/threat/crowdsec/ban', { ip, duration: $('thr-cs-ban-dur').value, reason: $('thr-cs-ban-reason').value.trim() });
        Toast.show(`${ip} banned in CrowdSec`, 'success');
        $('thr-cs-ban-ip').value = '';
        loadCS();
      } catch (e) { Toast.show(e.message, 'error', 7000); }
    };
    await loadBans();
    loadCS();
    startPageTimer('threats', () => { if (!anyOverlayOpen()) checkBans(); });
  }

  function threatTilesHtml(sum) {
    const f = sum.fail2ban || {};
    const cs = sum.crowdsec || {};
    return `
      <div class="stat-card"><div class="stat-label">Active bans</div><div class="stat-value">${formatNum(f.active_bans || 0)}</div>
        <div class="stat-sub">${f.permanent_bans ? `${formatNum(f.permanent_bans)} permanent · ` : ''}${formatNum(sum.hosts_fail2ban || 0)} host(s) protected</div></div>
      <div class="stat-card"><div class="stat-label">Bans in the last 24h</div><div class="stat-value">${formatNum(f.bans_last_24h || 0)}</div>
        <div class="stat-sub">${formatNum(f.failures_total || 0)} failed requests counted</div></div>
      <div class="stat-card"><div class="stat-label">Requests from banned IPs</div><div class="stat-value">${formatNum(f.blocked_total || 0)}</div>
        <div class="stat-sub">Dropped since ${esc(relTime(f.since))}</div></div>
      <div class="stat-card"><div class="stat-label">CrowdSec</div><div class="stat-value">${cs.machine_ok ? formatNum(cs.decisions || 0) : (cs.configured ? (cs.bouncer_ok ? 'On' : 'Offline') : 'Off')}</div>
        <div class="stat-sub">${cs.machine_ok ? 'active local decisions' : (cs.configured ? (cs.bouncer_ok ? 'Local API reachable' : 'Local API unreachable') : 'not set up')} · ${formatNum(sum.hosts_crowdsec || 0)} host(s)</div></div>`;
  }

  // Dashboard summary card.
  // Country map widget: its time range and outcome are kept with the user's dashboard; read once an hour (or when the settings change).
  const DASH_MAP_RANGES = [['21600', '6 hours'], ['86400', '24 hours'], ['604800', '7 days'], ['2592000', '30 days']];
  function dashMapCfg() {
    const c = (state.dashCfg.settings || {})['g-country-map'] || {};
    return {
      range: DASH_MAP_RANGES.some(([k]) => k === c.range) ? c.range : '86400',
      outcome: REQ_OUTCOMES.some(([k]) => k === c.outcome) ? c.outcome : '',
    };
  }
  async function loadDashCountryMap(force) {
    if (!glVisible('g-country-map')) return;
    const box = document.querySelector('[data-g="g-country-map"]');
    const gear = document.querySelector('#gw-g-country-map .cm-gear');
    if (gear && !gear.cmBound) { gear.cmBound = true; gear.onclick = openDashMapSettings; }
    const cfg = dashMapCfg();
    const key = JSON.stringify(cfg);
    if (!force && box.cmKey === key && Date.now() - box.cmAt < 3600000) return;
    box.cmKey = key;
    box.cmAt = Date.now();
    let world;
    let data;
    try {
      [world, data] = await Promise.all([loadWorldMap(), API.get(`/api/requests/countries?${reqQuery({ range: cfg.range, outcome: cfg.outcome })}`)]);
    } catch (e) { box.cmKey = ''; box.innerHTML = `<p class="muted small">${esc(e.message)}</p>`; return; }
    if (!box.isConnected || box.cmKey !== key) return;
    if (!box.querySelector('.rq-map-svg')) {
      box.innerHTML = countryMapHtml(world);
      // The time range and outcome are shown only in the hover box, not on the widget.
      bindCountryMapTip(box, () => box.cmCounts || new Map(), () => {
        const c = dashMapCfg();
        return `Last ${(DASH_MAP_RANGES.find(([k]) => k === c.range) || [])[1]} · ${(REQ_OUTCOMES.find(([k]) => k === c.outcome) || [])[1]}`;
      });
    }
    box.cmCounts = shadeCountryMap(box, data.countries, isBlockedOutcome(cfg.outcome));
  }
  function openDashMapSettings() {
    const cfg = dashMapCfg();
    const ov = openOverlay('Map Settings', `<div class="form-group"><label for="cm-range">Time Range</label><select id="cm-range">${DASH_MAP_RANGES.map(([k, l]) => opt(k, l, cfg.range)).join('')}</select></div>
      <div class="form-group"><label for="cm-outcome">Outcome</label><select id="cm-outcome">${REQ_OUTCOMES.map(([k, l]) => opt(k, l, cfg.outcome)).join('')}</select></div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary cm-cancel">Cancel</button><button type="button" class="btn btn-primary cm-save">Save</button></div>`);
    ov.el.querySelector('.cm-cancel').onclick = () => ov.close();
    ov.el.querySelector('.cm-save').onclick = () => {
      saveDashCfg({ settings: { 'g-country-map': { range: ov.el.querySelector('#cm-range').value, outcome: ov.el.querySelector('#cm-outcome').value } } });
      ov.close();
      loadDashCountryMap(true);
    };
  }

  // Local DNS, Dynamic DNS and notification widgets: admin only, read every 30 seconds while one is shown.
  async function loadDashIntegrations() {
    if (!isAdmin() || !DASH_INT_WIDGETS.some(glVisible)) return;
    if (state.dashInt && Date.now() - state.dashIntAt < 30000) { renderGlanceWidgets(); return; }
    try { state.dashInt = await API.get('/api/dashboard/integrations'); state.dashIntAt = Date.now(); } catch { return; }
    renderGlanceWidgets();
  }
  function renderIntegrationWidgets(fill) {
    const d = state.dashInt;
    if (!d) return;
    const none = (text, href, link) => `<p class="muted small">${esc(text)} <a href="${href}">${esc(link)}</a></p>`;
    const ok = '<span class="badge badge-accent">OK</span>';
    const bad = (err) => `<span class="badge badge-danger" title="${esc(err)}">Failed</span>`;
    const when = (t) => (t ? timeHtml(t, relTime(t)) : '<span class="muted">never</span>');
    const ld = d.localdns || {};
    fill('g-localdns', () => ((ld.servers || []).length ? `<div class="gl-pair"><span><strong>${formatNum(ld.servers.reduce((n, x) => n + x.records, 0))}</strong> records kept</span>
        <span>${ld.servers.filter((x) => x.last_error).length ? `<strong class="gl-bad">${ld.servers.filter((x) => x.last_error).length}</strong> failing` : '<span class="gl-ok">all in sync</span>'}</span>
        ${ld.conflicts ? `<span class="muted small">${formatNum(ld.conflicts)} conflict${ld.conflicts === 1 ? '' : 's'}</span>` : ''}</div>
      ${ld.servers.map((x) => `<div class="gl-row"><div class="gl-row-head"><span class="small"><strong>${esc(x.name)}</strong>${x.enabled ? '' : ' <span class="badge badge-muted">Disabled</span>'}</span>
        <span class="small">${formatNum(x.records)} records · ${when(x.last_sync)} ${x.last_sync ? (x.last_error ? bad(x.last_error) : ok) : ''}</span></div></div>`).join('')}`
      : none('No DNS servers yet.', '#/dns/localdns', 'Add one')));
    const dd = d.ddns || {};
    const last = (dd.history || [])[0];
    fill('g-public-ip', () => (dd.ipv4 || dd.ipv6 ? `<div class="gl-big mono">${esc(dd.ipv4 || dd.ipv6)}</div>${dd.ipv4 && dd.ipv6 ? `<div class="mono small">${esc(dd.ipv6)}</div>` : ''}
        <div class="muted small">${last ? `changed ${relTime(last.time)}` : ''}</div>`
      : none('Not checked yet.', '#/dns/ddns', 'Dynamic DNS')));
    fill('g-ddns', () => ((dd.updaters || []).length ? dd.updaters.map((u) => `<div class="gl-row"><div class="gl-row-head"><span class="small"><strong>${esc(u.name)}</strong>${u.enabled ? '' : ' <span class="badge badge-muted">Disabled</span>'}</span>
        <span class="small">${formatNum(u.records)} record${u.records === 1 ? '' : 's'} · ${when(u.last_update)} ${u.last_error ? bad(u.last_error) : (u.last_update ? ok : '')}</span></div>
        ${u.last_ipv4 || u.last_ipv6 ? `<div class="muted small mono">${esc([u.last_ipv4, u.last_ipv6].filter(Boolean).join(' · '))}</div>` : ''}</div>`).join('')
      : none('No updaters yet.', '#/dns/ddns', 'Add one')));
    fill('g-ip-history', () => ((dd.history || []).length ? `<ul class="thr-ul">${dd.history.map((h) => `<li><span class="mono">${esc(h.new || 'none')}</span> <span class="muted small">from ${esc(h.old || 'none')} · IPv${h.family} · ${timeHtml(h.time, relTime(h.time))}</span></li>`).join('')}</ul>`
      : '<p class="muted small">No changes recorded yet.</p>'));
    const nt = d.notify || {};
    fill('g-notify', () => ((nt.recent || []).length ? `<ul class="thr-ul">${nt.recent.map((n) => `<li>${n.error ? bad(n.error) : ''} <strong>${esc(n.title || NOTIFY_SHORT[n.kind] || n.kind)}</strong>
        <span class="muted small">${esc(n.channel)} · ${esc(NOTIFY_SHORT[n.kind] || n.kind)} · ${timeHtml(n.time, relTime(n.time))}</span></li>`).join('')}</ul>`
      : (nt.channels ? '<p class="muted small">Nothing sent yet.</p>' : none('No notification channels yet.', '#/monitoring/notify', 'Add one'))));
    fill('g-notify-24h', () => `<div class="gl-tiles">${glTile('Sent', formatNum(nt.sent_24h || 0), `${formatNum(nt.enabled || 0)} of ${formatNum(nt.channels || 0)} channels on`)}
      ${glTile('Failed', nt.failed_24h ? `<span class="gl-bad">${formatNum(nt.failed_24h)}</span>` : '0', 'could not be delivered')}</div>`);
  }

  async function loadDashThreats() {
    const el = document.getElementById('dash-threats');
    if (!el) return;
    const sum = await API.get('/api/threat/summary').catch(() => null);
    if (!sum || state.currentRoute !== 'dashboard') return;
    const f = sum.fail2ban || {};
    const names = sum.host_names || {};
    const byHost = Object.entries(f.blocked_by_host || {}).map(([id, n]) => ({ name: names[id] || `#${id}`, n })).sort((a, b) => b.n - a.n).slice(0, 5);
    const top = (f.top_ips || []).slice(0, 5);
    const scen = ((sum.crowdsec || {}).by_scenario || []).slice(0, 5);
    const list = (title, rows, empty) => `<div class="top-card"><h4>${esc(title)}</h4>${rows.length ? `<ul class="thr-ul">${rows.join('')}</ul>` : `<p class="muted small">${esc(empty)}</p>`}</div>`;
    el.morphHTML = `
      <div class="stats-grid">${threatTilesHtml(sum)}</div>
      <div class="top-grid">
        ${list('Recent bans', (sum.recent_bans || []).slice(0, 5).map((b) => `<li><span class="mono">${esc(b.ip)}</span> <span class="muted small">${esc(b.host_id ? (b.host_name || names[b.host_id] || '') : 'all hosts')} · ${esc(relTime(b.created_at))}</span></li>`), 'No bans yet.')}
        ${list('Blocked requests by host', byHost.map((x) => `<li>${esc(x.name)} <strong>${formatNum(x.n)}</strong></li>`), 'Nothing blocked since start.')}
        ${list('Most banned IPs (24h)', top.map((x) => `<li><span class="mono">${esc(x.ip)}</span> <strong>${formatNum(x.bans)}</strong> ban(s)</li>`), 'No bans in the last day.')}
        ${scen.length ? list('CrowdSec decisions by scenario', scen.map((x) => `<li>${esc(x.key)} <strong>${formatNum(x.count)}</strong></li>`), '') : ''}
      </div>`;
  }

  // ========== Host statistics & health ==========
  function themeColor(name, fallback) {
    try { return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback; } catch { return fallback; }
  }
  // Chart colours come from the active theme's tokens (STYLEGUIDE.md: no literal colours).
  const CH = {
    get blue() { return themeColor('--info', '#338ced'); },
    get aqua() { return themeColor('--accent', '#00a888'); },
    get warn() { return themeColor('--warning', '#f18a59'); },
    get crit() { return themeColor('--danger', '#dc3c3d'); },
    get good() { return themeColor('--diff-add-ink', '#0aac23'); },
    get alt() { return themeColor('--brand-coral', '#a463d8'); },
    // Grid, axis and label colours follow the light or dark theme (CSS variables).
    get grid() { return themeColor('--ch-grid', '#303030'); },
    get axis() { return themeColor('--ch-axis', '#474747'); },
    get ink() { return themeColor('--ch-ink', '#9c9c9c'); },
  };
  const STAT_RANGES = [['hour', 'Last hour', 'per minute'], ['day', 'Last 24 hours', 'per hour'], ['quarter', 'Last 3 months', 'per day'], ['years', 'Last 2 years', 'per week']];

  function bucketLabel(t, res, long) {
    const d = new Date(t);
    const two = (n) => String(n).padStart(2, '0');
    const hm = `${two(d.getHours())}:${two(d.getMinutes())}`;
    const md = d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    if (res === 's') return `${hm}:${two(d.getSeconds())}`;
    if (res === 'm') return hm;
    if (res === 'h') return long ? `${md} ${hm}` : hm;
    if (res === 'd') return long ? d.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' }) : md;
    return long ? `Week of ${d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })}` : d.toLocaleDateString(undefined, { month: 'short', year: '2-digit' });
  }

  function niceMax(v) {
    if (v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
    return 10 * p;
  }

  // One-axis SVG chart: bars and/or lines over time buckets, with a hover tooltip.
  // series: [{ key|value(b), label, color, type: 'bar'|'line', stack? }]
  function timeChart(id, buckets, res, series, fmt, opts = {}) {
    const W = 760, H = opts.height || 170, L = 54, R = 10, T = 10, B = 24;
    const pw = W - L - R, ph = H - T - B;
    const n = buckets.length;
    const val = (s, b) => (s.value ? s.value(b) : b[s.key]);
    let max = opts.max || 0;
    if (!opts.max) {
      buckets.forEach((b) => {
        let stack = 0;
        series.forEach((s) => {
          const v = Number(val(s, b)) || 0;
          if (s.type === 'bar' && s.stack) stack += v; else max = Math.max(max, v);
        });
        max = Math.max(max, stack);
      });
      max = niceMax(max);
    }
    const y = (v) => T + ph - (Math.max(0, v) / max) * ph;
    const step = pw / n;
    const bw = Math.max(1, step - (step > 6 ? 2 : 0.5));
    const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const v = max * f;
      return `<line x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}" stroke="${f === 0 ? CH.axis : CH.grid}" stroke-width="1"/>
        <text x="${L - 6}" y="${(y(v) + 3.5).toFixed(1)}" text-anchor="end" class="ch-tick">${esc(fmt(v))}</text>`;
    }).join('');
    const every = Math.max(1, Math.ceil(n / 7));
    const xt = buckets.map((b, i) => (i % every === 0 ? `<text x="${(L + step * i + step / 2).toFixed(1)}" y="${H - 6}" text-anchor="middle" class="ch-tick">${esc(bucketLabel(b.t, res))}</text>` : '')).join('');
    let bars = '';
    const barSeries = series.filter((s) => s.type === 'bar');
    buckets.forEach((b, i) => {
      let base = 0;
      barSeries.forEach((s, si) => {
        const v = Number(val(s, b)) || 0;
        if (v <= 0) return;
        const y0 = y(base + v), y1 = y(base);
        const h = Math.max(1, y1 - y0 - (base > 0 ? 1 : 0));
        const r = si === barSeries.length - 1 || !s.stack ? Math.min(2, bw / 2) : 0;
        bars += `<path d="${roundTop(L + step * i + (step - bw) / 2, y1 - (base > 0 ? 1 : 0) - h, bw, h, r)}" fill="${s.color}"/>`;
        if (s.stack) base += v;
      });
    });
    const lines = series.filter((s) => s.type === 'line').map((s) => {
      let d = '';
      let pen = false;
      buckets.forEach((b, i) => {
        const raw = val(s, b);
        if (raw === null || raw === undefined || (s.skipZero && !raw)) { pen = false; return; }
        d += `${pen ? 'L' : 'M'}${(L + step * i + step / 2).toFixed(1)},${y(Number(raw)).toFixed(1)}`;
        pen = true;
      });
      return `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`;
    }).join('');
    const hits = buckets.map((b, i) => `<rect class="ch-hit" data-i="${i}" x="${(L + step * i).toFixed(1)}" y="${T}" width="${step.toFixed(2)}" height="${ph}" fill="transparent"/>`).join('');
    const legend = series.length > 1 ? `<div class="ch-legend">${series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.label)}</span>`).join('')}</div>` : '';
    return `<div class="ch-wrap" id="${id}">${legend}
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="ch-svg" role="img" aria-label="${esc(opts.title || '')}">
        ${grid}${xt}${bars}${lines}<line class="ch-cross" x1="0" x2="0" y1="${T}" y2="${T + ph}" stroke="${CH.ink}" stroke-width="1" visibility="hidden"/>${hits}
      </svg><div class="ch-tip hidden"></div></div>`;
  }
  function roundTop(x, y, w, h, r) {
    if (r <= 0 || h < r) return `M${x},${y}h${w}v${h}h${-w}z`;
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}z`;
  }
  function bindTimeChart(root, id, buckets, res, series, fmt) {
    const wrap = root.querySelector(`#${id}`);
    if (!wrap) return;
    // The data lives on the chart so a chart refreshed in place (morphHTML) keeps its
    // listeners, bound once per element, and shows the latest values.
    wrap.tcData = { buckets, res, series, fmt };
    const tip = wrap.querySelector('.ch-tip');
    const cross = wrap.querySelector('.ch-cross');
    const svg = wrap.querySelector('svg');
    const val = (s, b) => (s.value ? s.value(b) : b[s.key]);
    wrap.querySelectorAll('.ch-hit').forEach((r) => {
      if (r.tcBound) return;
      r.tcBound = true;
      r.addEventListener('mouseenter', () => {
        const cur = wrap.tcData;
        const b = cur.buckets[Number(r.dataset.i)];
        if (!b) return;
        const x = Number(r.getAttribute('x')) + Number(r.getAttribute('width')) / 2;
        cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
        tip.innerHTML = `<div class="ch-tip-t">${esc(bucketLabel(b.t, cur.res, true))}</div>${cur.series.map((s) => {
          const v = val(s, b);
          return `<div><i style="background:${s.color}"></i>${esc(s.label)} <strong>${v === null || v === undefined ? '–' : esc((s.fmt || cur.fmt)(v))}</strong></div>`;
        }).join('')}`;
        tip.classList.remove('hidden');
        const box = svg.getBoundingClientRect();
        const px = (x / 760) * box.width;
        tip.style.left = `${Math.min(Math.max(px + 12, 0), box.width - 190)}px`;
      });
    });
    if (svg.tcBound) return;
    svg.tcBound = true;
    svg.addEventListener('mouseleave', () => { tip.classList.add('hidden'); cross.setAttribute('visibility', 'hidden'); });
  }

  const pct = (v) => `${(Math.round(Number(v) * 10) / 10).toFixed(Number(v) >= 99.95 || Number(v) === 0 ? 0 : 1)}%`;
  function healthBadge(st, withText = true, noun = 'Backend') {
    // A host's overall state: its sign-in server down, or only a route's backend down.
    if (st && (st.overall === 'auth_down' || st.overall === 'partial') && st.state !== 'down') {
      const routes = (st.routes || []).filter((r) => r.state === 'down');
      const tip = st.overall === 'auth_down'
        ? `The sign-in server${st.auth_name ? ` ${st.auth_name}` : ''} is not responding, so visitors can't sign in to this site.`
        : `Down: ${routes.map((r) => `${r.path || '/'} (${r.target}${r.last_error ? `: ${r.last_error}` : ''})`).join('; ')}. The host's own backend is up.`;
      const label = st.overall === 'auth_down' ? 'Sign-in down' : 'Partial outage';
      return `<span class="badge badge-warning health-badge" data-overall="${st.overall}" title="${esc(tip)}">&#9888; ${label}</span>`;
    }
    if (!st || st.state === 'off' || !st.state) return withText ? '<span class="badge badge-muted" title="Health checks are off for this host">No health check</span>' : '';
    const map = { up: ['badge-accent', `${noun} up`], down: ['badge-danger', `${noun} down`], unknown: ['badge-muted', 'Checking…'] };
    let [cls, label] = map[st.state] || map.unknown;
    if (st.state === 'unknown' && st.failures > 0) { cls = 'badge-warning'; label = `Failing (${st.failures} check${st.failures === 1 ? '' : 's'})`; }
    const tip = `${st.mode.toUpperCase()} ${st.target}${st.checked_by === 'caddy' ? ' (checked by Caddy)' : ''}${st.last_error ? ` · ${st.last_error}` : ''}${st.last_check ? ` · checked ${relTime(st.last_check)}` : ''}`;
    const page = st.page_shown ? (st.page_applied ? ' · down page shown' : ' · down page needs Apply') : '';
    return `<span class="badge ${st.page_shown && !st.page_applied ? 'badge-warning' : cls} health-badge" title="${esc(tip)}${st.page_shown && !st.page_applied ? ' · Apply the configuration so Caddy can serve the down page.' : ''}">${st.state === 'down' ? '&#9888; ' : ''}${label}${page}</span>`;
  }

  async function openHostStats(host) {
    const ov = openOverlay(`Statistics: ${esc(host.name)}`, `
      <div class="tabs" id="st-ranges">${STAT_RANGES.map(([k, l]) => `<button type="button" class="tab-btn" data-range="${k}">${esc(l)}</button>`).join('')}</div>
      <div id="st-body"><p class="muted">Loading...</p></div>`, { xl: true });
    let current = 'day';
    let timer = null;
    const load = async () => {
      ov.$$('#st-ranges .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.range === current));
      let d;
      try { d = await API.get(`/api/hosts/${host.id}/stats?range=${current}`); } catch (e) {
        ov.$('#st-body').innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return;
      }
      if (!ov.el.isConnected) return;
      renderStatsBody(ov, host, d, load);
    };
    ov.$$('#st-ranges .tab-btn').forEach((b) => { b.onclick = () => { current = b.dataset.range; load(); }; });
    await load();
    timer = setInterval(() => { if (!ov.el.isConnected) { clearInterval(timer); return; } if (current === 'hour' || current === 'day') load(); }, 30000);
  }

  function renderStatsBody(ov, host, d, reload) {
    const t = d.total || {};
    const b = d.buckets || [];
    const res = d.res;
    const per = (STAT_RANGES.find((r) => r[0] === d.range) || [])[2] || '';
    const errs = (t.s4xx || 0) + (t.s5xx || 0);
    const errRate = t.requests ? (errs * 100) / t.requests : 0;
    const st = d.health || {};
    const hasHealth = b.some((x) => x.hc_ok + x.hc_fail > 0);
    const peak = b.reduce((m, x) => Math.max(m, x.requests), 0);
    const events = d.events || [];
    // Downtime in range from the outage events.
    const from = b.length ? new Date(b[0].t).getTime() : Date.now();
    let downMs = 0;
    const evAsc = [...events].reverse();
    let downStart = null;
    evAsc.forEach((e) => {
      const ts = Math.max(new Date(e.time).getTime(), from);
      if (e.state === 'down' && downStart === null) downStart = ts;
      if (e.state === 'up' && downStart !== null) { downMs += ts - downStart; downStart = null; }
    });
    if (downStart !== null) downMs += Date.now() - downStart;
    const outages = events.filter((e) => e.state === 'down' && new Date(e.time).getTime() >= from).length + (events.length && events[events.length - 1].state === 'down' && new Date(events[events.length - 1].time).getTime() < from ? 1 : 0);

    ov.$('#st-body').innerHTML = `
      <div class="st-head">
        <div>${healthBadge(st)} ${st.state && st.state !== 'off' ? `<span class="muted small">${esc(st.mode.toUpperCase())} ${esc(st.target)} · every ${esc(durText(st.interval_sec))}${st.last_ms ? ` · ${esc(formatMs(st.last_ms))}` : ''}${st.since ? ` · since ${esc(relTime(st.since))}` : ''}</span>` : ''}
          ${st.last_error ? `<div class="form-error small">${esc(st.last_error)}</div>` : ''}
          ${st.auth_name ? `<div class="small muted">Sign-in server ${esc(st.auth_name)}: <span class="${st.auth_state === 'down' ? 'text-danger' : ''}">${esc(st.auth_state || 'unknown')}</span></div>` : ''}
          ${(st.routes || []).map((r) => `<div class="small muted st-route">Route <span class="mono">${esc(r.path || '/')}</span> (${esc(r.target)}): <span class="${r.state === 'down' ? 'text-danger' : ''}">${esc(r.state)}</span>${r.last_error && r.state === 'down' ? ` · ${esc(r.last_error)}` : ''}</div>`).join('')}</div>
        <div class="btn-row">
          ${st.state && st.state !== 'off' ? '<button type="button" id="st-check" class="btn btn-secondary btn-sm">Check backend now</button>' : ''}
          ${d.can_edit ? '<button type="button" id="st-clear" class="btn btn-ghost btn-sm" title="Delete this host\'s stored history">Clear history</button>' : ''}
        </div>
      </div>
      <div class="stats-grid st-tiles">
        <div class="stat-card"><div class="stat-label">Requests</div><div class="stat-value">${formatNum(t.requests || 0)}</div><div class="stat-sub">peak ${formatNum(peak)} ${esc(per)}${t.down_reqs ? ` · ${formatNum(t.down_reqs)} down or maintenance page` : ''}</div></div>
        <div class="stat-card"><div class="stat-label">Errors</div><div class="stat-value">${esc(pct(errRate))}</div><div class="stat-sub">${formatNum(t.s4xx || 0)} client (4xx) · ${formatNum(t.s5xx || 0)} server (5xx)</div></div>
        <div class="stat-card"><div class="stat-label">Bandwidth</div><div class="stat-value">${formatBytes((t.bytes_out || 0) + (t.bytes_in || 0))}</div><div class="stat-sub">Out ${formatBytes(t.bytes_out)} · In ${formatBytes(t.bytes_in)}</div></div>
        <div class="stat-card"><div class="stat-label">Response time</div><div class="stat-value">${formatMs(t.avg_ms || 0)}</div><div class="stat-sub">average · slowest ${formatMs(t.max_ms || 0)}${t.ws_reqs ? ' · WebSockets excluded' : ''}</div></div>
        <div class="stat-card"><div class="stat-label">Open WebSockets</div><div class="stat-value">${d.ws_open === null || d.ws_open === undefined ? '–' : formatNum(d.ws_open)}</div><div class="stat-sub">${d.ws_open === null || d.ws_open === undefined ? 'not reported by this Caddy version' : 'connections to the upstreams'} · ${formatNum(t.ws_reqs || 0)} logged in this period</div></div>
        <div class="stat-card"><div class="stat-label">Backend uptime</div><div class="stat-value">${t.uptime === null || t.uptime === undefined ? '–' : esc(pct(t.uptime))}</div>
          <div class="stat-sub">${hasHealth ? `${outages} outage(s) · down ${esc(durText(downMs / 1000))}${t.hc_avg_ms ? ` · check ${esc(formatMs(t.hc_avg_ms))}` : ''}` : 'no health checks in this period'}</div></div>
      </div>
      ${t.requests || hasHealth ? '' : '<div class="info-banner">No traffic recorded for this period yet. History is collected from now on while CMDdy runs.</div>'}
      <div class="st-charts">
        <div class="st-chart"><h4>Requests <span class="muted small">${esc(per)}</span></h4>${timeChart('ch-req', b, res, [
          { value: (x) => x.requests - (x.down_reqs || 0), label: 'Served', color: CH.blue, type: 'bar', stack: true },
          { key: 'down_reqs', label: 'Down or maintenance page', color: CH.ink, type: 'bar', stack: true }], formatNum, { title: 'Requests' })}</div>
        <div class="st-chart"><h4>Errors <span class="muted small">${esc(per)}</span></h4>${timeChart('ch-err', b, res, [
          { key: 's4xx', label: '4xx client errors', color: CH.warn, type: 'bar', stack: true },
          { key: 's5xx', label: '5xx server errors', color: CH.crit, type: 'bar', stack: true }], formatNum, { title: 'Errors' })}</div>
        <div class="st-chart"><h4>Bandwidth <span class="muted small">${esc(per)}</span></h4>${timeChart('ch-bw', b, res, [
          { key: 'bytes_out', label: 'Sent', color: CH.blue, type: 'bar', stack: true },
          { key: 'bytes_in', label: 'Received', color: CH.aqua, type: 'bar', stack: true }], formatBytes, { title: 'Bandwidth' })}</div>
        <div class="st-chart"><h4>Response Time <span class="muted small">average ${esc(per)}</span></h4>${timeChart('ch-lat', b, res, [
          { value: (x) => (x.requests ? x.avg_ms : null), label: 'Average', color: CH.blue, type: 'line' }], (v) => (v ? formatMs(v) : '0'), { title: 'Response time' })}</div>
        <div class="st-chart"><h4>Backend Uptime <span class="muted small">share of passing health checks ${esc(per)}</span></h4>${hasHealth ? timeChart('ch-up', b, res, [
          { value: (x) => x.uptime, label: 'Uptime', color: CH.good, type: 'line' }], (v) => `${Math.round(v)}%`, { title: 'Uptime', max: 100, height: 130 }) : '<p class="muted small">Turn on a health check for this host (Health tab in the host editor) to track uptime.</p>'}</div>
      </div>
      <div class="settings-tabs st-list-tabs" role="tablist">
        <button type="button" class="tab-btn active" data-stl="main">Outages &amp; Errors</button>
        <button type="button" class="tab-btn" data-stl="ws">WebSockets${(d.ws_conns || []).length ? ` <span class="badge badge-muted">${(d.ws_conns || []).length}</span>` : ''}</button></div>
      <div class="st-lists hidden" data-stl-pane="ws">
        <div class="top-card st-ws-card"><h4>WebSocket Connections ${infoHtml('From the access log, newest first. Caddy logs a WebSocket when it closes (newer versions when it opens); the open count comes from Caddy metrics.')}</h4>${(d.ws_conns || []).length ? `<div class="table-wrap"><table><thead><tr><th>Client IP</th><th>Path</th><th>Duration</th><th>Logged</th></tr></thead><tbody>${d.ws_conns.map((c) => `<tr><td class="mono">${esc(c.client_ip || '')}</td><td class="mono small">${esc(c.path || '')}</td><td>${esc(durText(c.seconds || 0))}</td><td>${timeHtml(c.logged_at, relTime(c.logged_at))}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No WebSocket connections logged since CMDdy started.</p>'}</div>
      </div>
      <div class="st-lists" data-stl-pane="main">
        <div class="top-card"><h4>Backend Outages</h4>${events.length ? `<ul class="thr-ul">${events.slice(0, 15).map((e) => `<li><span>${e.state === 'down' ? '<span class="badge badge-danger">Down</span>' : '<span class="badge badge-accent">Up</span>'} <span class="small">${esc(e.detail || '')}</span></span><span class="muted small" title="${esc(formatTime(e.time))}">${esc(formatTime(e.time))}</span></li>`).join('')}</ul>` : '<p class="muted small">No outages recorded in this period.</p>'}</div>
        <div class="top-card"><h4>Recent Caddy Errors <span class="muted small">since start or last clear</span>${d.can_edit ? ' <button type="button" id="st-clear-err" class="btn btn-ghost btn-sm">Clear errors</button>' : ''}</h4>${(d.errors || []).length ? `<ul class="thr-ul">${d.errors.slice(0, 12).map((e) => `<li><span class="small"><span class="badge badge-danger">${esc(e.status || 'err')}</span> ${esc(e.message)}${e.count > 1 ? ` <span class="badge badge-muted">×${e.count}</span>` : ''}<br><span class="muted mono">${esc(e.method || '')} ${esc(e.uri || '')}</span></span><span class="muted small">${esc(relTime(e.time))}</span></li>`).join('')}</ul>` : '<p class="muted small">No errors logged.</p>'}</div>
        <div class="top-card"><h4>Top Server Error Paths <span class="muted small">5xx, since start</span></h4>${(d.err_paths || []).length ? `<ul class="thr-ul">${d.err_paths.map((p) => `<li><span class="mono small">${esc(p.path)}</span><span><span class="badge ${p.status >= 500 ? 'badge-danger' : 'badge-warning'}">${esc(p.status)}</span> <strong>${formatNum(p.count)}</strong></span></li>`).join('')}</ul>` : '<p class="muted small">No server errors (5xx).</p>'}</div>
      </div>
      <p class="muted small">While a backend is down, its failed requests are counted as "during outage" rather than as errors. Times are shown in your browser's time zone. Older history is condensed into hours, days and weeks (Monitoring → Statistics).</p>`;

    const charts = [
      ['ch-req', [{ value: (x) => x.requests - (x.down_reqs || 0), label: 'Served', color: CH.blue }, { key: 'down_reqs', label: 'Down or maintenance page', color: CH.ink }], formatNum],
      ['ch-err', [{ key: 's4xx', label: '4xx', color: CH.warn }, { key: 's5xx', label: '5xx', color: CH.crit }], formatNum],
      ['ch-bw', [{ key: 'bytes_out', label: 'Sent', color: CH.blue }, { key: 'bytes_in', label: 'Received', color: CH.aqua }], formatBytes],
      ['ch-lat', [{ value: (x) => (x.requests ? x.avg_ms : null), label: 'Average', color: CH.blue }, { value: (x) => (x.requests ? x.max_ms : null), label: 'Slowest', color: CH.ink }], formatMs],
      ['ch-up', [{ value: (x) => x.uptime, label: 'Uptime', color: CH.good, fmt: pct }, { value: (x) => (x.hc_ok ? x.hc_avg_ms : null), label: 'Check time', color: CH.blue, fmt: formatMs }, { value: (x) => x.hc_fail, label: 'Failed checks', color: CH.crit, fmt: formatNum }], pct],
    ];
    charts.forEach(([id, s, f]) => bindTimeChart(ov.el, id, b, res, s, f));
    ov.$$('.st-list-tabs .tab-btn').forEach((btn) => {
      btn.onclick = () => {
        ov.$$('.st-list-tabs .tab-btn').forEach((x) => x.classList.toggle('active', x === btn));
        ov.$$('[data-stl-pane]').forEach((p) => p.classList.toggle('hidden', p.dataset.stlPane !== btn.dataset.stl));
      };
    });
    const chk = ov.$('#st-check');
    if (chk) chk.onclick = async () => {
      chk.disabled = true;
      try { const s = await API.post(`/api/hosts/${host.id}/health/check`); Toast.show(s.state === 'up' ? 'Backend is up' : `Backend is ${s.state}: ${s.last_error || ''}`, s.state === 'up' ? 'success' : 'error', 6000); reload(); } catch (e) { Toast.show(e.message, 'error'); }
      chk.disabled = false;
    };
    const ce = ov.$('#st-clear-err');
    if (ce) ce.onclick = async () => {
      try { await API.post(`/api/hosts/${host.id}/errors/clear`); Toast.show('Error list cleared', 'success'); reload(); } catch (e) { Toast.show(e.message, 'error'); }
    };
    const clr = ov.$('#st-clear');
    if (clr) clr.onclick = async () => {
      if (!await confirmAction(`Delete all stored statistics for ${host.name}? This cannot be undone.`)) return;
      try { await API.del(`/api/hosts/${host.id}/stats`); Toast.show('History cleared', 'success'); reload(); } catch (e) { Toast.show(e.message, 'error'); }
    };
  }

  // Health check types per host kind (mirrors models.HealthModesFor on the server).
  const HEALTH_MODES = {
    http: ['', 'http', 'http_passive', 'tcp', 'ping', 'off'],
    l4_tcp: ['', 'l4_passive', 'tcp', 'ping', 'off'],
    l4_udp: ['', 'off', 'l4_passive'],
    route: ['', 'http', 'http_passive', 'tcp', 'ping', 'off'],
    global: ['tcp', 'http_passive', 'ping', 'off'],
  };
  const HEALTH_LABELS = {
    http: 'HTTP Active (Caddy requests a path)', http_passive: 'HTTP Passive (Caddy watches live traffic)',
    l4_passive: 'L4 Passive (Caddy watches live connections)', tcp: 'TCP Connect', ping: 'Ping', off: 'Off',
  };
  function healthKind(type, proto) {
    if (type !== 'l4') return 'http';
    return String(proto || '').toLowerCase() === 'udp' ? 'l4_udp' : 'l4_tcp';
  }
  // The global default check as a host kind gets it (mirrors health.ResolveMode).
  function hostDefaultHealthMode(kind, mode) {
    if (kind === 'l4_udp') return 'off';
    if (kind === 'l4_tcp' && mode === 'http_passive') return 'l4_passive';
    return mode || 'tcp';
  }
  // Shows the fields of the selected check type and only the types the kind allows.
  // prefix is "hh" (host) or "rh" (route); routes inherit the parent instead of a default.
  function syncHealthFields(root, prefix, kind, g) {
    const sel = root.querySelector(`#${prefix}-mode`);
    if (!sel) return;
    g = g || {};
    const allowed = HEALTH_MODES[kind] || HEALTH_MODES.http;
    Array.from(sel.options).forEach((o) => { o.hidden = !allowed.includes(o.value); o.disabled = o.hidden; });
    if (!allowed.includes(sel.value)) sel.value = '';
    const dm = hostDefaultHealthMode(kind, g.mode);
    const first = sel.querySelector('option[value=""]');
    if (first && kind !== 'route') first.textContent = `Inherit global (${HEALTH_LABELS[dm] || dm})`;
    const m = sel.value || (kind === 'route' ? '' : dm);
    const show = (cls, on) => root.querySelectorAll(`.${prefix}-${cls}`).forEach((el) => el.classList.toggle('hidden', !on));
    show('target', ['http', 'tcp', 'ping'].includes(m));
    show('http', m === 'http');
    show('timing', ['http', 'tcp', 'ping'].includes(m));
    show('passive', m === 'http_passive' || m === 'l4_passive');
    show('passive-http', m === 'http_passive');
    show('probe', m === 'tcp' || m === 'ping');
    const tl = root.querySelector(`#${prefix}-target-label`);
    const ti = root.querySelector(`#${prefix}-target`);
    if (tl && ti) {
      tl.innerHTML = m === 'http' ? 'Path <span class="muted small">(health_uri, required)</span>' : `Target <span class="muted small">(blank = the ${kind === 'route' ? 'route' : 'host'}'s upstream)</span>`;
      ti.placeholder = m === 'http' ? '/health or https://10.0.0.5:8443/health' : '10.0.0.5:8096';
      ti.required = m === 'http';
    }
    const d = { http: g.http_active, tcp: g.tcp, ping: g.ping }[m] || {};
    const iv = root.querySelector(`#${prefix}-interval`);
    const to = root.querySelector(`#${prefix}-timeout`);
    if (iv) { iv.placeholder = durStr(d.interval_sec || 30); iv.dataset.global = iv.placeholder; }
    if (to) { to.placeholder = durStr(d.timeout_sec || 5); to.dataset.global = to.placeholder; }
  }
  // The fields shared by the host's and a route's health check (prefix "hh" or "rh").
  function healthCheckFields(prefix, hh, g) {
    g = g || {};
    const a = g.http_active || {};
    const p = g.http_passive || {};
    const ga = (v) => `data-global="${esc(v)}"`;
    return `<div class="form-row ${prefix}-target"><div class="form-group"><label id="${prefix}-target-label">Target</label>
          <input type="text" id="${prefix}-target" value="${esc(hh.target || '')}"></div></div>
      <div class="form-row ${prefix}-http">
        <div class="form-group"><label>Expected status <span class="muted small">(health_status)</span></label>
          <input type="text" id="${prefix}-status" value="${esc(hh.expect_status || '')}" placeholder="${esc(a.expect_status || '2xx')}" ${ga(a.expect_status || '2xx')}></div>
      </div>
      <div class="form-row ${prefix}-timing">
        <div class="form-group"><label>Check every <span class="muted small">(health_interval)</span></label>
          ${durField(`${prefix}-interval`, hh.interval_sec || null, { placeholder: '30s', min: 5, max: 86400 })}</div>
        <div class="form-group"><label>Timeout <span class="muted small">(health_timeout)</span></label>
          ${durField(`${prefix}-timeout`, hh.timeout_sec || null, { placeholder: '5s', min: 1, max: 600 })}</div>
      </div>
      <div class="form-row ${prefix}-passive">
        <div class="form-group"><label>A failure counts for <span class="muted small">(fail_duration)</span></label>
          <input type="text" id="${prefix}-faildur" value="${esc(hh.fail_duration || '')}" placeholder="${esc(p.fail_duration || '30s')}" ${ga(p.fail_duration || '30s')}></div>
        <div class="form-group"><label>Failures before down <span class="muted small">(max_fails)</span></label>
          <input type="number" id="${prefix}-maxfails" min="1" max="100" value="${esc(hh.max_fails || '')}" placeholder="${esc(p.max_fails || 1)}" ${ga(p.max_fails || 1)}></div>
        <div class="form-group ${prefix}-passive-http"><label>Responses that count as failures <span class="muted small">(unhealthy_status)</span></label>
          <input type="text" id="${prefix}-unhealthy" value="${esc(hh.unhealthy_status || '')}" placeholder="${esc(p.unhealthy_status || '5xx')}" ${ga(p.unhealthy_status || '5xx')}></div>
      </div>
      <p class="muted small ${prefix}-http">Caddy sends the check to each upstream with the Host header set to the host's first domain. More options (expected body, headers) go in the Advanced (Code) tab.</p>
      <p class="muted small ${prefix}-passive">No probes are sent: Caddy marks an upstream down after failed requests or connections, for the duration above.</p>`;
  }
  function readHealthFields(root, prefix) {
    const v = (id) => (root.querySelector(id)?.value || '').trim();
    const mode = v(`#${prefix}-mode`);
    const out = { mode };
    if (mode === 'http' || mode === 'tcp' || mode === 'ping') {
      Object.assign(out, { target: v(`#${prefix}-target`), interval_sec: readDur(root, `${prefix}-interval`), timeout_sec: readDur(root, `${prefix}-timeout`) });
      if (mode === 'http') {
        if (!out.target) throw new Error('HTTP Active health checks need a path (health_uri), e.g. /health');
        out.expect_status = v(`#${prefix}-status`);
      }
    } else if (mode === 'http_passive' || mode === 'l4_passive') {
      Object.assign(out, { fail_duration: v(`#${prefix}-faildur`), max_fails: Number(v(`#${prefix}-maxfails`)) || 0 });
      if (mode === 'http_passive') out.unhealthy_status = v(`#${prefix}-unhealthy`);
    }
    return out;
  }

  // Host editor: Health tab.
  function healthTabHtml(h, gsH) {
    const hh = h.health || {};
    const g = gsH || {};
    const ga = (v) => `data-global="${esc(v)}"`;
    return `<fieldset class="fieldset"><legend>Backend health check</legend>
      <p class="muted">Checks that this host's backend answers and records the results in the host's statistics. HTTP and L4 checks run inside Caddy, so a backend going down or coming back needs no reload; TCP connect and ping are run by CMDdy. Blank fields use the defaults from <a href="#/monitoring/health">Monitoring &rarr; Health checks</a>.</p>
      <div class="form-row">
        <div class="form-group"><label>Check type</label>
          <select id="hh-mode">
            ${['', 'http', 'http_passive', 'l4_passive', 'tcp', 'ping', 'off'].map((m) => opt(m, m ? HEALTH_LABELS[m] : 'Inherit global', hh.mode || '')).join('')}
          </select></div>
      </div>
      ${healthCheckFields('hh', hh, g)}
      </fieldset>
      <fieldset class="fieldset http-only">
        <legend>"Backend down" page</legend>
        <div class="form-row">
          <div class="form-group"><label>Show the page</label>
            <select id="hh-page" ${ga(g.down_page ? 'on' : 'off')}>${opt('', `Global default (${g.down_page ? 'on' : 'off'})`, hh.down_page || '')}${opt('on', 'On', hh.down_page)}${opt('off', 'Off', hh.down_page)}</select></div>
          <div class="form-group hh-probe"><label>After the backend is down for</label>
            ${durField('hh-after', hh.down_after_sec > 0 ? hh.down_after_sec : null, { placeholder: durStr(g.down_after_sec ?? 120), max: 86400, attrs: ga(durStr(g.down_after_sec ?? 120)) })}</div>
        </div>
        <p class="muted small">While the backend is down, visitors get this page (HTTP 503) instead of a Caddy error. It switches back as soon as a check passes, without reloading Caddy. Changing the on/off setting needs an apply.</p>
      </fieldset>
      ${h.id ? `<div class="btn-row"><span id="hh-status-now">${healthBadge(null, false)}</span><button type="button" id="hh-check" class="btn btn-secondary btn-sm">Check now</button><span class="muted small">Uses the saved settings.</span></div>` : ''}`;
  }
  function readHealthTab(root) {
    const v = (id) => (root.querySelector(id)?.value || '').trim();
    return { ...readHealthFields(root, 'hh'), down_page: v('#hh-page'), down_after_sec: readDur(root, 'hh-after') };
  }

  // ========== Host export / import ==========
  // ========== Import from a Caddyfile or Nginx Proxy Manager ==========
  function openMigrationImport() {
    const ov = openOverlay('Import from another proxy', `
      <p class="muted">Bring existing sites over from a <strong>Caddyfile</strong> or <strong>Nginx Proxy Manager</strong>. You see every host before anything is saved. Imported hosts start disabled so you can check them, then enable them and Apply. Nothing in the source is changed.</p>
      <div class="form-row">
        <div class="form-group"><label>Import from</label>
          <select id="mi-kind"><option value="caddyfile">Caddyfile</option><option value="npm">Nginx Proxy Manager</option></select></div>
        <div class="form-group"><label>File <span class="muted small" id="mi-file-hint">(a Caddyfile)</span></label><input type="file" id="mi-file"></div>
      </div>
      <div class="form-group"><label>Or paste it</label><textarea id="mi-text" rows="8" class="code-input" placeholder="app.example.com {&#10;	reverse_proxy 192.168.1.20:8080&#10;}"></textarea></div>
      <div class="form-actions"><button type="button" class="btn btn-primary" id="mi-preview">Preview</button></div>
      <div id="mi-out"></div>`, { large: true });
    const $ = (s) => ov.el.querySelector(s);
    let fileB64 = '';
    const hint = () => {
      const npm = $('#mi-kind').value === 'npm';
      $('#mi-file-hint').textContent = npm ? '(NPM\'s data/database.sqlite, or JSON from its API)' : '(a Caddyfile)';
      $('#mi-text').placeholder = npm ? 'Paste the JSON from GET /api/nginx/proxy-hosts?expand=access_list,certificate, or choose database.sqlite above (it brings access lists and their users too).' : 'app.example.com {\n\treverse_proxy 192.168.1.20:8080\n}';
    };
    $('#mi-kind').onchange = hint;
    $('#mi-file').onchange = async () => {
      const f = $('#mi-file').files[0];
      fileB64 = '';
      if (!f) return;
      if (f.size > 20 * 1024 * 1024) { Toast.show('That file is larger than 20 MB', 'error'); return; }
      const buf = new Uint8Array(await f.arrayBuffer());
      if (/\.(sqlite|db)$/i.test(f.name) || (buf.length > 15 && String.fromCharCode(...buf.slice(0, 15)) === 'SQLite format 3')) $('#mi-kind').value = 'npm';
      let bin = '';
      for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
      fileB64 = window.btoa(bin);
      hint();
    };
    const body = () => ({ kind: $('#mi-kind').value, content: fileB64 ? '' : $('#mi-text').value, content_b64: fileB64 });
    $('#mi-preview').onclick = async () => {
      const out = $('#mi-out');
      out.innerHTML = '<p class="muted">Reading...</p>';
      let d;
      try { d = await API.post('/api/import/preview', body()); } catch (e) { out.innerHTML = `<p class="form-error">${esc(e.message)}</p>`; return; }
      const list = d.candidates || [];
      const okIdx = list.map((c, i) => (c.conflict || c.error ? -1 : i)).filter((i) => i >= 0);
      out.innerHTML = `${(d.warnings || []).map((w) => `<p class="muted small">${esc(w)}</p>`).join('')}
        <p><strong>${list.length}</strong> host${list.length === 1 ? '' : 's'} found, ${okIdx.length} can be imported.</p>
        <div class="table-wrap"><table><thead><tr><th><input type="checkbox" id="mi-all" checked title="Select all"></th><th>Host</th><th>Becomes</th><th>Notes</th></tr></thead><tbody>
        ${list.map((c, i) => {
          const h = c.host;
          const l4ports = (h.listeners || []).map((l) => l.port).join(',') || h.custom_ports;
          const l4ups = (h.upstreams || []).map((u) => `${u.host}:${u.port}`).join(', ') || `${h.dest_host}:${h.dest_port}`;
          const dest = h.type === 'reverse_proxy' ? `${h.dest_scheme}://${h.dest_host}:${h.dest_port}` : (h.type === 'static' ? h.root_dir : (h.type === 'l4' ? `${h.l4_protocol} ${l4ports} → ${l4ups}` : 'custom directives'));
          const extras = [c.access_list && `IP access list "${c.access_list.name}"`, c.basic_auth && `basic auth group "${c.basic_auth.name}"`,
            h.lan_only && 'LAN only', h.ip_match_type && `IP filter (${h.ip_match_not ? 'block' : 'allow'})`, h.load_balance && h.load_balance.policy && `load balancing: ${h.load_balance.policy}`].filter(Boolean);
          const bad = c.conflict || c.error;
          return `<tr class="${bad ? 'row-down' : ''}"><td>${bad ? '' : `<input type="checkbox" class="mi-sel" value="${i}" checked>`}</td>
            <td><strong>${esc(h.name)}</strong><div class="mono small">${esc(String(h.hostnames || '').split('\n').join(', '))}</div></td>
            <td><span class="badge badge-muted">${esc(TYPE_LABELS[h.type] || h.type)}</span> <span class="mono small">${esc(dest)}</span>${extras.length ? `<div class="small muted">+ ${extras.map(esc).join(', ')}</div>` : ''}${(c.routes || []).length ? `<div class="small muted">+ ${c.routes.length} path route${c.routes.length === 1 ? '' : 's'}: ${esc(c.routes.map((r) => r.path_matcher).join(', '))}</div>` : ''}</td>
            <td class="small">${bad ? `<span class="form-error">${esc(bad)}</span>` : ''}${(c.notes || []).map((n) => `<div class="muted">${esc(n)}</div>`).join('')}</td></tr>`;
        }).join('')}
        </tbody></table></div>
        <label class="toggle-label block"><input type="checkbox" id="mi-enable"> Enable the imported hosts right away <span class="muted small">(otherwise they start disabled)</span></label>
        <div class="form-actions"><button type="button" class="btn btn-primary" id="mi-apply" ${okIdx.length ? '' : 'disabled'}>Import selected hosts</button></div>`;
      $('#mi-all').onchange = (e) => ov.el.querySelectorAll('.mi-sel').forEach((c) => { c.checked = e.target.checked; });
      $('#mi-apply').onclick = async () => {
        const selected = [...ov.el.querySelectorAll('.mi-sel')].filter((c) => c.checked).map((c) => Number(c.value));
        if (!selected.length) { Toast.show('Select at least one host', 'info'); return; }
        try {
          const r = await API.post('/api/import/apply', { ...body(), selected, enable: $('#mi-enable').checked });
          Toast.show(`Imported ${r.created.length} host${r.created.length === 1 ? '' : 's'}${r.skipped.length ? `, skipped ${r.skipped.length}` : ''} (pending apply)`, r.skipped.length ? 'info' : 'success', 8000);
          if (r.skipped.length) showOutput('Skipped hosts', r.skipped.join('\n'));
          ov.close();
          afterHostChange();
        } catch (e) { Toast.show(e.message, 'error'); }
      };
    };
  }

  function importHostFiles() {
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.accept = '.json,application/json';
    inp.multiple = true;
    inp.onchange = async () => {
      const files = Array.from(inp.files || []);
      let ok = 0;
      const notes = [];
      for (const f of files) {
        try {
          const data = JSON.parse(await f.text());
          const res = await API.post('/api/hosts/import', data);
          for (const r of res.imported || []) {
            ok++;
            (r.warnings || []).forEach((w) => notes.push(`${r.host.name}: ${w}`));
          }
        } catch (e) {
          Toast.show(`${f.name}: ${e instanceof SyntaxError ? 'not a valid JSON file' : e.message}`, 'error', 8000);
        }
      }
      if (ok) {
        Toast.show(`Imported ${ok} host(s) (pending apply)`, 'success');
        if (notes.length) showOutput('Import notes', notes.join('\n'));
        afterHostChange();
      }
    };
    inp.click();
  }

  // ========== Certificate Center ==========
  const CERT_STATUS = {
    valid: ['badge-accent', 'Valid'],
    expiring: ['badge-warning', 'Renewing soon'],
    expired: ['badge-danger', 'Expired'],
  };
  const WILD_STATUS = {
    issued: ['badge-accent', 'Issued'],
    pending: ['badge-warning', 'Waiting for apply / issue'],
    needs_dns: ['badge-danger', 'Needs a DNS-01 provider'],
    disabled: ['badge-muted', 'Disabled'],
  };

  function daysLeftText(c) {
    const ms = new Date(c.not_after).getTime() - Date.now();
    const hours = Math.round(ms / 3600000);
    if (ms < 0) return `expired ${Math.max(1, Math.round(-ms / 86400000))} day(s) ago`;
    if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'} left${c.internal ? ' (short-lived, renewed automatically)' : ''}`;
    return `${Math.floor(ms / 86400000)} days left`;
  }

  // Import a certificate (Certificates > Imported certificates > + Import).
  function openCustomCertImport() {
    const ov = openOverlay('Import a certificate', `<form id="custom-form">
            <p class="muted small">Supported: a PEM certificate (<span class="mono">.pem</span>, <span class="mono">.crt</span>, <span class="mono">.cer</span>; <span class="mono">-----BEGIN CERTIFICATE-----</span>), optionally followed by its intermediate chain, and its unencrypted PEM private key (<span class="mono">.key</span>, <span class="mono">.pem</span>; RSA, ECDSA or Ed25519 in PKCS#1, PKCS#8 or SEC 1). DER files, PKCS#12 bundles (<span class="mono">.pfx</span>/<span class="mono">.p12</span>) and password-protected keys must be converted to PEM first, e.g. <span class="mono">openssl pkcs12 -in cert.pfx -nodes</span>.</p>
            <div class="form-group"><label for="custom-name">Name <button type="button" class="info-btn" data-info="Blank = the certificate's name" aria-label="More information" aria-expanded="false">&#9432;</button></label><input type="text" id="custom-name" maxlength="120"></div>
            <div class="form-row">
              <div class="form-group"><label for="custom-cert">Certificate (PEM)</label><textarea id="custom-cert" class="code-input" rows="6" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
                <input type="file" id="custom-cert-file" accept=".pem,.crt,.cer,.txt" aria-label="Upload the certificate file"></div>
              <div class="form-group"><label for="custom-key">Private Key (PEM)</label><textarea id="custom-key" class="code-input" rows="6" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
                <input type="file" id="custom-key-file" accept=".pem,.key,.txt" aria-label="Upload the private key file"></div>
            </div>
            <div class="modal-footer"><button type="button" class="btn btn-secondary" id="custom-cancel">Cancel</button><button type="submit" class="btn btn-primary">Import certificate</button></div>
</form>`, { large: true });
    [['custom-cert-file', 'custom-cert'], ['custom-key-file', 'custom-key']].forEach(([f, t]) => {
      const inp = ov.$(`#${f}`);
      inp.onchange = async () => { if (inp.files[0]) { ov.$(`#${t}`).value = await inp.files[0].text(); ov.$(`#${t}`).dispatchEvent(new Event('input', { bubbles: true })); } };
    });
    ov.$('#custom-cancel').onclick = ov.close;
    ov.$('#custom-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await API.post('/api/custom-certs', { name: ov.$('#custom-name').value.trim(), cert: ov.$('#custom-cert').value, key: ov.$('#custom-key').value });
        Toast.show('Certificate imported. Pick it in a host\'s Certificates & TLS tab.', 'success', 7000);
        ov.close();
        renderCerts();
      } catch (err) { Toast.show(err.message, 'error', 9000); }
    };
  }

  async function renderCerts() {
    const main = pageRoot('certs');
    main.innerHTML = '<div class="card"><p class="muted">Reading Caddy\'s certificate storage...</p></div>';
    let data;
    try { data = await API.get('/api/certs'); } catch (e) {
      main.innerHTML = `<div class="card"><p class="form-error">${esc(e.message)}</p></div>`;
      return;
    }
    const editor = canEditFeature('certs');
    const admin = isAdmin();
    const list = data.certificates || [];
    const wild = data.wildcards || [];
    const st = data.storage || {};
    // DNS-01 providers a wildcard can use (needs the TLS view permission; else only the default).
    const [dnsProvs, customs] = await Promise.all([API.get('/api/dns-providers').catch(() => []), API.get('/api/custom-certs').catch(() => [])]);
    const dnsDefault = dnsProvs.find((p) => p.default);
    const dnsProvOptions = (cur) => `<option value="0">Default${dnsDefault ? ` (${esc(dnsDefault.name)})` : ''}</option>${dnsProvs.filter((p) => !p.default).map((p) => `<option value="${p.id}" ${Number(cur) === p.id ? 'selected' : ''}>${esc(p.name)}${hasDNSModule(p.provider) ? '' : ' - plugin missing'}</option>`).join('')}`;
    const counts = { valid: 0, expiring: 0, expired: 0 };
    list.forEach((c) => { counts[c.status] = (counts[c.status] || 0) + 1; });

    main.innerHTML = `
      <div class="card" id="certs-inuse-card">
        <div class="card-header">
          <div><h3>Certificates in Use</h3>
            <p class="muted">What Caddy serves for each enabled HTTPS host right now. Checked every 10 minutes: if Caddy still serves an older certificate than a renewed one, or a host's certificate file was replaced, CMDdy reloads Caddy. A certificate that is close to expiry and isn't being renewed sends a notification.</p></div>
          ${editor ? '<button id="btn-certs-check" class="btn btn-secondary btn-sm">Check now</button>' : ''}
        </div>
        <div id="certs-inuse"><p class="muted">Loading...</p></div>
      </div>
      <div class="card" id="certs-storage-card">
        <div class="card-header">
          <div><h3>Certificate Storage</h3>
            <p class="muted small mono">${esc(st.dir || '')} <span class="badge badge-muted">${esc(st.source || '')}</span>${st.exists ? '' : ' <span class="badge badge-warning">not created yet</span>'}</p></div>
          <div class="btn-row">
            <span class="badge badge-accent">${counts.valid} valid</span>
            ${counts.expiring ? `<span class="badge badge-warning">${counts.expiring} renewing soon</span>` : ''}
            ${counts.expired ? `<span class="badge badge-danger">${counts.expired} expired</span>` : ''}
            <button id="btn-certs-refresh" class="btn btn-secondary btn-sm">Refresh</button>
          </div>
        </div>
        <p class="muted small">Caddy obtains and renews these automatically (renewal starts in the last third of a certificate's life). Caddy keeps them in the <span class="mono">caddy</span> folder inside the CMDdy data directory, so the whole setup moves with that folder.</p>
        ${editor ? `<form id="storage-form" class="form-row inline-form" style="margin-top:8px">
          <div class="form-group"><label>Storage Folder Override <button type="button" class="info-btn" data-info="Blank = data directory; changing it makes Caddy obtain new certificates" aria-label="More information" aria-expanded="false">&#9432;</button></label>
            <input type="text" id="cert-storage-dir" value="${esc(data.storage_dir_setting || '')}" placeholder="${esc(st.source === 'global settings' ? '' : st.dir || '')}"></div>
          <div><button type="submit" class="btn btn-secondary">Save</button></div>
        </form>` : ''}
      </div>

      <div class="card banner-holder" id="certs-wild-banners">${!data.dns_provider && !dnsProvs.length ? '<div class="tab-banners"><div class="pending-banner">No DNS-01 provider is configured yet, so wildcard certificates can\'t be issued. Add one on the <a href="#/certs/acme">ACME &amp; DNS-01</a> tab.</div></div>' : tabPluginBanners([data.dns_provider ? `dns:${data.dns_provider}` : '', ...wild.map((w) => (w.dns_provider_type ? `dns:${w.dns_provider_type}` : ''))])}</div>
      <div class="card" id="certs-wild-card">
        <div class="card-header">
          <div><h3>Wildcard Certificates</h3>
            <p class="muted">One <span class="mono">*.domain</span> certificate, issued with the DNS-01 challenge, shared by every host that is a direct subdomain (e.g. <span class="mono">app.example.com</span> under <span class="mono">*.example.com</span>). The bare domain (<span class="mono">example.com</span>) gets a certificate from the same DNS-01 provider too, unless a host serves it. Needs a DNS provider on the <a href="#/certs/acme">ACME &amp; DNS-01 tab</a> and its caddy-dns plugin in your build.</p></div>
        </div>
        ${editor ? `<form id="wild-form" class="form-row inline-form">
          <div class="form-group"><label>Domain</label><input type="text" id="wild-domain" required placeholder="example.com (gives *.example.com and example.com)"></div>
          <div class="form-group"><label>Notes (Optional)</label><input type="text" id="wild-notes" placeholder="What it's for"></div>
          <div class="form-group"><label for="wild-dns">DNS-01 Provider</label><select id="wild-dns" data-search>${dnsProvOptions(0)}</select></div>
          <div><button type="submit" class="btn btn-primary">Add wildcard certificate</button></div>
        </form>` : ''}
        ${wild.length === 0 ? '<p class="muted">No wildcard certificates yet.</p>' : `<div class="table-wrap"><table>
          <thead><tr><th>Certificate</th><th>Status</th><th>Hosts using it</th><th>Expires</th><th></th></tr></thead>
          <tbody>${wild.map((w) => {
            const [cls, label] = WILD_STATUS[w.status] || ['badge-muted', w.status];
            return `<tr>
              <td><span class="mono">*.${esc(w.domain)}</span>${w.notes ? `<div class="muted small">${esc(w.notes)}</div>` : ''}
                ${editor && dnsProvs.length > 1 ? `<div><select class="input-sm wild-dns" data-id="${w.id}" aria-label="DNS-01 provider for *.${esc(w.domain)}">${dnsProvOptions(w.dns_provider_id)}</select></div>` : `<div class="muted small">DNS-01: ${esc(w.dns_provider_name || (dnsDefault ? `${dnsDefault.name} (default)` : 'default'))}</div>`}</td>
              <td><span class="badge ${cls}">${esc(label)}</span></td>
              <td>${hostBadges3(w.hosts, '<span class="muted small">none yet</span>')}</td>
              <td class="nowrap">${esc(w.expires || '')}</td>
              <td class="nowrap">${editor ? `<button class="btn btn-secondary btn-sm wild-toggle" data-id="${w.id}" data-enabled="${w.enabled ? '1' : '0'}" data-notes="${esc(w.notes || '')}">${w.enabled ? 'Disable' : 'Enable'}</button>
                ${admin && w.cert_id ? `<button class="btn btn-warning btn-sm wild-renew" data-id="${esc(w.cert_id)}" data-subject="*.${esc(w.domain)}" title="Obtain a new certificate now">Renew</button>` : ''}
                <button class="btn btn-danger btn-sm wild-del" data-id="${w.id}" data-domain="${esc(w.domain)}" data-has-cert="${w.cert_id && admin ? '1' : ''}">Delete</button>` : ''}</td>
            </tr>`;
          }).join('')}</tbody></table></div>`}
        <p class="muted small" style="margin-top:8px">Changes here are pending until you apply. Subdomains without their own host get a 404 from the wildcard block.</p>
      </div>

      <div class="card" id="certs-custom-card">
        <div class="card-header"><div><h3>Imported Certificates</h3>
          <p class="muted">Certificates from an external source (your own CA, a purchased certificate...). Hosts use one by setting their certificate source to "Custom certificate". Caddy can't renew these: CMDdy sends a notification before one expires.</p></div>
          ${editor ? '<button type="button" class="btn btn-primary btn-sm" id="btn-custom-import">+ Import</button>' : ''}</div>
        ${customs.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Covers</th><th>Status</th><th>Expires</th><th>Hosts</th><th></th></tr></thead><tbody>${customs.map((c) => {
    const [cls, label] = CERT_STATUS[c.status] || ['badge-muted', c.status];
    return `<tr class="custom-cert-row" data-id="${c.id}"><td>${esc(c.name)}<div class="muted small">issued by ${esc(c.issuer || 'unknown')}</div></td>
            <td class="mono small">${esc((c.names || []).join(', ') || c.subject)}</td><td><span class="badge ${cls}">${esc(label)}</span></td>
            <td class="nowrap">${esc(formatTime(c.not_after))}</td>
            <td>${(c.hosts || []).length ? c.hosts.map((x) => `<span class="badge badge-muted">${esc(x.name)}</span>`).join(' ') : '<span class="muted">none</span>'}</td>
            <td>${editor ? `<button type="button" class="btn btn-danger btn-sm custom-del" data-id="${c.id}" data-name="${esc(c.name)}" ${(c.hosts || []).length ? 'disabled title="Used by a host: pick another certificate there first"' : ''}>Delete</button>` : ''}</td></tr>`;
  }).join('')}</tbody></table></div>` : '<p class="muted">No imported certificates.</p>'}
      </div>

      <div class="card" id="certs-list-card">
        <div class="card-header">
          <div><h3>Certificates in Storage</h3><p class="muted">${admin ? 'Every certificate in Caddy\'s storage.' : 'Certificates for the hosts you can see.'}</p></div>
          <input type="search" id="certs-filter" class="input-sm" placeholder="Filter by name, issuer or host...">
        </div>
        ${editor && list.length ? `<div class="bulk-bar" id="cert-bulk-bar">
          <label class="toggle-label"><input type="checkbox" id="cert-bulk-all"> <span id="cert-bulk-count">Select certificates for bulk actions</span></label>
          <span class="bulk-actions hidden" id="cert-bulk-actions">
            <div class="menu-wrap bulk-menu"><button type="button" class="btn btn-primary btn-sm menu-btn" aria-haspopup="true" aria-expanded="false" aria-controls="cert-bulk-menu">Bulk Actions &#9662;</button>
              <div class="menu-pop hidden" role="menu" id="cert-bulk-menu">
                <button type="button" role="menuitem" class="menu-item" data-cbulk="export" title="Download the certificate chains (no private keys) as a zip">Export .crt (zip)</button>
                ${admin ? `<div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item" data-cbulk="renew" title="Back up the selected certificates and have Caddy obtain new ones">Re-issue</button>
                <div class="menu-sep" role="separator"></div>
                <button type="button" role="menuitem" class="menu-item menu-danger" data-cbulk="delete">Delete</button>` : ''}
              </div></div>
            <button type="button" class="btn btn-ghost btn-sm" id="cert-bulk-clear">Clear selection</button>
          </span>
        </div>` : ''}
        ${list.length === 0 ? `<p class="muted">No certificates in storage yet. Caddy obtains them when a host with automatic HTTPS is applied and its DNS points here.</p>` : `<div class="table-wrap"><table class="certs-table">
          <thead><tr>${editor ? '<th class="col-sel"></th>' : ''}<th>Certificate</th><th>Issuer</th><th>Status</th><th>Expires</th><th>Hosts</th><th></th></tr></thead>
          <tbody>${list.map((c, ci) => {
            const [cls, label] = CERT_STATUS[c.status] || ['badge-muted', c.status || 'unknown'];
            const others = (c.names || []).filter((n) => n !== c.subject);
            const search = [c.subject, ...(c.names || []), c.issuer_name, ...(c.hosts || []).map((x) => x.name)].join(' ').toLowerCase();
            return `<tr class="cert-row" data-search="${esc(search)}">
              ${editor ? `<td class="col-sel"><input type="checkbox" class="cert-sel" data-id="${esc(c.id)}" aria-label="Select ${esc(c.subject)}"></td>` : ''}
              <td><span class="mono">${esc(c.subject)}</span>${c.wildcard ? ' <span class="badge badge-info">wildcard</span>' : ''}${c.staging ? ' <span class="badge badge-warning">staging</span>' : ''}
                ${others.length ? `<div class="muted small mono">+ ${others.map(esc).join(', ')}</div>` : ''}
                ${c.error ? `<div class="form-error small">${esc(c.error)}</div>` : ''}</td>
              <td>${esc(c.issuer_name)}<div class="muted small">${esc(c.key_type || '')}</div></td>
              <td><span class="badge ${cls}">${esc(label)}</span></td>
              <td class="nowrap">${c.not_after ? `${esc(formatTime(c.not_after))}<div class="muted small">${daysLeftText(c)}</div>` : ''}</td>
              <td>${hostBadges3(c.hosts, '<span class="muted small">no host</span>')}</td>
              <td class="nowrap row-actions" data-id="${esc(c.id)}" data-subject="${esc(c.subject)}" data-used="${(c.hosts || []).length}">
                <button class="btn btn-secondary btn-sm cert-info" data-id="${esc(c.id)}">Details</button>
                ${admin ? `<button class="btn btn-warning btn-sm cert-renew" data-id="${esc(c.id)}" data-subject="${esc(c.subject)}">Re-issue</button>` : ''}
                ${menuHtml(`cert-menu-${ci}`, [
                  { cls: 'cert-dl', label: 'Export .crt', title: 'Certificate chain (PEM)', part: 'cert' },
                  data.can_export_keys && c.has_key && { cls: 'cert-dl', label: 'Export .key', title: 'Private key (PEM)', part: 'key' },
                  data.can_export_keys && c.has_key && { cls: 'cert-dl', label: 'Export .pem', title: 'Chain + private key in one PEM file', part: 'pem' },
                  admin && { sep: true },
                  admin && { cls: 'cert-del', label: 'Delete', danger: true },
                ])}
              </td>
            </tr>`;
          }).join('')}</tbody></table></div>`}
      </div>

      <div class="card" id="certs-ca-card">
        <div class="card-header"><div><h3>Caddy Local CA</h3>
          <p class="muted">Signs certificates for hosts using "Internal CA". Install its root on your devices to trust them.</p></div>
          ${data.authority && data.authority.available ? '<button id="btn-ca-root" class="btn btn-secondary btn-sm">Export root certificate</button>' : ''}</div>
        ${data.authority && data.authority.available
          ? `<p><span class="mono">${esc(data.authority.subject)}</span> <span class="muted small">valid until ${esc(formatTime(data.authority.not_after))}</span></p>`
          : '<p class="muted">Not created yet. Caddy creates it the first time a host uses the internal CA.</p>'}
      </div>`;

    const INUSE_STATUS = { ok: ['badge-accent', 'OK'], renew_due: ['badge-muted', 'Renewing soon'], failing: ['badge-warning', 'Not renewing'], expired: ['badge-danger', 'Expired'], obtaining: ['badge-info', 'Obtaining'], not_issued: ['badge-danger', 'Not issued'] };
    const ISSUE_HINT = 'Check that the hostname points at this server and ports 80 and 443 reach Caddy (HTTP and TLS challenges), or that the DNS-01 provider credentials can edit the zone.';
    const noCert = (c) => !c.not_after || String(c.not_after).startsWith('0001');
    const issueCell = (c) => {
      if (c.last_error) return `<div class="cert-issue-error small" title="${esc(ISSUE_HINT)}"><strong>Caddy's last error</strong> <span class="muted">(${esc(formatTime(c.last_error_at))})</span>: <span class="mono">${esc(c.last_error)}</span></div>`;
      if (c.status === 'not_issued') return `<div class="muted small">Caddy has logged no attempt for this name. ${esc(ISSUE_HINT)}</div>`;
      return '';
    };
    // Long name lists (wildcards, many-name hosts) collapse to "N hostnames"; click lists them.
    const namesCell = (names, unit, mono) => {
      const list = names || [];
      if (list.length <= 3) return list.map((n) => (mono ? `<span class="mono">${esc(n)}</span>` : esc(n))).join(', ');
      return `<button type="button" class="badge badge-more" data-more="${esc(JSON.stringify(list))}"${mono ? ' data-mono' : ''} title="Show all ${list.length} ${unit}">${list.length} ${unit}</button>`;
    };
    const drawInUse = (d) => {
      const box = document.getElementById('certs-inuse');
      if (!box) return;
      const rows = (d && d.certs) || [];
      if (!rows.length) {
        box.innerHTML = `<p class="muted">${d && d.checked_at && !String(d.checked_at).startsWith('0001') ? 'No HTTPS certificates are in use.' : 'Not checked yet (the first check runs 2 minutes after start). Use Check now.'}</p>`;
        return;
      }
      const lifetime = (h) => (h >= 48 ? `${Math.round(h / 24)} days` : `${h} hours`);
      box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Hostnames</th><th>Status</th><th>Issuer</th><th>Expires</th><th>Lifetime</th><th>Renewal</th></tr></thead><tbody>
        ${rows.map((c) => { const [cls, label] = INUSE_STATUS[c.status] || ['badge-muted', c.status]; return `<tr>
          <td class="inuse-names">${namesCell(c.hostnames, 'hostnames', true)}${(c.hosts || []).length ? `<div class="muted small">${namesCell(c.hosts, 'hosts', false)}</div>` : ''}</td>
          <td><span class="badge ${cls}">${esc(label)}</span>${issueCell(c)}</td>
          <td class="small">${esc(c.issuer || '')}</td>
          <td class="nowrap">${noCert(c) ? '—' : esc(formatTime(c.not_after))}</td>
          <td class="nowrap">${noCert(c) ? '—' : esc(lifetime(c.lifetime_hours))}</td>
          <td class="small">${c.auto_renews ? 'Automatic (Caddy)' : `Certificate file${c.file ? `: <span class="mono">${esc(c.file)}</span>` : ''}; reloaded when replaced`}</td></tr>`; }).join('')}
        </tbody></table></div><p class="muted small">Last checked ${esc(formatTime(d.checked_at))}.</p>`;
    };
    API.get('/api/certs/in-use').then(drawInUse).catch(() => drawInUse(null));
    const chk = document.getElementById('btn-certs-check');
    if (chk) chk.onclick = async () => {
      chk.disabled = true;
      try { drawInUse(await API.post('/api/certs/check')); Toast.show('Certificates checked', 'success'); } catch (e) { Toast.show(e.message, 'error'); }
      chk.disabled = false;
    };
    document.getElementById('btn-certs-refresh').onclick = renderCerts;
    const filter = document.getElementById('certs-filter');
    if (filter) {
      filter.oninput = () => {
        const q = filter.value.trim().toLowerCase();
        document.querySelectorAll('.cert-row').forEach((r) => r.classList.toggle('hidden', Boolean(q) && !r.dataset.search.includes(q)));
        syncCertBulk();
      };
    }
    const byId = Object.fromEntries(list.map((c) => [c.id, c]));
    // Certificate details dialog. hosts overrides the certificate's own host list (the
    // wildcard table passes the hosts covered by the wildcard).
    const certDetails = (c, hosts) => {
      const hl = hosts || c.hosts || [];
      const ov = openOverlay(`Certificate: ${c.subject}`, `
          <div class="kv-grid">
            <span>Names</span><span class="mono">${(c.names || []).map(esc).join('<br>')}</span>
            ${c.issuer_name || c.issuer ? `<span>Issuer</span><span>${esc(c.issuer_name || '')} <span class="muted small mono">(${esc(c.issuer || '')})</span></span>` : ''}
            ${c.not_before ? `<span>Valid from</span><span>${esc(formatTime(c.not_before))}</span>` : ''}
            ${c.not_after ? `<span>Valid until</span><span>${esc(formatTime(c.not_after))} (${esc(daysLeftText(c))})</span>` : (c.expires ? `<span>Expires</span><span>${esc(c.expires)}</span>` : '')}
            ${c.status_label ? `<span>Status</span><span>${c.status_label}</span>` : ''}
            ${c.serial ? `<span>Key</span><span>${esc(c.key_type || '')}${c.has_key ? '' : ' <span class="badge badge-warning">no key in storage</span>'}</span>
            <span>Serial</span><span class="mono small">${esc(c.serial)}</span>
            <span>SHA-256</span><span class="mono small wrap-any">${esc((c.fingerprint || '').replace(/(..)(?!$)/g, '$1:'))}</span>
            <span>Chain</span><span>${c.chain_length} certificate${c.chain_length === 1 ? '' : 's'}</span>` : ''}
            <span>Hosts${hl.length ? ` (${hl.length})` : ''}</span><span class="badge-list">${hl.map((x) => `<span class="badge badge-muted">${esc(x.name)}</span>`).join(' ') || '<span class="muted">none</span>'}</span>
            ${c.id ? `<span>Stored in</span><span class="mono small wrap-any">${esc(`${st.dir}/certificates/${c.id}`)}</span>` : '<span>Stored in</span><span class="muted">Not in storage yet (Caddy obtains it after the next apply)</span>'}
          </div>
          <div class="modal-footer"><button type="button" class="btn btn-secondary" id="ci-close">Close</button></div>`);
      ov.$('#ci-close').onclick = ov.close;
    };
    main.querySelectorAll('.cert-info').forEach((b) => {
      b.onclick = () => certDetails(byId[b.dataset.id]);
    });
    bindMenus(main);
    const rowData = (b) => (b.dataset.id ? b.dataset : b.closest('.row-actions').dataset);
    main.querySelectorAll('.cert-dl').forEach((b) => {
      b.onclick = async () => {
        const c = byId[rowData(b).id];
        const ext = { cert: 'crt', key: 'key', pem: 'pem' }[b.dataset.part];
        if (b.dataset.part !== 'cert' && !await confirmAction('This file contains the private key. Keep it secret. Download it?')) return;
        try { await API.download(`/api/certs/download?id=${encodeURIComponent(c.id)}&part=${b.dataset.part}`, `${c.name}.${ext}`); } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
    // Imported certificates: a chosen file fills its text box.
    const importBtn = document.getElementById('btn-custom-import');
    if (importBtn) importBtn.onclick = () => openCustomCertImport();
    main.querySelectorAll('.custom-del').forEach((b) => {
      b.onclick = async () => {
        if (!await confirmAction(`Delete the imported certificate "${b.dataset.name}"? Its files are removed.`)) return;
        try { await API.del(`/api/custom-certs/${b.dataset.id}`); Toast.show('Certificate deleted', 'success'); renderCerts(); } catch (err) { Toast.show(err.message, 'error'); }
      };
    });
    main.querySelectorAll('.cert-del').forEach((b) => {
      b.onclick = async () => {
        const d = rowData(b);
        const used = Number(d.used) > 0;
        if (!await confirmAction(`Delete the certificate ${d.subject}? It is moved to data/cert-backups.${used ? ' Hosts still use it: Caddy obtains a new one when it next restarts.' : ''}`)) return;
        try { await API.del(`/api/certs?id=${encodeURIComponent(d.id)}`); Toast.show('Certificate deleted (backup kept)', 'success'); renderCerts(); } catch (e) { Toast.show(e.message, 'error'); }
      };
    });
    // Bulk actions on the selected certificates (visible rows only for "select all").
    const certSel = new Set();
    const syncCertBulk = () => {
      const n = certSel.size;
      const cnt = document.getElementById('cert-bulk-count');
      if (!cnt) return;
      cnt.textContent = n ? `${n} selected` : 'Select certificates for bulk actions';
      document.getElementById('cert-bulk-actions').classList.toggle('hidden', n === 0);
      const vis = [...main.querySelectorAll('.cert-row:not(.hidden) .cert-sel')];
      const all = document.getElementById('cert-bulk-all');
      all.checked = vis.length > 0 && vis.every((x) => x.checked);
      all.indeterminate = !all.checked && vis.some((x) => x.checked);
    };
    main.querySelectorAll('.cert-sel').forEach((cb) => {
      cb.onchange = () => { if (cb.checked) certSel.add(cb.dataset.id); else certSel.delete(cb.dataset.id); syncCertBulk(); };
    });
    const bulkAll = document.getElementById('cert-bulk-all');
    if (bulkAll) {
      bulkAll.onchange = () => {
        main.querySelectorAll('.cert-row:not(.hidden) .cert-sel').forEach((cb) => { cb.checked = bulkAll.checked; if (cb.checked) certSel.add(cb.dataset.id); else certSel.delete(cb.dataset.id); });
        syncCertBulk();
      };
      document.getElementById('cert-bulk-clear').onclick = () => { certSel.clear(); main.querySelectorAll('.cert-sel').forEach((cb) => { cb.checked = false; }); syncCertBulk(); };
      main.querySelectorAll('[data-cbulk]').forEach((b) => {
        b.onclick = async () => {
          const ids = [...certSel];
          const action = b.dataset.cbulk;
          if (!ids.length) return;
          if (action === 'export') {
            try {
              const res = await fetch('/api/certs/bulk', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, ids }) });
              if (!res.ok) { const d = await res.json().catch(() => ({})); throw new Error(d.error || `Export failed (${res.status})`); }
              const url = URL.createObjectURL(await res.blob());
              const a = document.createElement('a'); a.href = url; a.download = 'certificates.zip';
              document.body.appendChild(a); a.click(); a.remove();
              setTimeout(() => URL.revokeObjectURL(url), 2000);
            } catch (e) { Toast.show(e.message, 'error'); }
            return;
          }
          const names = ids.map((id) => (byId[id] ? byId[id].subject : id)).join('\n');
          const running = state.lastStatus && state.lastStatus.running;
          const msg = action === 'renew'
            ? `Re-issue ${ids.length} certificate(s)? They are moved to data/cert-backups${running ? ' and Caddy restarts once to obtain new ones (sites are briefly unavailable)' : ''}. Watch Let's Encrypt rate limits.\n\n${names}`
            : `Delete ${ids.length} certificate(s)? They are moved to data/cert-backups. Hosts that still use one get a new one when Caddy next restarts.\n\n${names}`;
          if (!await confirmAction(msg)) return;
          try {
            const r = await API.post('/api/certs/bulk', { action, ids, restart: true });
            const failed = Object.keys(r.failed || {}).length;
            Toast.show(`${r.done} certificate(s) ${action === 'renew' ? 're-issued' : 'deleted'} (backups kept)${r.restarted ? '; Caddy restarted' : ''}${failed ? `; ${failed} failed` : ''}`, failed ? 'warning' : 'success', 8000);
            setTimeout(renderCerts, action === 'renew' ? 1500 : 0);
          } catch (e) { Toast.show(e.message, 'error', 9000); }
        };
      });
    }
    main.querySelectorAll('.cert-renew, .wild-renew').forEach((b) => {
      b.onclick = async () => {
        const running = state.lastStatus && state.lastStatus.running;
        if (!await confirmAction(`Re-issue ${b.dataset.subject}? The current certificate is moved to data/cert-backups${running ? ' and Caddy restarts to obtain a new one (sites are briefly unavailable)' : ''}. Watch Let's Encrypt rate limits.`)) return;
        b.disabled = true;
        try {
          const res = await API.post('/api/certs/renew', { id: b.dataset.id, restart: true });
          Toast.show(res.restarted ? 'Old certificate backed up; Caddy restarted and is obtaining a new one.' : 'Old certificate backed up. Caddy obtains a new one when it next starts.', 'success', 8000);
          setTimeout(renderCerts, 1500);
        } catch (e) { Toast.show(e.message, 'error', 9000); b.disabled = false; }
      };
    });
    const caBtn = document.getElementById('btn-ca-root');
    if (caBtn) caBtn.onclick = async () => { try { await API.download('/api/certs/ca-root', 'caddy-local-root.crt'); } catch (e) { Toast.show(e.message, 'error'); } };

    const wf = document.getElementById('wild-form');
    if (wf) {
      wf.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await API.post('/api/wildcards', { domain: document.getElementById('wild-domain').value.trim(), notes: document.getElementById('wild-notes').value.trim(), enabled: true, dns_provider_id: Number(document.getElementById('wild-dns').value) || 0 });
          Toast.show('Wildcard certificate added (pending apply)', 'success');
          refreshTopbarStatus();
          renderCerts();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
    }
    main.querySelectorAll('.wild-dns').forEach((sel) => {
      sel.onchange = async () => {
        try {
          await API.put(`/api/wildcards/${sel.dataset.id}`, { dns_provider_id: Number(sel.value) || 0 });
          Toast.show('DNS-01 provider changed (pending apply)', 'success');
          refreshTopbarStatus();
          renderCerts();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
    });
    main.querySelectorAll('.wild-toggle').forEach((b) => {
      b.onclick = async () => {
        try {
          await API.put(`/api/wildcards/${b.dataset.id}`, { enabled: b.dataset.enabled !== '1', notes: b.dataset.notes });
          refreshTopbarStatus();
          renderCerts();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
    });
    main.querySelectorAll('.wild-del').forEach((b) => {
      b.onclick = async () => {
        const withCert = b.dataset.hasCert === '1';
        if (!await confirmAction(`Delete the wildcard certificate *.${b.dataset.domain}? Hosts under it go back to their own certificates after the next apply.${withCert ? ' The issued certificate is moved to data/cert-backups.' : ''}`)) return;
        try { await API.del(`/api/wildcards/${b.dataset.id}${withCert ? '?certificate=1' : ''}`); refreshTopbarStatus(); renderCerts(); } catch (err) { Toast.show(err.message, 'error'); }
      };
    });
    const sf = document.getElementById('storage-form');
    if (sf) {
      sf.onsubmit = async (e) => {
        e.preventDefault();
        const dir = document.getElementById('cert-storage-dir').value.trim();
        if (!await confirmAction(dir ? `Use ${dir} as Caddy's certificate storage? Caddy will obtain new certificates there after the next apply (existing ones stay where they are).` : 'Go back to Caddy\'s default storage folder?')) return;
        try {
          await API.put('/api/settings', { storage_dir: dir });
          Toast.show('Storage folder saved (pending apply)', 'success');
          refreshTopbarStatus();
          renderCerts();
        } catch (err) { Toast.show(err.message, 'error'); }
      };
    }
  }

  // ========== Country picker (GeoIP) ==========
  const COUNTRY_DATA = 'AD:Andorra|AE:United Arab Emirates|AF:Afghanistan|AG:Antigua & Barbuda|AI:Anguilla|AL:Albania|AM:Armenia|AO:Angola|AQ:Antarctica|AR:Argentina|AS:American Samoa|AT:Austria|AU:Australia|AW:Aruba|AX:Åland Islands|AZ:Azerbaijan|BA:Bosnia & Herzegovina|BB:Barbados|BD:Bangladesh|BE:Belgium|BF:Burkina Faso|BG:Bulgaria|BH:Bahrain|BI:Burundi|BJ:Benin|BL:St. Barthélemy|BM:Bermuda|BN:Brunei|BO:Bolivia|BQ:Caribbean Netherlands|BR:Brazil|BS:Bahamas|BT:Bhutan|BV:Bouvet Island|BW:Botswana|BY:Belarus|BZ:Belize|CA:Canada|CC:Cocos (Keeling) Islands|CD:Congo - Kinshasa|CF:Central African Republic|CG:Congo - Brazzaville|CH:Switzerland|CI:Côte d’Ivoire|CK:Cook Islands|CL:Chile|CM:Cameroon|CN:China|CO:Colombia|CR:Costa Rica|CU:Cuba|CV:Cape Verde|CW:Curaçao|CX:Christmas Island|CY:Cyprus|CZ:Czechia|DE:Germany|DJ:Djibouti|DK:Denmark|DM:Dominica|DO:Dominican Republic|DZ:Algeria|EC:Ecuador|EE:Estonia|EG:Egypt|EH:Western Sahara|ER:Eritrea|ES:Spain|ET:Ethiopia|FI:Finland|FJ:Fiji|FK:Falkland Islands|FM:Micronesia|FO:Faroe Islands|FR:France|GA:Gabon|GB:United Kingdom|GD:Grenada|GE:Georgia|GF:French Guiana|GG:Guernsey|GH:Ghana|GI:Gibraltar|GL:Greenland|GM:Gambia|GN:Guinea|GP:Guadeloupe|GQ:Equatorial Guinea|GR:Greece|GS:South Georgia & South Sandwich Islands|GT:Guatemala|GU:Guam|GW:Guinea-Bissau|GY:Guyana|HK:Hong Kong SAR China|HM:Heard & McDonald Islands|HN:Honduras|HR:Croatia|HT:Haiti|HU:Hungary|ID:Indonesia|IE:Ireland|IL:Israel|IM:Isle of Man|IN:India|IO:British Indian Ocean Territory|IQ:Iraq|IR:Iran|IS:Iceland|IT:Italy|JE:Jersey|JM:Jamaica|JO:Jordan|JP:Japan|KE:Kenya|KG:Kyrgyzstan|KH:Cambodia|KI:Kiribati|KM:Comoros|KN:St. Kitts & Nevis|KP:North Korea|KR:South Korea|KW:Kuwait|KY:Cayman Islands|KZ:Kazakhstan|LA:Laos|LB:Lebanon|LC:St. Lucia|LI:Liechtenstein|LK:Sri Lanka|LR:Liberia|LS:Lesotho|LT:Lithuania|LU:Luxembourg|LV:Latvia|LY:Libya|MA:Morocco|MC:Monaco|MD:Moldova|ME:Montenegro|MF:St. Martin|MG:Madagascar|MH:Marshall Islands|MK:North Macedonia|ML:Mali|MM:Myanmar (Burma)|MN:Mongolia|MO:Macao SAR China|MP:Northern Mariana Islands|MQ:Martinique|MR:Mauritania|MS:Montserrat|MT:Malta|MU:Mauritius|MV:Maldives|MW:Malawi|MX:Mexico|MY:Malaysia|MZ:Mozambique|NA:Namibia|NC:New Caledonia|NE:Niger|NF:Norfolk Island|NG:Nigeria|NI:Nicaragua|NL:Netherlands|NO:Norway|NP:Nepal|NR:Nauru|NU:Niue|NZ:New Zealand|OM:Oman|PA:Panama|PE:Peru|PF:French Polynesia|PG:Papua New Guinea|PH:Philippines|PK:Pakistan|PL:Poland|PM:St. Pierre & Miquelon|PN:Pitcairn Islands|PR:Puerto Rico|PS:Palestinian Territories|PT:Portugal|PW:Palau|PY:Paraguay|QA:Qatar|RE:Réunion|RO:Romania|RS:Serbia|RU:Russia|RW:Rwanda|SA:Saudi Arabia|SB:Solomon Islands|SC:Seychelles|SD:Sudan|SE:Sweden|SG:Singapore|SH:St. Helena|SI:Slovenia|SJ:Svalbard & Jan Mayen|SK:Slovakia|SL:Sierra Leone|SM:San Marino|SN:Senegal|SO:Somalia|SR:Suriname|SS:South Sudan|ST:São Tomé & Príncipe|SV:El Salvador|SX:Sint Maarten|SY:Syria|SZ:Eswatini|TC:Turks & Caicos Islands|TD:Chad|TF:French Southern Territories|TG:Togo|TH:Thailand|TJ:Tajikistan|TK:Tokelau|TL:Timor-Leste|TM:Turkmenistan|TN:Tunisia|TO:Tonga|TR:Türkiye|TT:Trinidad & Tobago|TV:Tuvalu|TW:Taiwan|TZ:Tanzania|UA:Ukraine|UG:Uganda|UM:U.S. Outlying Islands|US:United States|UY:Uruguay|UZ:Uzbekistan|VA:Vatican City|VC:St. Vincent & Grenadines|VE:Venezuela|VG:British Virgin Islands|VI:U.S. Virgin Islands|VN:Vietnam|VU:Vanuatu|WF:Wallis & Futuna|WS:Samoa|YE:Yemen|YT:Mayotte|ZA:South Africa|ZM:Zambia|ZW:Zimbabwe';
  let regionNames = null;
  try { regionNames = new Intl.DisplayNames([navigator.language || 'en'], { type: 'region' }); } catch { /* English names only */ }
  const COUNTRIES = COUNTRY_DATA.split('|').map((e) => {
    const [code, name] = e.split(':');
    let label = name;
    try { label = (regionNames && regionNames.of(code)) || name; } catch { /* keep English */ }
    return { code, name: label, en: name };
  }).sort((a, b) => a.name.localeCompare(b.name));
  const countryName = (code) => (COUNTRIES.find((c) => c.code === code) || { name: code }).name;
  const flagOf = (code) => (/^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map((ch) => 0x1F1E6 + ch.charCodeAt(0) - 65)) : '');

  function countryPickerHtml(id, value) {
    const sel = String(value || '').toUpperCase().split(/[\s,]+/).filter(Boolean);
    // Keep codes that are not in the list (e.g. typed by hand earlier) so saving doesn't drop them.
    const list = COUNTRIES.concat(sel.filter((c) => !COUNTRIES.some((x) => x.code === c)).map((c) => ({ code: c, name: c, en: c })));
    return `<div class="country-picker" id="${id}-picker">
      <input type="hidden" id="${id}" value="${esc(sel.join(','))}">
      <div class="cp-anchor">
      <button type="button" class="cp-toggle input-like"><span class="cp-summary"></span><span class="cp-caret">&#9662;</span></button>
      <div class="cp-panel hidden">
        <input type="search" class="cp-search" placeholder="Search by country name or code (e.g. Canada or CA)" autocomplete="off">
        <div class="cp-tools"><span class="muted small cp-count"></span><button type="button" class="btn btn-ghost btn-xs cp-clear">Clear all</button></div>
        <div class="cp-list" role="listbox" aria-multiselectable="true">${list.map((c) => `
          <label class="cp-item" data-code="${c.code}" data-search="${esc(`${c.code} ${c.name} ${c.en}`.toLowerCase())}">
            <input type="checkbox" value="${c.code}" ${sel.includes(c.code) ? 'checked' : ''}>
            <span class="cp-flag">${flagOf(c.code)}</span><span class="cp-name">${esc(c.name)}</span><span class="cp-code mono">${c.code}</span>
          </label>`).join('')}
        </div>
      </div>
      </div>
      <div class="cp-chips"></div>
    </div>`;
  }

  // GeoIP mode choices for hosts and routes: '' inherits the global filter.
  function geoModeOpts(mode) {
    const m = mode === 'allow' ? 'whitelist' : mode === 'deny' ? 'blacklist' : (mode || '');
    const g = state.globalGeo;
    const inh = !g ? 'Inherit global' : g.mode ? `Inherit global (${g.mode === 'whitelist' ? 'allow' : 'block'} ${g.countries || ''})` : 'Inherit global (off)';
    return `<option value=""${m === '' ? ' selected' : ''}>${esc(inh)}</option>`
      + `<option value="none"${m === 'none' ? ' selected' : ''}>None (no country filter)</option>`
      + `<option value="whitelist"${m === 'whitelist' ? ' selected' : ''}>Only allow listed countries</option>`
      + `<option value="blacklist"${m === 'blacklist' ? ' selected' : ''}>Block listed countries</option>`;
  }

  function bindCountryPicker(root, id) {
    const wrap = root.querySelector(`#${id}-picker`);
    if (!wrap) return;
    const hidden = wrap.querySelector(`#${id}`);
    const panel = wrap.querySelector('.cp-panel');
    const search = wrap.querySelector('.cp-search');
    const boxes = [...wrap.querySelectorAll('.cp-item input')];
    const refresh = () => {
      const sel = boxes.filter((b) => b.checked).map((b) => b.value);
      hidden.value = sel.join(',');
      wrap.querySelector('.cp-summary').textContent = sel.length === 0 ? 'Select countries...'
        : (sel.length <= 3 ? sel.map(countryName).join(', ') : `${sel.length} countries selected`);
      wrap.querySelector('.cp-count').textContent = `${sel.length} selected`;
      wrap.querySelector('.cp-chips').innerHTML = sel.map((c) => `<span class="chip" title="${esc(countryName(c))}">${flagOf(c)} ${esc(c)} <button type="button" class="chip-x" data-code="${esc(c)}" aria-label="Remove ${esc(countryName(c))}">&times;</button></span>`).join('');
      wrap.querySelectorAll('.chip-x').forEach((x) => {
        x.onclick = () => { const b = boxes.find((bx) => bx.value === x.dataset.code); if (b) { b.checked = false; refresh(); } };
      });
    };
    const filter = () => {
      const q = search.value.trim().toLowerCase();
      wrap.querySelectorAll('.cp-item').forEach((it) => {
        const exact = q.length === 2 && it.dataset.code.toLowerCase() === q;
        it.classList.toggle('hidden', Boolean(q) && !exact && !it.dataset.search.includes(q));
      });
    };
    const open = (on) => {
      panel.classList.toggle('hidden', !on);
      wrap.classList.toggle('open', on);
      if (on) { search.focus(); }
    };
    wrap.querySelector('.cp-toggle').onclick = () => open(panel.classList.contains('hidden'));
    search.oninput = filter;
    search.onkeydown = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); open(false); }
      if (e.key === 'Enter') {
        e.preventDefault();
        const first = wrap.querySelector('.cp-item:not(.hidden) input');
        if (first) { first.checked = !first.checked; refresh(); search.select(); }
      }
    };
    boxes.forEach((b) => { b.onchange = refresh; });
    wrap.querySelector('.cp-clear').onclick = () => { boxes.forEach((b) => { b.checked = false; }); refresh(); };
    document.addEventListener('mousedown', (e) => { if (!wrap.contains(e.target)) open(false); });
    refresh();
  }

  // Searchable multi-select in the country picker's style. items: [{ value, label, sub }].
  // opts: { placeholder, search, noun, custom: validator.isFQDN options to allow typed entries }.
  // The selection is kept in a hidden input (#id, comma-joined); read it with pickerValues().
  function pickerHtml(id, items, selected, opts = {}) {
    const sel = (selected || []).map(String);
    const list = items.map((x) => ({ ...x, value: String(x.value) }));
    sel.filter((v) => !list.some((x) => x.value === v)).forEach((v) => list.push({ value: v, label: v, sub: opts.custom ? 'Custom' : '' }));
    const item = (x) => `<label class="cp-item" data-code="${esc(x.value)}" data-search="${esc(`${x.label} ${x.sub || ''}`.toLowerCase())}" data-label="${esc(x.label)}">
        <input type="checkbox" value="${esc(x.value)}" ${checked(sel.includes(x.value))}><span class="cp-name">${esc(x.label)}</span><span class="cp-code mono">${esc(x.sub || '')}</span></label>`;
    return `<div class="country-picker" id="${id}-picker" data-noun="${esc(opts.noun || 'items')}" data-placeholder="${esc(opts.placeholder || 'Select...')}"${opts.custom ? ` data-custom="${esc(JSON.stringify(opts.custom))}"` : ''}>
      <input type="hidden" id="${id}" value="${esc(sel.join(','))}">
      <div class="cp-anchor">
      <button type="button" class="cp-toggle input-like"><span class="cp-summary"></span><span class="cp-caret">&#9662;</span></button>
      <div class="cp-panel hidden">
        <input type="search" class="cp-search" placeholder="${esc(opts.search || 'Search...')}" autocomplete="off" spellcheck="false">
        <div class="cp-tools"><span class="muted small cp-count"></span><span class="btn-row">${opts.custom ? '<button type="button" class="btn btn-ghost btn-xs cp-add hidden"></button>' : ''}<button type="button" class="btn btn-ghost btn-xs cp-clear">Clear all</button></span></div>
        <div class="cp-list" role="listbox" aria-multiselectable="true">${list.map(item).join('')}</div>
        ${list.length || opts.custom ? '' : '<p class="muted small">Nothing to pick yet.</p>'}
      </div>
      </div>
      <div class="cp-chips"></div>
    </div>`;
  }
  const pickerValues = (root, id) => { const el = root.querySelector(`#${id}`); return el && el.value ? el.value.split(',') : []; };
  function bindPicker(root, id) {
    const wrap = root.querySelector(`#${id}-picker`);
    if (!wrap) return;
    const hidden = wrap.querySelector(`#${id}`);
    const panel = wrap.querySelector('.cp-panel');
    const search = wrap.querySelector('.cp-search');
    const listEl = wrap.querySelector('.cp-list');
    const addBtn = wrap.querySelector('.cp-add');
    const custom = wrap.dataset.custom ? JSON.parse(wrap.dataset.custom) : null;
    const noun = wrap.dataset.noun;
    const boxes = () => [...wrap.querySelectorAll('.cp-item input')];
    const labelOf = (v) => { const it = [...wrap.querySelectorAll('.cp-item')].find((x) => x.dataset.code === v); return it ? it.dataset.label : v; };
    const refresh = (quiet) => {
      const sel = boxes().filter((b) => b.checked).map((b) => b.value);
      hidden.value = sel.join(',');
      if (quiet !== true) hidden.dispatchEvent(new Event('change', { bubbles: true }));
      wrap.querySelector('.cp-summary').textContent = sel.length === 0 ? wrap.dataset.placeholder
        : (sel.length <= 3 ? sel.map(labelOf).join(', ') : `${sel.length} ${noun} selected`);
      wrap.querySelector('.cp-count').textContent = `${sel.length} selected`;
      wrap.querySelector('.cp-chips').innerHTML = sel.map((v) => `<span class="chip">${esc(labelOf(v))} <button type="button" class="chip-x" data-code="${esc(v)}" aria-label="Remove ${esc(labelOf(v))}">&times;</button></span>`).join('');
      wrap.querySelectorAll('.chip-x').forEach((x) => {
        x.onclick = () => { const b = boxes().find((bx) => bx.value === x.dataset.code); if (b) { b.checked = false; refresh(); } };
      });
    };
    // A typed entry that is not in the list can be added when custom entries are allowed.
    const typed = () => {
      const q = search.value.trim().toLowerCase().replace(/\.$/, '');
      if (!custom || !q || boxes().some((b) => b.value === q) || !window.validator.isFQDN(q, custom)) return '';
      return q;
    };
    const filter = () => {
      const q = search.value.trim().toLowerCase();
      wrap.querySelectorAll('.cp-item').forEach((it) => { it.classList.toggle('hidden', Boolean(q) && !it.dataset.search.includes(q)); });
      if (addBtn) { const t = typed(); addBtn.classList.toggle('hidden', !t); addBtn.textContent = t ? `+ Add "${t}"` : ''; }
    };
    const add = (v) => {
      listEl.insertAdjacentHTML('afterbegin', `<label class="cp-item" data-code="${esc(v)}" data-search="${esc(`${v} custom`)}" data-label="${esc(v)}">
        <input type="checkbox" value="${esc(v)}" checked><span class="cp-name">${esc(v)}</span><span class="cp-code mono">Custom</span></label>`);
      listEl.querySelector('.cp-item input').onchange = refresh;
      search.value = '';
      filter();
      refresh();
    };
    const open = (on) => {
      panel.classList.toggle('hidden', !on);
      wrap.classList.toggle('open', on);
      if (on) search.focus();
    };
    wrap.querySelector('.cp-toggle').onclick = () => open(panel.classList.contains('hidden'));
    search.oninput = filter;
    search.onkeydown = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); open(false); }
      if (e.key === 'Enter') {
        e.preventDefault();
        const t = typed();
        if (t) { add(t); return; }
        const first = wrap.querySelector('.cp-item:not(.hidden) input');
        if (first) { first.checked = !first.checked; refresh(); search.select(); }
      }
    };
    if (addBtn) addBtn.onclick = () => { const t = typed(); if (t) add(t); };
    boxes().forEach((b) => { b.onchange = refresh; });
    wrap.querySelector('.cp-clear').onclick = () => { boxes().forEach((b) => { b.checked = false; }); refresh(); };
    // Close on click (not mousedown): the list collapsing must not move what is being clicked.
    document.addEventListener('click', (e) => { if (wrap.isConnected && !wrap.contains(e.target)) open(false); });
    refresh(true);
  }

  // Multi-value fields are edited one entry per line (older comma-separated values are converted).
  const toLines = (s, splitSpaces = false) => String(s || '').split(splitSpaces ? /[\s,]+/ : /[\r\n,]+/).map((t) => t.trim()).filter(Boolean).join('\n');
  const tagsOf = (s) => String(s || '').split(/[\r\n,]+/).map((t) => t.trim()).filter(Boolean);

  // ========== Build Center ==========
  const modBase = (p) => String(p || '').split('@')[0].toLowerCase();

  let bcTimer = null; // Build Center build-status poll

  async function renderPlugins() {
    const main = document.getElementById('main-content');
    const editable = canEditGlobal();
    const caps = state.caps;
    const capBadge = (on, label) => `<span class="badge ${on ? 'badge-accent' : 'badge-muted'}">${label}: ${on ? 'available' : 'not installed'}</span>`;
    main.innerHTML = `
      ${state.buildOnly ? `<div class="card setup-card">
        <h3>Build Caddy to Get Started</h3>
        <p>No Caddy executable was found (<span class="mono">${esc(caps.caddy_bin || 'caddy')}</span>), so the other pages are hidden until one exists.
          Pick any plugins below (or none, for a standard Caddy) and press <strong>Build Caddy</strong>. Go and xcaddy are downloaded into <span class="mono">data/build</span> if they are missing.
          The new binary is used straight away and Caddy starts automatically.</p>
        ${isAdmin() ? `<p>Or skip the build: <button type="button" class="btn btn-secondary btn-sm" id="bc-get-official">Download official Caddy</button>
          <button type="button" class="btn btn-secondary btn-sm" id="bc-get-upload">Upload Caddy...</button></p>` : '<p class="form-error">Ask an admin to build Caddy.</p>'}
      </div>` : ''}
      <fieldset id="bc-lock" class="bc-lock">
      <div class="card">
        <div class="card-header">
          <div>
            <h3>Current Caddy Binary</h3>
            <p class="muted mono small">${esc(caps.caddy_bin || '')}${state.buildOnly ? ' <span class="badge badge-danger">not found</span>' : ''}</p>
          </div>
          <div class="btn-row">
            ${capBadge(caps.l4, 'caddy-l4')}
            ${capBadge(caps.geoip, 'GeoIP')}
            ${capBadge(caps.fail2ban, 'fail2ban')}
            ${capBadge(caps.crowdsec, 'CrowdSec')}
            ${capBadge(caps.security, 'caddy-security')}
            ${capBadge(caps.ratelimit, 'rate limit')}
            ${capBadge(caps.remote_host, 'remote-host')}
            ${capBadge(caps.waf, 'Coraza WAF')}
            <button id="btn-refresh-caps" class="btn btn-secondary btn-sm">Re-check</button>
            <a id="btn-choose-binary" class="btn btn-secondary btn-sm" href="#/settings/caddy" title="Pick, upload or download the Caddy binary in Settings > Caddy">Choose binary...</a>
          </div>
        </div>
        ${caps.error && !state.buildOnly ? `<p class="form-error">${esc(caps.error)}</p>` : ''}
      </div>

      ${editable ? `<div class="card">
        <div class="card-header"><div><h3>Build Tools</h3>
          <p class="muted">Paths from config.yaml (<span class="mono">go_bin</span>, <span class="mono">xcaddy_bin</span>) win, then the data directory, PATH and the usual install folders. If Go is missing (or is a standalone go binary without its Go installation), a self-contained Go for this OS is downloaded into <span class="mono">data/build/go</span>; a missing xcaddy is installed into <span class="mono">data/build/tools</span>. Builds keep all caches and temp files in <span class="mono">data/build</span>.</p></div>
          ${isAdmin() ? '<button id="btn-clean-build" class="btn btn-secondary btn-sm">Clean up build files</button>' : ''}</div>
        <div id="toolchain" class="muted">Checking for Go and xcaddy...</div>
      </div>` : ''}

      <div class="card">
        <div class="card-header">
          <div>
            <h3>Plugin Modules (xcaddy)</h3>
            <p class="muted">Add Go modules, then build a custom Caddy. Builds are saved in <span class="mono">data/bin</span> as <span class="mono">caddy_&lt;plugins&gt;_&lt;date-time&gt;</span>.</p>
          </div>
          ${editable ? `<div class="btn-row sp-quick">
            <button type="button" class="btn btn-secondary btn-sm sp-quick-btn" id="sp-all-features" title="caddy-l4, GeoIP, fail2ban, CrowdSec, caddy-security, rate limits, remote host, and the DNS provider set on the TLS page">Select all feature plugins</button>
            <button type="button" class="btn btn-secondary btn-sm sp-quick-btn" id="sp-all" title="Every supported plugin, including all DNS providers; makes a bigger binary">Select everything</button>
            <button type="button" class="btn btn-secondary btn-sm sp-quick-btn" id="sp-none" title="Untick every supported plugin">Clear selection</button>
            ${isAdmin() ? `<label class="toggle-label" title="Delete the module cache, build cache and temp files after the build"><input type="checkbox" id="chk-build-cleanup" ${checked(localStorage.getItem('cmddy_build_cleanup') !== '0')}> Clean up Build Files Afterwards</label>
            <button id="btn-build-caddy" class="btn btn-primary btn-sm">Build Caddy</button>` : ''}
          </div>` : ''}
        </div>
        <div class="sp-head"><h4>Plugins CMDdy Supports</h4>
          <input type="search" id="sp-search" class="input-sm" placeholder="Search plugins..." aria-label="Search plugins"></div>
        <div id="supported-plugins"><p class="muted">Loading...</p></div>
        ${editable ? `
          <h4>Other Modules</h4>
          <form id="plugin-add-form" class="form-row inline-form">
            <div class="form-group"><label>Go Module Path</label><input type="text" id="plug-module" required placeholder="github.com/caddy-dns/cloudflare"></div>
            <div class="form-group"><label>Version (Optional)</label><input type="text" id="plug-version" placeholder="latest"></div>
            <div><button type="submit" class="btn btn-secondary">Add module</button></div>
          </form>` : ''}
        <div id="plugins-list"><p class="muted">Loading plugins...</p></div>
      </div>

      </fieldset>`;

    document.getElementById('btn-refresh-caps').onclick = async () => { await loadCapabilities(); renderPlugins(); };
    document.getElementById('btn-choose-binary').onclick = () => { state.scrollToBinaries = true; };
    const getOfficial = document.getElementById('bc-get-official');
    if (getOfficial) {
      const done = async () => { await loadCapabilities(); renderPlugins(); };
      getOfficial.onclick = (e) => downloadOfficialCaddy(e.target, done);
      document.getElementById('bc-get-upload').onclick = () => openUploadCaddy('', done);
    }
    document.getElementById('sp-search').oninput = filterSupportedPlugins;
    const addPlugin = async (path, version = '') => {
      try {
        let v = version;
        if (!v && path.includes('@')) [path, v] = path.split('@');
        await API.post('/api/plugins', { module_path: path, version: v });
        Toast.show('Module added. Build Caddy to include it.', 'success');
        loadPluginsList();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
    if (editable) {
      document.getElementById('plugin-add-form').onsubmit = (e) => {
        e.preventDefault();
        addPlugin(document.getElementById('plug-module').value.trim(), document.getElementById('plug-version').value.trim());
        document.getElementById('plug-module').value = '';
        document.getElementById('plug-version').value = '';
      };
    }
    if (isAdmin()) {
      const cleanupChk = document.getElementById('chk-build-cleanup');
      cleanupChk.onchange = () => localStorage.setItem('cmddy_build_cleanup', cleanupChk.checked ? '1' : '0');
      document.getElementById('btn-build-caddy').onclick = async () => {
        try {
          showBuild(await API.post('/api/plugins/build', { cleanup: cleanupChk.checked }));
        } catch (err) {
          if (!(err.status === 409 && err.data)) { Toast.show(err.message, 'error', 8000); return; }
          Toast.show('A Caddy build is already running', 'warning');
        }
        pollBuild(true);
      };
      if (state.subRoute === 'autobuild') {
        // Opened from "Build Caddy with the missing plugins": start right away.
        window.history.replaceState(null, '', '#/build');
        state.subRoute = '';
        setTimeout(() => document.getElementById('btn-build-caddy').click(), 300);
      }
      document.getElementById('btn-clean-build').onclick = async (e) => {
        const b = e.target;
        b.disabled = true;
        try {
          const res = await API.post('/api/plugins/clean', {});
          showOutput('Clean up build files', res.output || 'Nothing to clean.');
          Toast.show('Build files cleaned up', 'success');
        } catch (err) { Toast.show(err.message, 'error'); }
        b.disabled = false;
      };
    }
    // Only one build runs at a time: while it does, every control here is disabled.
    // Progress, the log and Cancel are in the build notification (drawBuildSticky).
    const lockEl = document.getElementById('bc-lock');
    const showBuild = (b) => {
      const running = b.state === 'running';
      lockEl.disabled = running;
      const btn = document.getElementById('btn-build-caddy');
      if (btn) btn.textContent = running ? 'Building...' : 'Build Caddy';
      drawBuildSticky(b);
    };
    const pollBuild = async (announce) => {
      clearTimeout(bcTimer);
      const here = () => document.getElementById('bc-lock') === lockEl; // still on this page
      if (!here()) return;
      let b;
      try { b = await API.get('/api/plugins/build'); } catch { bcTimer = setTimeout(() => pollBuild(announce), 2000); return; }
      if (!here()) return;
      showBuild(b);
      if (b.state === 'running') { bcTimer = setTimeout(() => pollBuild(true), 1000); return; }
      if (!announce) return;
      loadToolchain();
      if (b.state === 'cancelled') {
        Toast.show('The build was cancelled', 'warning');
      } else if (b.state === 'failed') {
        Toast.show(b.error || 'The build failed', 'error', 8000);
      } else if (b.state === 'done' && b.activated) {
        Toast.show(`Caddy built and in use (${b.name}). Starting Caddy...`, 'success', 8000);
        refreshTopbarStatus();
      } else if (b.state === 'done') {
        Toast.show('Caddy built', 'success');
        promptUseBinary(b.name, b.running);
      }
    };
    if (isAdmin()) pollBuild(false);
    loadPluginsList();
    if (editable) loadToolchain();
  }

  // Switch Caddy to a build ("" = config.yaml caddy_bin); restarts Caddy when it is running.
  // A build that lacks plugins configured features need is used only after confirming
  // that those features are left out of the generated Caddyfile.
  async function switchBinary(name, restart = true, allowMissing = false) {
    try {
      const res = await API.put('/api/caddy/binary', { name, restart, allow_missing: allowMissing });
      const off = (res.disabled || []).length ? ` ${res.disabled.length} feature${res.disabled.length === 1 ? ' is' : 's are'} now left out.` : '';
      Toast.show((res.restarted ? 'Switched binary and restarted Caddy.' : 'Binary switched. It is used the next time Caddy starts.') + off, off ? 'warning' : 'success', 8000);
      await loadCapabilities();
      refreshTopbarStatus();
      return true;
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === 'missing_plugins' && !allowMissing) {
        const names = err.data.missing.map((m) => m.name || m.module);
        const list = names.length > 1 ? `${names.slice(0, -1).join(', ')} & ${names[names.length - 1]}` : names[0];
        const ok = await confirmAction(`The new binary is missing the plugin${names.length === 1 ? '' : 's'} for ${list}. ${names.length === 1 ? 'That feature' : 'Those features'} will be disabled: the generated Caddyfile only uses features the binary supports. Your settings are kept and work again with a Caddy that has the plugins.\n\nSwitch to this binary anyway?`,
          { title: 'Switch to a Less Capable Caddy?', target: name || 'config.yaml caddy_bin', ok: 'Switch anyway', danger: true });
        return ok ? switchBinary(name, restart, true) : false;
      }
      Toast.show(err.message, 'error', 9000);
      if (err.data && err.data.output) showOutput('Caddy output', err.data.output);
      return false;
    }
  }

  // A new binary was uploaded or downloaded: say so, and offer to use it unless it
  // already is (it is used straight away when no Caddy was available).
  function binaryAdded(res, onDone) {
    const v = res.version ? ` (${res.version})` : '';
    if (res.activated) {
      Toast.show(`Caddy${v} is ready and in use. Starting Caddy...`, 'success', 8000);
      refreshTopbarStatus();
    } else {
      Toast.show(`Caddy${v} added as ${res.binary.name}`, 'success', 6000);
      promptUseBinary(res.binary.name, res.running);
    }
    if (onDone) onDone(res);
  }

  // Download a standard Caddy for this OS and CPU from caddyserver.com.
  async function downloadOfficialCaddy(btn, onDone) {
    const label = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Downloading...'; }
    try {
      binaryAdded(await API.post('/api/caddy/binaries/download', {}), onDone);
    } catch (e) { Toast.show(e.message, 'error', 9000); }
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }

  // Upload your own Caddy executable. The server checks that it is Caddy, built for this
  // OS and CPU, before keeping it.
  function openUploadCaddy(target, onDone) {
    const ov = openOverlay('Upload a Caddy executable', `
      <p>Pick a Caddy executable built for <span class="mono">${esc(target || 'this system')}</span>. It is checked before it is kept: it must be an executable for this OS and CPU, built from Caddy (<span class="mono">github.com/caddyserver/caddy/v2</span>), and answer <span class="mono">caddy version</span>. Anything else is refused.</p>
      <div class="form-group" style="margin-top:10px"><label for="cu-file">Caddy Executable</label><input type="file" id="cu-file"></div>
      <p class="muted small">It is saved in <span class="mono">data/bin</span> as <span class="mono">caddy_upload_&lt;date-time&gt;</span>. The maximum size is 400 MB.</p>
      <p class="form-error hidden" id="cu-err"></p>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="cu-cancel">Cancel</button>
        <button type="button" class="btn btn-primary" id="cu-go" disabled>Upload and check</button>
      </div>`, { sticky: true });
    const file = ov.$('#cu-file');
    const go = ov.$('#cu-go');
    const err = ov.$('#cu-err');
    file.onchange = () => { go.disabled = !file.files.length; err.classList.add('hidden'); };
    ov.$('#cu-cancel').onclick = ov.close;
    go.onclick = async () => {
      const f = file.files[0];
      if (!f) return;
      go.disabled = true;
      go.textContent = 'Uploading and checking...';
      try {
        const res = await fetch('/api/caddy/binaries/upload', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/octet-stream' }, body: f });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `Upload failed (${res.status})`);
        ov.close();
        binaryAdded(data, onDone);
      } catch (e) {
        err.textContent = e.message;
        err.classList.remove('hidden');
        go.disabled = false;
        go.textContent = 'Upload and check';
      }
    };
  }

  function promptUseBinary(name, running) {
    if (!name) return;
    const ov = openOverlay('Build finished', `
      <p>The new binary <span class="mono">${esc(name)}</span> is ready in <span class="mono">data/bin</span>.</p>
      <p class="muted" style="margin-top:8px">${running ? 'Switch to it now? Caddy is checked against your current configuration and then restarted (a few seconds of downtime). If it fails, the current binary is kept.' : 'Switch to it now? It will be used the next time Caddy starts.'}</p>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="ub-later">Later</button>
        <button type="button" class="btn btn-primary" id="ub-now">${running ? 'Use it and restart Caddy' : 'Use it'}</button>
      </div>`, { sticky: true });
    ov.$('#ub-later').onclick = ov.close;
    ov.$('#ub-now').onclick = async (e) => {
      e.target.disabled = true;
      e.target.textContent = 'Switching...';
      const ok = await switchBinary(name, true);
      ov.close();
      if (ok && state.currentRoute === 'build') renderPlugins();
      if (ok && state.currentRoute === 'settings') renderSettings();
    };
  }

  // Caddy binaries table (Settings > Caddy): the one in use is pinned as the first row
  // of every page; the others are paged, BIN_PAGE rows per page including it.
  const BIN_PAGE = 5;
  let binPage = 0;
  const binSel = new Set();
  const BIN_SOURCE = { upload: 'uploaded', official: 'official download' };

  async function loadBinaries() {
    const wrap = document.getElementById('binaries-list');
    if (!wrap) return;
    let res;
    try { res = await API.get('/api/caddy/binaries'); } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
      return;
    }
    const admin = isAdmin();
    const inUse = (b) => b.path === res.current;
    const rows = [{ name: '', label: 'config.yaml caddy_bin', path: res.yaml_bin, plugins: null, built_at: null, size: null, source: 'config' }]
      .concat((res.binaries || []).map((b) => ({ ...b, label: b.name })));
    const pinned = rows.find(inUse);
    const rest = rows.filter((b) => b !== pinned);
    const per = pinned ? BIN_PAGE - 1 : BIN_PAGE;
    const pages = Math.max(1, Math.ceil(rest.length / per));
    binPage = Math.min(Math.max(binPage, 0), pages - 1);
    const shown = (pinned ? [pinned] : []).concat(rest.slice(binPage * per, binPage * per + per));
    const names = new Set(rows.map((b) => b.name));
    [...binSel].forEach((n) => { if (!names.has(n) || (pinned && pinned.name === n)) binSel.delete(n); });
    const deletable = (b) => admin && b.name !== '' && !inUse(b);
    const pluginsCell = (b) => {
      if (b.source === 'config') return '<span class="muted">as configured</span>';
      if (BIN_SOURCE[b.source]) return `<span class="badge badge-info">${BIN_SOURCE[b.source]}</span>`;
      return badgeList(b.plugins, { max: 3, cls: 'badge-muted', empty: '<span class="muted">standard</span>' });
    };
    const byName = new Map(rows.map((b) => [b.name, b]));
    wrap.innerHTML = `
      ${admin ? `<div class="bulk-bar" id="bin-bulk-bar">
        <label class="toggle-label"><input type="checkbox" id="bin-bulk-all"> <span id="bin-bulk-count">Select binaries for bulk actions</span></label>
        <span class="bulk-actions ${binSel.size ? '' : 'hidden'}" id="bin-bulk-actions">
          <div class="menu-wrap bulk-menu"><button type="button" class="btn btn-primary btn-sm menu-btn" aria-haspopup="true" aria-expanded="false" aria-controls="bin-bulk-menu">Bulk Actions &#9662;</button>
            <div class="menu-pop hidden" role="menu" id="bin-bulk-menu">
              <button type="button" role="menuitem" class="menu-item menu-danger" data-binbulk="delete">Delete</button>
            </div></div>
          <button type="button" class="btn btn-ghost btn-sm" id="bin-bulk-clear">Clear selection</button>
        </span>
      </div>` : ''}
      <div class="table-wrap"><table class="bin-table">
      <thead><tr>${admin ? '<th class="col-sel"></th>' : ''}<th>Binary</th><th>Plugins</th><th>Built</th><th>Size</th><th></th></tr></thead>
      <tbody>${shown.map((b, i) => `<tr class="bin-row${inUse(b) ? ' bin-inuse' : ''}" data-name="${esc(b.name)}">
        ${admin ? `<td class="col-sel">${deletable(b) ? `<input type="checkbox" class="bin-sel" data-name="${esc(b.name)}" ${binSel.has(b.name) ? 'checked' : ''} aria-label="Select ${esc(b.label)}">` : ''}</td>` : ''}
        <td><span class="mono">${esc(b.label)}</span>${b.name === '' && res.yaml_bin_found === false ? ' <span class="badge badge-danger">not found</span>' : (inUse(b) ? ' <span class="badge badge-accent">in use</span>' : '')}
          ${b.name === '' ? `<div class="muted small mono">${esc(b.path)}</div>` : ''}</td>
        <td>${pluginsCell(b)}</td>
        <td class="nowrap">${b.built_at ? esc(formatTime(b.built_at)) : ''}</td>
        <td class="nowrap">${b.size ? formatBytes(b.size) : ''}</td>
        <td class="nowrap row-actions" data-name="${esc(b.name)}">
          <button type="button" class="btn btn-secondary btn-sm bin-mods" title="List the modules compiled into this binary">Modules</button>
          ${admin && !inUse(b) ? '<button type="button" class="btn btn-primary btn-sm bin-use">Use</button>' : ''}
          ${menuHtml(`bin-menu-${binPage}-${i}`, [
            { cls: 'bin-info', label: 'Details' },
            deletable(b) && { sep: true },
            deletable(b) && { cls: 'bin-del', label: 'Delete', danger: true },
          ])}</td>
      </tr>`).join('')}</tbody></table></div>
      ${pages > 1 ? `<div class="btn-row pager" id="bin-pager"><button type="button" class="btn btn-secondary btn-sm" id="bin-prev" ${binPage === 0 ? 'disabled' : ''}>Previous</button>
        <span class="muted small">Page ${binPage + 1} of ${pages}</span>
        <button type="button" class="btn btn-secondary btn-sm" id="bin-next" ${binPage >= pages - 1 ? 'disabled' : ''}>Next</button></div>` : ''}
      ${rows.length === 1 ? '<p class="muted small" style="margin-top:8px">No custom builds, uploads or downloads yet.</p>' : ''}
      <p class="muted small mono" id="gs-binary-current">In use: ${esc(res.current || '')}</p>`;
    bindMenus(wrap);
    const nameOf = (el) => el.closest('.row-actions').dataset.name;
    const delBins = async (list) => {
      if (!await confirmAction(`Delete ${list.length === 1 ? list[0] : `${list.length} binaries`}?${list.length > 1 ? `\n\n${list.join('\n')}` : ''}`)) return;
      let ok = 0;
      for (const n of list) {
        try { await API.del(`/api/caddy/binaries/${encodeURIComponent(n)}`); ok++; binSel.delete(n); } catch (e) { Toast.show(`${n}: ${e.message}`, 'error'); }
      }
      if (ok) Toast.show(ok === 1 ? 'Binary deleted' : `${ok} binaries deleted`, 'success');
      loadBinaries();
    };
    wrap.querySelectorAll('.bin-mods').forEach((b) => {
      b.onclick = () => { const r = byName.get(nameOf(b)); showBinaryModules(r.name, r.label); };
    });
    wrap.querySelectorAll('.bin-use').forEach((b) => {
      b.onclick = async () => {
        const running = state.lastStatus && state.lastStatus.running;
        if (running && !await confirmAction('Switch binary and restart Caddy now? Sites are briefly unavailable during the restart.')) return;
        b.disabled = true;
        if (await switchBinary(nameOf(b), true)) { binPage = 0; loadBinaries(); }
        b.disabled = false;
      };
    });
    // "+ N More" on a binary's plugins opens its details, which list them all.
    wrap.querySelectorAll('.bin-row .badge-more').forEach((m) => {
      m.onclick = (e) => { e.stopPropagation(); const d = m.closest('tr').querySelector('.bin-info'); if (d) d.click(); };
    });
    wrap.querySelectorAll('.bin-info').forEach((b) => {
      b.onclick = () => {
        const r = byName.get(nameOf(b));
        const ov = openOverlay(`Caddy binary: ${r.label}`, `
          <div class="kv-grid">
            <span>Path</span><span class="mono small wrap-any">${esc(r.path || '')}</span>
            <span>Source</span><span>${r.source === 'config' ? 'config.yaml caddy_bin' : (BIN_SOURCE[r.source] ? esc(BIN_SOURCE[r.source]) : 'built in the Build Center')}</span>
            ${r.source === 'build' ? `<span>Plugins</span><span>${badgeList(r.plugins, { max: 999, cls: 'badge-muted', empty: '<span class="muted">standard</span>' })}</span>` : ''}
            ${r.built_at ? `<span>Added</span><span>${esc(formatTime(r.built_at))}</span>` : ''}
            ${r.size ? `<span>Size</span><span>${formatBytes(r.size)}</span>` : ''}
            <span>In use</span><span>${inUse(r) ? 'yes' : 'no'}</span>
            <span>Built for</span><span class="mono">${esc(res.target || '')}</span>
          </div>
          <div class="modal-footer"><button type="button" class="btn btn-secondary" id="bi-close">Close</button></div>`);
        ov.$('#bi-close').onclick = ov.close;
      };
    });
    wrap.querySelectorAll('.bin-del').forEach((b) => { b.onclick = () => delBins([nameOf(b)]); });
    const prev = wrap.querySelector('#bin-prev');
    if (prev) {
      prev.onclick = () => { binPage -= 1; loadBinaries(); };
      wrap.querySelector('#bin-next').onclick = () => { binPage += 1; loadBinaries(); };
    }
    if (!admin) return;
    const syncBins = () => {
      wrap.querySelector('#bin-bulk-count').textContent = binSel.size ? `${binSel.size} selected` : 'Select binaries for bulk actions';
      wrap.querySelector('#bin-bulk-actions').classList.toggle('hidden', binSel.size === 0);
      const vis = [...wrap.querySelectorAll('.bin-sel')];
      const all = wrap.querySelector('#bin-bulk-all');
      all.checked = vis.length > 0 && vis.every((x) => x.checked);
      all.indeterminate = !all.checked && binSel.size > 0;
      all.disabled = vis.length === 0;
    };
    wrap.querySelectorAll('.bin-sel').forEach((cb) => {
      cb.onchange = () => { if (cb.checked) binSel.add(cb.dataset.name); else binSel.delete(cb.dataset.name); syncBins(); };
    });
    wrap.querySelector('#bin-bulk-all').onchange = (e) => {
      wrap.querySelectorAll('.bin-sel').forEach((cb) => { cb.checked = e.target.checked; if (cb.checked) binSel.add(cb.dataset.name); else binSel.delete(cb.dataset.name); });
      syncBins();
    };
    wrap.querySelector('#bin-bulk-clear').onclick = () => { binSel.clear(); loadBinaries(); };
    wrap.querySelector('[data-binbulk="delete"]').onclick = () => delBins([...binSel]);
    syncBins();
  }

  async function loadToolchain() {
    const el = document.getElementById('toolchain');
    if (!el) return;
    try {
      const tc = await API.get('/api/plugins/toolchain');
      el.innerHTML = `
        <div class="kv-grid">
          <span>Go</span><span>${tc.go_bin ? `<span class="mono">${esc(tc.go_bin)}</span> <span class="badge badge-muted">${esc(tc.go_source)}</span>` : `<span class="badge badge-warning">${esc(tc.go_source || 'not found')}</span>`}
            ${tc.go_version ? `<div class="muted small">${esc(tc.go_version)}</div>` : ''}</span>
          <span>xcaddy</span><span>${tc.xcaddy_bin ? `<span class="mono">${esc(tc.xcaddy_bin)}</span> <span class="badge badge-muted">${esc(tc.xcaddy_source)}</span>` : '<span class="badge badge-danger">not found</span>'}</span>
          <span>Builds for</span><span><span class="mono">${esc(tc.target || '')}</span> <span class="muted small">(the OS and CPU CMDdy runs on)</span></span>
        </div>
        ${tc.note ? `<p class="pending-banner" style="margin-top:10px">${esc(tc.note)}</p>` : ''}
        ${tc.problem ? `<p class="form-error" style="margin-top:10px">${esc(tc.problem)}</p>` : ''}`;
      const btn = document.getElementById('btn-build-caddy');
      if (btn && !tc.ready) { btn.disabled = true; btn.title = tc.problem || 'Go not found'; }
    } catch (e) {
      el.textContent = e.message;
    }
  }

  async function loadPluginsList() {
    const wrap = document.getElementById('plugins-list');
    if (!wrap) return;
    try {
      const list = (await API.get('/api/plugins')) || [];
      loadSupportedPlugins();
      if (list.length === 0) { wrap.innerHTML = '<p class="muted">No plugin modules added yet. Building now gives a standard Caddy.</p>'; return; }
      const editable = canEditGlobal();
      wrap.innerHTML = `<div class="table-wrap"><table class="table-compact">
        <thead><tr><th>Module path</th><th>Version</th><th>Added</th><th></th></tr></thead>
        <tbody>${list.map((p) => `<tr><td class="mono">${esc(p.module_path)}</td><td class="mono">${esc(p.version || 'latest')}</td>
          <td>${esc(formatTime(p.created_at))}</td><td>${editable ? `<button class="btn btn-danger btn-sm btn-del-plug" data-id="${p.id}">Remove</button>` : ''}</td></tr>`).join('')}
        </tbody></table></div>`;
      wrap.querySelectorAll('.btn-del-plug').forEach((b) => {
        b.onclick = async () => {
          try { await API.del(`/api/plugins/${b.dataset.id}`); Toast.show('Module removed', 'success'); loadPluginsList(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
    } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
    }
  }

  // The modules compiled into one binary ("" = config.yaml caddy_bin), in a dialog.
  async function showBinaryModules(name, label) {
    const ov = openOverlay(`Modules: ${label || name || 'config.yaml caddy_bin'}`, `
      <input type="search" id="bm-filter" class="input-sm" placeholder="Filter modules..." aria-label="Filter modules">
      <p class="muted small" id="bm-count"></p>
      <div id="bm-list" class="modules-list mono muted">Loading...</div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" id="bm-close">Close</button></div>`, { large: true });
    ov.$('#bm-close').onclick = ov.close;
    const list = ov.$('#bm-list');
    try {
      const res = await API.get(`/api/caddy/binaries/modules?name=${encodeURIComponent(name || '')}`);
      const mods = res.modules || [];
      ov.$('#bm-count').textContent = `${mods.length} modules`;
      list.innerHTML = mods.length ? mods.map((m) => `<div>${esc(m)}</div>`).join('') : 'No modules reported.';
      ov.$('#bm-filter').oninput = (e) => {
        const q = e.target.value.toLowerCase();
        list.querySelectorAll('div').forEach((d) => d.classList.toggle('hidden', !d.textContent.toLowerCase().includes(q)));
      };
    } catch (e) {
      list.innerHTML = `<span class="form-error">${esc(e.message)}</span>`;
    }
  }

  // ========== Users (admin) ==========
  // ========== Users, groups & permissions ==========
  const FEATURE_LABELS = {
    dashboard: 'Dashboard', hosts: 'Sites & Routes', access: 'Access Control', threats: 'Threat Blocking', tls: 'ACME & DNS-01 (Certificates & TLS)',
    certs: 'Certificates (Certificates & TLS)', settings: 'Settings, Monitoring and threat-blocking options', build: 'Build Center', logs: 'Logs', requests: 'Request History',
    audit: 'Audit Log', caddy: 'Start / stop / apply Caddy',
  };
  const SECTION_LABELS = { general: 'General', routes: 'Routes', tls: 'Certificates & TLS', l4: 'L4 Matching', access: 'Access Control & Threat Blocking', health: 'Monitoring', org: 'Notes & Tags' };
  const FLAG_LABELS = {
    unban: 'Unblock only: remove fail2ban and CrowdSec bans (without other Threat Blocking edits)',
    basic_auth_inline: 'Edit the users of inline basic auth groups (not file-based groups, and nothing else in Access Control)',
  };

  async function renderUsers() {
    const main = document.getElementById('main-content');
    main.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3>Users</h3>
            <p class="muted">A user's <strong>role</strong> sets the starting point (admins can do everything, editors can change everything except users, viewers can look). Groups and the user's own settings then raise or lower each area, add special permissions, and grant host tags. Hosts with a security tag are only visible to non-admins with a permission for that tag.</p>
          </div>
          <button id="btn-add-user" class="btn btn-primary btn-sm">+ Add User</button>
        </div>
        <div id="users-list"><p class="muted">Loading users...</p></div>
      </div>
      <div class="card">
        <div class="card-header">
          <div>
            <h3>Groups</h3>
            <p class="muted">Give several users the same permissions. When a user is in more than one group the highest level wins; a level set on the user wins over their groups.</p>
          </div>
          <button id="btn-add-group" class="btn btn-primary btn-sm">+ Add Group</button>
        </div>
        <div id="groups-list"><p class="muted">Loading groups...</p></div>
      </div>`;
    document.getElementById('btn-add-user').onclick = () => openUserModal(null);
    document.getElementById('btn-add-group').onclick = () => openGroupModal(null);
    loadUsersList();
  }

  function tagBadges(list) {
    return (list || []).map((p) => `<span class="badge ${p.permission === 'edit' ? 'badge-warning' : 'badge-muted'}">${esc(p.tag === '*' ? 'all tags' : '#' + p.tag)}: ${esc(p.permission)}${p.permission === 'edit' && p.sections && p.sections.length ? ` (${esc(p.sections.map((s) => SECTION_LABELS[s] || s).join(', '))})` : ''}</span>`).join(' ');
  }
  function permSummary(u, groups) {
    if (u.role === 'admin') return '<span class="muted">Everything</span>';
    const a = u.access || {};
    const parts = [];
    const gn = (a.groups || []).map((id) => (groups.find((g) => g.id === id) || {}).name).filter(Boolean);
    if (gn.length) parts.push(`<span class="muted small">Groups:</span> ${gn.map((n) => `<span class="badge badge-accent">${esc(n)}</span>`).join(' ')}`);
    const feats = Object.entries(a.features || {});
    if (feats.length) parts.push(`<span class="muted small">Areas:</span> ${feats.map(([f, l]) => `<span class="badge badge-muted">${esc(FEATURE_LABELS[f] || f)}: ${esc(l)}</span>`).join(' ')}`);
    if ((a.flags || []).length) parts.push(a.flags.map((f) => `<span class="badge badge-warning">${f === 'unban' ? 'Unblock only' : 'Inline basic auth'}</span>`).join(' '));
    const perms = u.permissions || [];
    parts.push(perms.length ? tagBadges(perms) : `<span class="muted">${u.role === 'editor' ? 'Untagged hosts (edit)' : 'Untagged hosts (view)'}</span>`);
    return parts.join('<br>');
  }

  async function loadUsersList() {
    const wrap = document.getElementById('users-list');
    if (!wrap) return;
    try {
      const [users, gr, tfa] = await Promise.all([API.get('/api/users'), API.get('/api/groups').catch(() => ({ groups: [] })), API.get('/api/users/2fa').catch(() => ({}))]);
      const groups = gr.groups || [];
      const has2fa = (u) => Boolean((tfa || {})[String(u.username).toLowerCase()]);
      state.userGroups = groups;
      wrap.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Username</th><th>Role</th><th>Permissions</th><th>Source</th><th></th></tr></thead>
        <tbody>${(users || []).map((u) => `<tr>
          <td><strong>${esc(u.username)}</strong>${has2fa(u) ? ' <span class="badge badge-accent" title="Signs in with an authenticator code">2FA</span>' : ''}</td>
          <td><span class="badge ${u.role === 'admin' ? 'badge-accent' : 'badge-muted'}">${esc(u.role)}</span></td>
          <td>${permSummary(u, groups)}</td>
          <td>${u.is_super ? '<span class="badge badge-warning">config.yaml superuser</span>' : 'Database'}</td>
          <td class="nowrap">${has2fa(u) ? `<button class="btn btn-secondary btn-sm btn-reset-2fa" data-u="${esc(u.username)}" title="Removes this user's authenticator device (for a lost phone, or your own device)">Remove 2FA device</button> ` : ''}${u.is_super ? '<span class="muted">Managed in config.yaml</span>' : `
            <button class="btn btn-secondary btn-sm btn-edit-user" data-id="${u.id}">Edit</button>
            <button class="btn btn-danger btn-sm btn-del-user" data-id="${u.id}">Delete</button>`}</td></tr>`).join('')}
        </tbody></table></div>`;
      wrap.querySelectorAll('.btn-reset-2fa').forEach((b) => {
        b.onclick = async () => {
          const self = state.user && b.dataset.u.toLowerCase() === String(state.user.username).toLowerCase();
          if (!await confirmAction(self ? 'Remove your own authenticator device? You will sign in with only your password until you set it up again.' : `Remove the authenticator device of "${b.dataset.u}"? They can sign in with only their password until they set it up again.`)) return;
          try { await API.del(`/api/users/2fa?username=${encodeURIComponent(b.dataset.u)}`); Toast.show('Two-factor device removed', 'success'); loadUsersList(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
      (users || []).filter((u) => !u.is_super).forEach((u) => {
        wrap.querySelector(`.btn-edit-user[data-id="${u.id}"]`).onclick = () => openUserModal(u);
        wrap.querySelector(`.btn-del-user[data-id="${u.id}"]`).onclick = async () => {
          if (!await confirmAction(`Delete user "${u.username}"?`)) return;
          try { await API.del(`/api/users/${u.id}`); Toast.show('User deleted', 'success'); loadUsersList(); } catch (e) { Toast.show(e.message, 'error'); }
        };
      });
      const gw = document.getElementById('groups-list');
      if (gw) {
        gw.innerHTML = groups.length ? `<div class="table-wrap"><table>
          <thead><tr><th>Group</th><th>Members</th><th>Areas</th><th>Host tags</th><th></th></tr></thead>
          <tbody>${groups.map((g) => `<tr>
            <td><strong>${esc(g.name)}</strong>${g.description ? `<div class="muted small">${esc(g.description)}</div>` : ''}</td>
            <td class="small">${g.members.map((id) => esc((users.find((x) => x.id === id) || {}).username || `#${id}`)).join(', ') || '<span class="muted">None</span>'}</td>
            <td>${Object.entries(g.features || {}).map(([f, l]) => `<span class="badge badge-muted">${esc(FEATURE_LABELS[f] || f)}: ${esc(l)}</span>`).join(' ')}
              ${(g.flags || []).map((f) => `<span class="badge badge-warning">${f === 'unban' ? 'Unblock only' : 'Inline basic auth'}</span>`).join(' ')}</td>
            <td>${tagBadges(g.tags)}</td>
            <td class="nowrap"><button class="btn btn-secondary btn-sm g-edit" data-id="${g.id}">Edit</button> <button class="btn btn-danger btn-sm g-del" data-id="${g.id}">Delete</button></td></tr>`).join('')}
          </tbody></table></div>` : '<p class="muted">No groups yet.</p>';
        gw.querySelectorAll('.g-edit').forEach((b) => { b.onclick = () => openGroupModal(groups.find((g) => String(g.id) === b.dataset.id), users); });
        gw.querySelectorAll('.g-del').forEach((b) => {
          b.onclick = async () => {
            if (!await confirmAction('Delete this group? Its members lose the permissions it gave them.')) return;
            try { await API.del(`/api/groups/${b.dataset.id}`); Toast.show('Group deleted', 'success'); loadUsersList(); } catch (e) { Toast.show(e.message, 'error'); }
          };
        });
      }
    } catch (e) {
      wrap.innerHTML = `<p class="form-error">${esc(e.message)}</p>`;
    }
  }

  // Feature level grid: "" = inherit (role / groups), none, view, edit.
  function featureGridHtml(prefix, features, inheritLabel) {
    return `<div class="feat-grid">${Object.keys(FEATURE_LABELS).map((f) => `<label>${esc(FEATURE_LABELS[f])}</label>
      <select class="${prefix}-feat" data-f="${f}">${opt('', inheritLabel, (features || {})[f] || '')}${opt('none', 'No access', (features || {})[f])}${opt('view', 'View', (features || {})[f])}${opt('edit', 'View and edit', (features || {})[f])}</select>`).join('')}</div>`;
  }
  function readFeatures(root, prefix) {
    const out = {};
    root.querySelectorAll(`.${prefix}-feat`).forEach((s) => { if (s.value) out[s.dataset.f] = s.value; });
    return out;
  }
  function flagsHtml(prefix, flags) {
    return Object.entries(FLAG_LABELS).map(([k, l]) => `<label class="toggle-label block"><input type="checkbox" class="${prefix}-flag" value="${k}" ${checked((flags || []).includes(k))}> ${esc(l)}</label>`).join('');
  }
  const readFlags = (root, prefix) => Array.from(root.querySelectorAll(`.${prefix}-flag:checked`)).map((x) => x.value);
  function tagPermRow(p = { tag: '', permission: 'view', sections: [] }) {
    const all = !p.sections || p.sections.length === 0;
    return `<div class="perm-row perm-row-wide">
      <input type="text" class="perm-tag" list="perm-tag-list" value="${esc(p.tag)}" placeholder="tag, * for all, or untagged">
      <select class="perm-level">${opt('view', 'View', p.permission)}${opt('edit', 'Edit', p.permission)}</select>
      <button type="button" class="btn btn-ghost btn-sm perm-remove" title="Remove">&times;</button>
      <div class="perm-sections ${p.permission === 'edit' ? '' : 'hidden'}"><span class="muted small">Can change:</span>
        <label class="toggle-label"><input type="checkbox" class="perm-sec-all" ${checked(all)}> Everything</label>
        ${Object.entries(SECTION_LABELS).map(([k, l]) => `<label class="toggle-label perm-sec-one ${all ? 'hidden' : ''}"><input type="checkbox" class="perm-sec" value="${k}" ${checked(all || p.sections.includes(k))}> ${esc(l)}</label>`).join('')}
      </div>
    </div>`;
  }
  function bindTagPerms(root, addBtn, box) {
    const bind = () => {
      root.querySelectorAll('.perm-row').forEach((row) => {
        row.querySelector('.perm-remove').onclick = () => row.remove();
        const lvl = row.querySelector('.perm-level');
        lvl.onchange = () => row.querySelector('.perm-sections').classList.toggle('hidden', lvl.value !== 'edit');
        const allBox = row.querySelector('.perm-sec-all');
        allBox.onchange = () => row.querySelectorAll('.perm-sec-one').forEach((x) => x.classList.toggle('hidden', allBox.checked));
      });
    };
    bind();
    addBtn.onclick = () => { box.insertAdjacentHTML('beforeend', tagPermRow()); bind(); };
  }
  function readTagPerms(root) {
    return Array.from(root.querySelectorAll('.perm-row')).map((row) => {
      const permission = row.querySelector('.perm-level').value;
      const all = row.querySelector('.perm-sec-all').checked;
      return {
        tag: row.querySelector('.perm-tag').value.trim(), permission,
        sections: permission === 'edit' && !all ? Array.from(row.querySelectorAll('.perm-sec:checked')).map((x) => x.value) : [],
      };
    }).filter((p) => p.tag);
  }

  async function openUserModal(user) {
    const isNew = !user;
    const u = user || { username: '', role: 'viewer', permissions: [], access: {} };
    const a = u.access || {};
    const [tags, gr] = await Promise.all([API.get('/api/security-tags').catch(() => []), API.get('/api/groups').catch(() => ({ groups: [] }))]);
    const groups = gr.groups || [];
    const ov = openOverlay(isNew ? 'Add user' : `Edit user: ${esc(u.username)}`, `
      <form id="user-form" autocomplete="off">
        <div class="form-row">
          <div class="form-group"><label>Username</label><input type="text" id="u-name" value="${esc(u.username)}" required></div>
          <div class="form-group"><label>${isNew ? 'Password' : 'New password (blank keeps the current one)'}</label>
            <input type="password" id="u-pass" ${isNew ? 'required' : ''} autocomplete="new-password"></div>
        </div>
        <div class="form-group"><label>Role</label>
          <select id="u-role">${opt('admin', 'Admin (everything, including users)', u.role)}${opt('editor', 'Editor (can change everything except users)', u.role)}${opt('viewer', 'Viewer (can look; edits hosts only where a tag allows)', u.role)}</select></div>
        <div id="u-perms-wrap">
          ${groups.length ? `<div class="form-group"><label>Groups</label><div class="cat-checks">${groups.map((g) => `<label class="toggle-label"><input type="checkbox" class="u-group" value="${g.id}" ${checked((a.groups || []).includes(g.id))}> ${esc(g.name)}</label>`).join('')}</div></div>` : ''}
          <details class="fieldset" ${Object.keys(a.features || {}).length ? 'open' : ''}><summary><strong>Areas of the app</strong> <span class="muted small">(leave on "From role / groups" for the default)</span></summary>
            ${featureGridHtml('u', a.features, 'From role / groups')}
          </details>
          <fieldset class="fieldset"><legend>Special Permissions</legend>${flagsHtml('u', a.flags)}</fieldset>
          <fieldset class="fieldset"><legend>Hosts by Security Tag</legend>
            <p class="muted small">Leave empty for the role's default. <span class="mono">*</span> means every tag; <span class="mono">untagged</span> means hosts without a tag. An edit permission can be limited to some parts of the host (the rest stays read-only).</p>
            <div id="u-perms">${(u.permissions || []).map(tagPermRow).join('')}</div>
            <datalist id="perm-tag-list"><option value="*"><option value="untagged">${(tags || []).map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
            <button type="button" id="u-add-perm" class="btn btn-secondary btn-sm">+ Add host permission</button>
          </fieldset>
        </div>
        ${!isNew && u.id ? '<fieldset class="fieldset" id="u-account"><legend>Account</legend><p class="muted">Loading...</p></fieldset>' : ''}
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="u-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">${isNew ? 'Create user' : 'Save user'}</button>
        </div>
      </form>`, { large: true, sticky: true });
    const $ = ov.$;
    bindTagPerms(ov.el, $('#u-add-perm'), $('#u-perms'));
    const syncRole = () => $('#u-perms-wrap').classList.toggle('hidden', $('#u-role').value === 'admin');
    $('#u-role').onchange = syncRole;
    syncRole();
    $('#u-cancel').onclick = ov.close;
    // Account: theme, language, two-factor sign-in and API tokens of an existing user.
    let acct = null;
    const loadAccount = async () => {
      const box = $('#u-account');
      if (!box) return;
      try { acct = await API.get(`/api/users/${u.id}/account`); } catch (err) { box.innerHTML = `<legend>Account</legend><p class="form-error">${esc(err.message)}</p>`; return; }
      const themes = window.CMDdyTheme ? window.CMDdyTheme.list() : [];
      box.innerHTML = `<legend>Account</legend>
        <div class="form-row">
          <div class="form-group"><label for="u-theme">Theme</label><select id="u-theme" data-nodirty>${opt('', 'Not chosen (default)', acct.theme)}${themes.map((th) => opt(th.key, th.name, acct.theme)).join('')}</select></div>
          <div class="form-group"><label for="u-lang">Language</label><select id="u-lang" class="no-i18n" data-nodirty>${opt('', 'Not chosen (browser language)', acct.language)}${LANGUAGES.map(([c, l]) => opt(c, l, acct.language)).join('')}</select></div>
        </div>
        <div class="form-group"><label>Two-Factor Sign-In</label>
          <p>${acct.totp ? '<span class="badge badge-accent">Authenticator app</span> ' : ''}${acct.passkeys ? `<span class="badge badge-accent">${acct.passkeys} passkey${acct.passkeys === 1 ? '' : 's'}</span> ` : ''}${!acct.totp && !acct.passkeys ? '<span class="muted">Off</span>' : `<button type="button" class="btn btn-danger btn-sm" id="u-2fa-reset">Remove two-factor sign-in</button>`}</p></div>
        <div class="form-group"><label>API Tokens</label>
          ${(acct.tokens || []).length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>${acct.tokens.map((tk) => `<tr><td>${esc(tk.name)}<div class="muted small mono">${esc(tk.prefix)}…</div></td>
            <td>${tk.expires_at ? esc(formatTime(tk.expires_at)) : '<span class="muted">never</span>'}</td><td>${tk.last_used_at ? esc(formatTime(tk.last_used_at)) : '<span class="muted">never</span>'}</td>
            <td><button type="button" class="btn btn-danger btn-sm u-tok-del" data-id="${tk.id}" data-name="${esc(tk.name)}">Revoke</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No API tokens.</p>'}</div>`;
      const reset = box.querySelector('#u-2fa-reset');
      if (reset) {
        reset.onclick = async () => {
          if (!await confirmAction(`Remove ${u.username}'s authenticator app and passkeys? They sign in with their password alone until they set two-factor sign-in up again.`)) return;
          try { await API.del(`/api/users/${u.id}/2fa`); Toast.show('Two-factor sign-in removed', 'success'); loadAccount(); } catch (err) { Toast.show(err.message, 'error'); }
        };
      }
      box.querySelectorAll('.u-tok-del').forEach((b) => {
        b.onclick = async () => {
          if (!await confirmAction(`Revoke ${u.username}'s token "${b.dataset.name}"? Anything using it stops working.`)) return;
          try { await API.del(`/api/tokens/${b.dataset.id}`); Toast.show('Token revoked', 'success'); loadAccount(); } catch (err) { Toast.show(err.message, 'error'); }
        };
      });
      // Theme and language are saved right away.
      ['u-theme', 'u-lang'].forEach((id) => {
        box.querySelector(`#${id}`).onchange = async () => {
          const body = id === 'u-theme' ? { theme: box.querySelector('#u-theme').value } : { language: box.querySelector('#u-lang').value };
          try { await API.put(`/api/users/${u.id}/prefs`, body); Toast.show('Saved', 'success'); } catch (err) { Toast.show(err.message, 'error'); }
        };
      });
    };
    loadAccount();
    $('#user-form').onsubmit = async (e) => {
      e.preventDefault();
      const role = $('#u-role').value;
      const permissions = role === 'admin' ? [] : readTagPerms(ov.el);
      const access = role === 'admin' ? { features: {}, flags: [], groups: [] } : {
        features: readFeatures(ov.el, 'u'), flags: readFlags(ov.el, 'u'),
        groups: Array.from(ov.$$('.u-group:checked')).map((x) => Number(x.value)),
      };
      const payload = { username: $('#u-name').value.trim(), password: $('#u-pass').value, role, permissions, access };
      try {
        if (isNew) await API.post('/api/users', payload);
        else await API.put(`/api/users/${u.id}`, payload);
        Toast.show('User saved', 'success');
        ov.close();
        loadUsersList();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  async function openGroupModal(group, usersIn) {
    const isNew = !group;
    const g = group || { name: '', description: '', features: {}, flags: [], tags: [], members: [] };
    const [users, tags] = await Promise.all([usersIn ? Promise.resolve(usersIn) : API.get('/api/users').catch(() => []), API.get('/api/security-tags').catch(() => [])]);
    const members = (users || []).filter((u) => !u.is_super && u.role !== 'admin');
    const ov = openOverlay(isNew ? 'Add group' : `Edit group: ${esc(g.name)}`, `
      <form id="group-form">
        <div class="form-row">
          <div class="form-group"><label>Name</label><input type="text" id="g-name" value="${esc(g.name)}" required placeholder="Media team"></div>
          <div class="form-group"><label>Description</label><input type="text" id="g-desc" value="${esc(g.description || '')}"></div>
        </div>
        <div class="form-group"><label>Members</label>${members.length ? `<div class="cat-checks">${members.map((u) => `<label class="toggle-label"><input type="checkbox" class="g-member" value="${u.id}" ${checked(g.members.includes(u.id))}> ${esc(u.username)} <span class="muted small">(${esc(u.role)})</span></label>`).join('')}</div>` : '<p class="muted small">No non-admin users yet.</p>'}</div>
        <fieldset class="fieldset"><legend>Areas of the App</legend>${featureGridHtml('g', g.features, 'Not set (member\'s role decides)')}</fieldset>
        <fieldset class="fieldset"><legend>Special Permissions</legend>${flagsHtml('g', g.flags)}</fieldset>
        <fieldset class="fieldset"><legend>Hosts by Security Tag</legend>
          <div id="g-perms">${(g.tags || []).map(tagPermRow).join('')}</div>
          <datalist id="perm-tag-list"><option value="*"><option value="untagged">${(tags || []).map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
          <button type="button" id="g-add-perm" class="btn btn-secondary btn-sm">+ Add host permission</button>
        </fieldset>
        <div class="modal-footer"><button type="button" class="btn btn-secondary" id="g-cancel">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Create group' : 'Save group'}</button></div>
      </form>`, { large: true, sticky: true });
    bindTagPerms(ov.el, ov.$('#g-add-perm'), ov.$('#g-perms'));
    ov.$('#g-cancel').onclick = ov.close;
    ov.$('#group-form').onsubmit = async (e) => {
      e.preventDefault();
      const payload = { name: ov.$('#g-name').value.trim(), description: ov.$('#g-desc').value.trim(), features: readFeatures(ov.el, 'g'),
        flags: readFlags(ov.el, 'g'), tags: readTagPerms(ov.el), members: Array.from(ov.$$('.g-member:checked')).map((x) => Number(x.value)) };
      try {
        if (isNew) await API.post('/api/groups', payload);
        else await API.put(`/api/groups/${g.id}`, payload);
        Toast.show('Group saved', 'success');
        ov.close();
        loadUsersList();
      } catch (err) { Toast.show(err.message, 'error'); }
    };
  }

  // ========== Audit Log ==========
  function renderAudit(main) {
    main.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div><h3>Audit Trail</h3><p class="muted">Persistent log of user and system actions.</p></div>
          <div class="btn-row">
            <span id="audit-page-info" class="muted"></span>
            <button id="audit-prev" class="btn btn-secondary btn-sm">Prev</button>
            <button id="audit-next" class="btn btn-secondary btn-sm">Next</button>
          </div>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead>
          <tbody id="audit-body"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
        </table></div>
      </div>`;
    document.getElementById('audit-prev').onclick = () => { state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit); loadAuditPage(); };
    document.getElementById('audit-next').onclick = () => { state.auditOffset += state.auditLimit; loadAuditPage(); };
    state.auditOffset = 0;
    loadAuditPage();
  }

  async function loadAuditPage() {
    try {
      const res = await API.get(`/api/audit?offset=${state.auditOffset}&limit=${state.auditLimit}`);
      const logs = res.logs || [];
      const total = res.total || 0;
      const tbody = document.getElementById('audit-body');
      if (!tbody) return;
      tbody.innerHTML = logs.length === 0 ? '<tr><td colspan="4" class="muted">No audit entries.</td></tr>' : logs.map((l) => `
        <tr><td class="muted nowrap">${esc(formatTime(l.created_at))}</td>
        <td><span class="badge ${l.username === 'system' ? 'badge-muted' : 'badge-accent'}">${esc(l.username)}</span></td>
        <td class="mono">${esc(l.action)}</td><td>${esc(l.details)}</td></tr>`).join('');
      const start = total === 0 ? 0 : state.auditOffset + 1;
      const end = Math.min(total, state.auditOffset + logs.length);
      document.getElementById('audit-page-info').textContent = `${start}-${end} of ${total}`;
      document.getElementById('audit-prev').disabled = state.auditOffset <= 0;
      document.getElementById('audit-next').disabled = state.auditOffset + state.auditLimit >= total;
    } catch (e) {
      Toast.show(e.message, 'error');
    }
  }

  // ========== Bootstrapping ==========

  // ========== Help: markdown viewer ==========
  // Documents come from /help-files/ (README.md, CHANGELOG.md and docs/). Links between
  // them stay inside the viewer, so every document has its own address:
  // #/help/docs/getting-started.md#a-heading.
  const HELP_HOME = 'docs/index.md';
  const helpCache = new Map();
  function helpResolve(base, href) {
    const dir = base.includes('/') ? base.slice(0, base.lastIndexOf('/') + 1) : '';
    const out = [];
    (href.startsWith('/') ? href.slice(1) : dir + href).split('/').forEach((seg) => {
      if (seg === '..') out.pop(); else if (seg !== '.' && seg !== '') out.push(seg);
    });
    return out.join('/');
  }
  function slugify(t) { return t.toLowerCase().replace(/<[^>]+>/g, '').replace(/[^\w\- ]+/g, '').trim().replace(/ /g, '-'); }

  // A small, safe Markdown renderer: everything is escaped first, so documents can't add
  // HTML or scripts. Covers headings, paragraphs, lists (nested), code blocks, quotes,
  // tables, links, images, emphasis, inline code and rules.
  function renderMarkdown(md, file) {
    const link = (href) => {
      if (/^(https?:|mailto:)/i.test(href)) return { url: href, ext: true };
      if (href.startsWith('#')) return { url: `#/help/${file}${href}` };
      const [p, frag] = href.split('#');
      const target = helpResolve(file, p);
      if (/\.md$/i.test(target)) return { url: `#/help/${target}${frag ? `#${frag}` : ''}` };
      return { url: `/help-files/${target}`, ext: true };
    };
    const inline = (t) => {
      const codes = [];
      let h = esc(t).replace(/`([^`]+)`/g, (m, c) => { codes.push(c); return `\u0000${codes.length - 1}\u0000`; });
      h = h.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+&quot;([^&]*)&quot;)?\)/g, (m, alt, src, title) => {
        const u = link(src.replace(/&amp;/g, '&'));
        return `<img src="${esc(u.url)}" alt="${alt}" ${title ? `title="${title}"` : ''} loading="lazy">`;
      });
      h = h.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, txt, href) => {
        const u = link(href.replace(/&amp;/g, '&'));
        return `<a href="${esc(u.url)}"${u.ext ? ' target="_blank" rel="noopener noreferrer"' : ''}>${txt}</a>`;
      });
      h = h.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (m, pre, u) => `${pre}<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
      h = h.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[^\w*])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>').replace(/(^|\W)_([^_\s][^_]*)_(?=\W|$)/g, '$1<em>$2</em>');
      return h.replace(/\u0000(\d+)\u0000/g, (m, i) => `<code>${esc(codes[Number(i)])}</code>`);
    };
    const src = md.replace(/\r\n/g, '\n').split('\n');
    const out = [];
    let i = 0;
    const isTableSep = (l) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l);
    const cells = (l) => l.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
    const listRe = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
    const parseList = (indent) => {
      const first = src[i].match(listRe);
      const ordered = /\d/.test(first[2]);
      const items = [];
      while (i < src.length) {
        const m = src[i].match(listRe);
        if (!m || m[1].length < indent) break;
        if (m[1].length > indent) { items[items.length - 1].sub.push(parseList(m[1].length)); continue; }
        if (/\d/.test(m[2]) !== ordered) break;
        const item = { text: m[3], sub: [] };
        items.push(item);
        i++;
        while (i < src.length && src[i].trim() && !listRe.test(src[i]) && /^\s+/.test(src[i])) { item.text += ` ${src[i].trim()}`; i++; }
        if (i < src.length && !src[i].trim() && i + 1 < src.length && (src[i + 1].match(listRe) || [])[1]?.length >= indent) i++;
      }
      const tag = ordered ? 'ol' : 'ul';
      return `<${tag}>${items.map((it) => `<li>${inline(it.text)}${it.sub.join('')}</li>`).join('')}</${tag}>`;
    };
    while (i < src.length) {
      const l = src[i];
      if (!l.trim()) { i++; continue; }
      const fence = l.match(/^\s*(```|~~~)\s*([\w+-]*)/);
      if (fence) {
        const body = [];
        i++;
        while (i < src.length && !src[i].trim().startsWith(fence[1])) { body.push(src[i]); i++; }
        i++;
        out.push(`<pre class="md-code"><code${fence[2] ? ` data-lang="${esc(fence[2])}"` : ''}>${esc(body.join('\n'))}</code></pre>`);
        continue;
      }
      const hm = l.match(/^(#{1,6})\s+(.*?)\s*#*$/);
      if (hm) {
        const n = hm[1].length;
        out.push(`<h${n} id="${esc(slugify(hm[2]))}">${inline(hm[2])}</h${n}>`);
        i++;
        continue;
      }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) { out.push('<hr>'); i++; continue; }
      if (/^\s*>/.test(l)) {
        const body = [];
        while (i < src.length && /^\s*>/.test(src[i])) { body.push(src[i].replace(/^\s*>\s?/, '')); i++; }
        let inner = renderMarkdown(body.join('\n'), file);
        let cls = 'md-quote';
        inner = inner.replace(/^<p><strong>(Note|Tip|Warning|Important)<\/strong>:?\s*/i, (m, k) => { cls += ` md-${k.toLowerCase()}`; return `<p><strong>${k}:</strong> `; });
        out.push(`<blockquote class="${cls}">${inner}</blockquote>`);
        continue;
      }
      if (l.includes('|') && i + 1 < src.length && isTableSep(src[i + 1])) {
        const head = cells(l);
        i += 2;
        const rows = [];
        while (i < src.length && src[i].includes('|') && src[i].trim()) { rows.push(cells(src[i])); i++; }
        out.push(`<div class="table-wrap"><table class="md-table"><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
        continue;
      }
      if (listRe.test(l)) { out.push(parseList(l.match(listRe)[1].length)); continue; }
      const para = [];
      while (i < src.length && src[i].trim() && !/^(#{1,6}\s|\s*```|\s*~~~|\s*>)/.test(src[i]) && !listRe.test(src[i]) && !(src[i].includes('|') && i + 1 < src.length && isTableSep(src[i + 1]))) { para.push(src[i].trim()); i++; }
      out.push(`<p>${inline(para.join(' '))}</p>`);
    }
    return out.join('\n');
  }

  async function helpFetch(file) {
    if (helpCache.has(file)) return helpCache.get(file);
    const r = await fetch(`/help-files/${file.split('/').map(encodeURIComponent).join('/')}`, { credentials: 'same-origin' });
    if (!r.ok) throw new Error(`${file} was not found`);
    const text = await r.text();
    helpCache.set(file, text);
    return text;
  }

  async function renderHelp() {
    const main = document.getElementById('main-content');
    const [path, frag] = (state.subRoute || HELP_HOME).split('#');
    const file = /\.md$/i.test(path) ? path : HELP_HOME;
    main.innerHTML = `<div class="help-page">
      <div class="help-bar">
        <a class="btn btn-secondary btn-sm" href="#/help/${HELP_HOME}">Contents</a>
        <button type="button" class="btn btn-secondary btn-sm" id="help-back" title="Back">&#8592; Back</button>
        <span class="mono small muted help-path">${esc(file)}</span>
        <input type="search" id="help-search" class="input-sm" placeholder="Search the help...">
      </div>
      <div class="help-results hidden" id="help-results"></div>
      <article class="card help-doc" id="help-doc"><p class="muted">Loading...</p></article></div>`;
    main.querySelector('#help-back').onclick = () => window.history.back();
    const doc = main.querySelector('#help-doc');
    try {
      doc.innerHTML = renderMarkdown(await helpFetch(file), file);
      const t = doc.querySelector('h1');
      if (t) document.getElementById('page-title').textContent = `Help: ${t.textContent}`;
      if (frag) { const el = document.getElementById(frag); if (el) el.scrollIntoView(); }
    } catch (e) {
      doc.innerHTML = `<p class="form-error">${esc(e.message)}</p><p><a href="#/help/${HELP_HOME}">Back to the contents</a></p>`;
    }
    // Same-document anchors scroll without reloading the page.
    doc.addEventListener('click', (e) => {
      const a = e.target.closest('a[href^="#/help/"]');
      if (!a) return;
      const [p, f] = a.getAttribute('href').slice(7).split('#');
      if (p === file && f) { e.preventDefault(); window.history.replaceState(null, '', a.getAttribute('href')); const el = document.getElementById(f); if (el) el.scrollIntoView({ behavior: 'smooth' }); }
    });
    const search = main.querySelector('#help-search');
    const results = main.querySelector('#help-results');
    let timer;
    search.oninput = () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const q = search.value.trim().toLowerCase();
        if (q.length < 2) { results.classList.add('hidden'); return; }
        const index = await helpFetch(HELP_HOME).catch(() => '');
        const files = [...new Set([HELP_HOME, 'README.md', ...[...index.matchAll(/\]\(([^)#\s]+\.md)/g)].map((m) => helpResolve(HELP_HOME, m[1]))])];
        const hits = [];
        await Promise.all(files.map(async (f) => {
          const txt = await helpFetch(f).catch(() => '');
          const idx = txt.toLowerCase().indexOf(q);
          if (idx < 0) return;
          const title = (txt.match(/^#\s+(.*)$/m) || [null, f])[1];
          let heading = '';
          txt.slice(0, idx).split('\n').forEach((ln) => { const m = ln.match(/^#{2,4}\s+(.*)$/); if (m) heading = m[1]; });
          const snip = txt.slice(Math.max(0, idx - 80), idx + 120)
            .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/```\w*|[*`|>]|^#+\s*/gm, ' ').replace(/\s+/g, ' ').trim();
          hits.push({ f, title, heading, snip });
        }));
        results.classList.remove('hidden');
        results.innerHTML = hits.length ? hits.map((h) => `<a class="help-hit" href="#/help/${esc(h.f)}${h.heading ? `#${esc(slugify(h.heading))}` : ''}"><strong>${esc(h.title)}</strong>${h.heading ? ` <span class="muted">› ${esc(h.heading)}</span>` : ''}<div class="small muted">…${esc(h.snip)}…</div></a>`).join('')
          : '<p class="muted small">Nothing found.</p>';
      }, 200);
    };
  }

  // ========== Input rules ==========
  // Fields with a known shape are checked with validator.js (vendored) plus the native HTML
  // constraints (required, min, max, step, pattern, type). Rules are declarative: a
  // selector, the validator.js methods any one of which must accept each item, how a
  // multi-value field splits into items, and the message. Markup can declare the same
  // with data-v="isIP|isIPRange" data-v-list="lines" data-v-allow="private_ranges"
  // data-v-opts='{"isFQDN":{"require_tld":false}}' data-v-msg="...".
  // Characters that can never be valid are dropped as they are typed (strip); a wrong
  // value is explained beneath the field and stops the save.
  const FQDN_LOOSE = { require_tld: false, allow_underscores: true };
  const FQDN_WILD = { require_tld: false, allow_underscores: true, allow_wildcard: true };
  const URL_HTTP = { protocols: ['http', 'https'], require_protocol: true, require_tld: false, allow_underscores: true };
  const PLACEHOLDER = /^\{[\w.-]+\}$/;
  const INPUT_RULES = [
    { sel: '.ep-pt, #r-dest-port, #tn-port, #tn-check-port, input[type="number"][id$="port"], input[data-v="isPort"]', strip: /[^0-9]/g, max: 5, v: ['isPort'],
      msg: 'Enter a port number from 1 to 65535' },
    { sel: '.ep-host, #tn-host, #sp-hostname', strip: /[\s,/]/g, v: ['isFQDN', 'isIP'], opts: { isFQDN: FQDN_LOOSE }, alt: [PLACEHOLDER, /^\[[\w:.%]+\]$/],
      msg: 'Enter one host name or IP address (letters, digits, dots and dashes)' },
    { sel: '#r-dest-host', strip: /\s/g, list: 'comma', port: true, v: ['isFQDN', 'isIP'], opts: { isFQDN: FQDN_LOOSE }, alt: [PLACEHOLDER],
      msg: 'Host names or IPs, comma separated, each with an optional :port' },
    { sel: '#h-hostnames', list: 'lines', port: true, v: ['isFQDN', 'isIP', 'isURL'], opts: { isFQDN: FQDN_WILD, isURL: { require_tld: false, allow_underscores: true } },
      alt: [PLACEHOLDER, /^:\d{1,5}$/, /^\*$/], msg: 'Not a host name: "{item}" (one per line, no spaces)' },
    { sel: '#wild-domain', strip: /[\s/]/g, v: ['isFQDN'], pattern: /^(?!\*\.)/,
      msg: 'Enter the domain only, e.g. example.com (it covers *.example.com and example.com)' },
    { sel: '[id$="-l4-sni"], [id$="-l4-httphost"]', list: 'comma', v: ['isFQDN'], opts: { isFQDN: FQDN_WILD },
      msg: 'Host names, comma separated (wildcards like *.example.com allowed)' },
    { sel: 'textarea[id$="-thr-ignore"], textarea[id$="-cs-ignore"], #thr-cs-ban-ip, #thr-cs-unban-ip, #thr-cs-lookup-ip, .tester-row input[id$="-ip"], #ts-ignore, #ts-cs-ignore, #h-maint-bypass, #sa-ips, input[id$="-ip"][data-ban]',
      list: 'lines', v: ['isIP', 'isIPRange'], allow: ['private_ranges'], msg: 'Not an IP address or CIDR range: "{item}"' },
    { sel: '[id$="-ip-values"]', list: 'space', v: ['isIP', 'isIPRange'], allow: ['private_ranges'], when: ['[id$="-ip-type"]', 'remote_ip'],
      msg: 'Not an IP address or CIDR range: "{item}"' },
    { sel: '#tls-email, #su-email, #wz-email, input[type="email"]', strip: /\s/g, v: ['isEmail'], msg: 'Enter an email address' },
    { sel: '#fa-url, #gs-cs-url, #gs-redirect-url, #sso-public, #fa-login, input[type="url"]', strip: /\s/g, v: ['isURL'], opts: { isURL: URL_HTTP },
      msg: 'Enter a full URL starting with http:// or https://' },
    { sel: '#sp-logo, .ep-url', strip: /\s/g, v: ['isURL'], opts: { isURL: URL_HTTP }, alt: [/^\/\S*$/],
      msg: 'Enter an http:// or https:// address, or a path starting with /' },
    { sel: '#sp-host, #sp-cookie', strip: /\s/g, v: ['isFQDN'], opts: { isFQDN: FQDN_LOOSE }, alt: [/^\.[\w.-]+$/], msg: 'Enter a host name, e.g. auth.example.com' },
    { sel: '#sp-admins', list: 'lines', v: ['isEmail'], msg: 'Not an email address: "{item}"' },
    { sel: '#ts-mm-id', strip: /[^0-9]/g, v: ['isInt'], opts: { isInt: { min: 1 } }, msg: 'Enter the numeric MaxMind account ID' },
    { sel: '#rf-country', v: ['isISO31661Alpha2'], msg: 'Enter a two-letter country code, e.g. DE' },
    { sel: '#tls-resolvers', list: 'space', port: true, v: ['isIP'], msg: 'Not an IP address: "{item}" (space separated, each with an optional :port)' },
    { sel: '#ld-ipv4, #lds-ipv4', strip: /\s/g, v: ['isIP'], opts: { isIP: 4 }, msg: 'Enter an IPv4 address, e.g. 192.168.1.10' },
    { sel: '#ld-ipv6, #lds-ipv6', strip: /\s/g, v: ['isIP'], opts: { isIP: 6 }, msg: 'Enter an IPv6 address, e.g. fd00::10' },
  ];
  const SPLIT = { lines: /\n/, comma: /,/, space: /[\s,]+/ };
  function attrRule(el) {
    if (!el.dataset || !el.dataset.v) return null;
    let opts = {};
    try { opts = el.dataset.vOpts ? JSON.parse(el.dataset.vOpts) : {}; } catch { /* bad markup */ }
    return { v: el.dataset.v.split('|'), list: el.dataset.vList, allow: el.dataset.vAllow ? el.dataset.vAllow.split('|') : [], opts, msg: el.dataset.vMsg || 'Check this value: "{item}"' };
  }
  function ruleFor(el) { return (el.matches && INPUT_RULES.find((r) => el.matches(r.sel))) || attrRule(el); }
  function itemOk(r, item) {
    if (!window.validator) return true;
    if ((r.allow || []).includes(item) || (r.alt || []).some((re) => re.test(item))) return true;
    if (r.pattern && !r.pattern.test(item)) return false;
    const tryAll = (x) => r.v.some((m) => window.validator[m] && window.validator[m](x, (r.opts || {})[m]));
    if (tryAll(item)) return true;
    if (!r.port) return false;
    // host:port (or [v6]:port): the host part must pass and the port must be a port.
    const m = item.match(/^(\[[^\]]+\]|[^:]+):(\d{1,5})$/);
    return Boolean(m) && window.validator.isPort(m[2]) && (tryAll(m[1].replace(/^\[|\]$/g, '')) || (r.alt || []).some((re) => re.test(m[1])));
  }
  function ruleMessage(r, el) {
    const v = el.value.trim();
    if (!v || el.disabled) return '';
    if (r.when) {
      const scope = el.closest('form, .tab-pane, fieldset');
      const ctl = scope && scope.querySelector(r.when[0]);
      if (!ctl || ctl.value !== r.when[1]) return '';
    }
    const items = r.list ? v.split(SPLIT[r.list]).map((x) => x.trim()).filter((x) => x && !(r.list === 'lines' && x.startsWith('#'))) : [v];
    const bad = items.find((x) => !itemOk(r, x));
    return bad === undefined ? '' : t(r.msg).replace('{item}', bad);
  }
  // Inline message beneath the field (Sites & Routes dialogs keep their tooltip style).
  function showFieldError(el, msg) {
    const anchor = el.closest('.ss-wrap, .secret-wrap, .dur-field') || el;
    let p = anchor.nextElementSibling && anchor.nextElementSibling.classList.contains('field-error') ? anchor.nextElementSibling : null;
    if (!msg || state.currentRoute === 'sites') { if (p) p.remove(); el.removeAttribute('aria-invalid'); return; }
    if (!p) {
      p = document.createElement('p');
      p.className = 'field-error';
      p.id = `${el.id || `fld-${++labelSeq}`}-err`;
      p.setAttribute('role', 'alert');
      anchor.insertAdjacentElement('afterend', p);
    }
    p.textContent = msg;
    el.setAttribute('aria-invalid', 'true');
    el.setAttribute('aria-describedby', p.id);
  }
  function checkInput(el) {
    const r = ruleFor(el);
    if (!r) return true;
    const msg = ruleMessage(r, el);
    el.setCustomValidity(msg);
    el.classList.toggle('input-invalid', Boolean(msg));
    if (msg) el.title = msg; else if (el.dataset.ruleTitle !== undefined) el.title = el.dataset.ruleTitle;
    showFieldError(el, msg);
    return !msg;
  }
  function prepareInputs(root) {
    root.querySelectorAll('input, textarea').forEach((el) => {
      if (el.dataset.ruled) return;
      const r = ruleFor(el);
      if (!r) return;
      el.dataset.ruled = '1';
      el.dataset.ruleTitle = el.title || '';
      if (r.max && el.type !== 'number') el.maxLength = r.max;
      if (r.v.includes('isPort')) { el.inputMode = 'numeric'; if (el.type === 'number') { el.min = el.min || '1'; el.max = el.max || '65535'; el.step = '1'; } }
      el.spellcheck = false;
      el.autocapitalize = 'off';
      if (el.value) checkInput(el);
    });
  }
  function initInputRules() {
    document.addEventListener('input', (e) => {
      const el = e.target;
      const r = ruleFor(el);
      if (!r) { if (el.classList && el.closest('.form-group') && el.validity && el.validity.valid) showFieldError(el, ''); return; }
      if (r.strip && el.type !== 'number') {
        const pos = el.selectionStart;
        const v = el.value.replace(r.strip, '');
        if (v !== el.value) { const cut = el.value.length - v.length; el.value = v; try { el.setSelectionRange(pos - cut, pos - cut); } catch { /* not a text field */ } }
      }
      checkInput(el);
    }, true);
    document.addEventListener('change', (e) => { if (e.target.matches && e.target.matches('[id$="-ip-type"]')) { const f = e.target.closest('form, .tab-pane, fieldset'); if (f) f.querySelectorAll('[id$="-ip-values"]').forEach(checkInput); } }, true);
    // A save inside a form or dialog with a wrong field is stopped before it runs: every
    // message is shown beneath its field and the first wrong field is scrolled to and focused.
    const guard = (e) => {
      const btn = e.target.closest ? e.target.closest('button[type="submit"], .btn-primary') : null;
      const scope = e.type === 'submit' ? e.target : (btn && (btn.closest('form') || btn.closest('.modal') || btn.closest('.card')));
      if (!scope) return;
      prepareInputs(scope);
      // Native constraints (required, pattern...) only stop real form submits, so a required
      // field elsewhere in the same card never blocks an unrelated button.
      const native = state.currentRoute !== 'sites' && (e.type === 'submit' || (btn && btn.type === 'submit' && btn.form));
      const bad = [...scope.querySelectorAll('input, textarea, select')].filter((el) => {
        if (ruleFor(el)) return !checkInput(el);
        if (!native || el.disabled || !el.offsetParent || !el.willValidate || el.checkValidity()) return false;
        showFieldError(el, el.validationMessage);
        return true;
      });
      if (!bad.length) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      busyBtn = null;
      const el = bad[0];
      const label = el.closest('.form-group')?.querySelector('label')?.textContent.trim() || el.getAttribute('aria-label') || el.placeholder || 'a field';
      Toast.show(`${t('Fix')} ${label.replace(/\s+/g, ' ').replace(/ⓘ/g, '').slice(0, 60)}: ${el.validationMessage}`, 'error', 6000);
      if (el.offsetParent) {
        el.scrollIntoView({ block: 'center', behavior: 'smooth' });
        const focusEl = el.classList.contains('ss-native') ? el.parentElement.querySelector('.ss-input') : el;
        focusEl.focus({ preventScroll: true });
      }
    };
    document.addEventListener('click', guard, true);
    document.addEventListener('submit', guard, true);
    let pending = false;
    new window.MutationObserver(() => {
      if (pending) return;
      pending = true;
      setTimeout(() => { pending = false; prepareInputs(document); }, 150);
    }).observe(document.body, { childList: true, subtree: true });
  }

  document.addEventListener('DOMContentLoaded', async () => {
    initInputRules();
    await setLanguage(pickLanguage(), false);
    const ll = document.getElementById('login-lang');
    if (ll) { ll.innerHTML = languageSelectHtml('login-lang-select'); bindLanguageSelect('login-lang-select'); }
    document.getElementById('sidebar-toggle').onclick = () => setSidebarOpen(!document.getElementById('sidebar').classList.contains('open'));
    document.getElementById('sidebar-backdrop').onclick = () => setSidebarOpen(false);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && document.getElementById('sidebar').classList.contains('open')) setSidebarOpen(false); });
    if (phoneNav && phoneNav.addEventListener) phoneNav.addEventListener('change', () => { if (!phoneNav.matches) setSidebarOpen(false); });
    document.getElementById('sidebar-collapse').onclick = () => setSidebarCollapsed(!document.getElementById('app-shell').classList.contains('sidebar-collapsed'));
    setSidebarCollapsed(localStorage.getItem('cmddy_sidebar_collapsed') === '1');
    document.getElementById('sc-apply').onclick = (e) => applyConfig(e.target);
    document.getElementById('sc-start').onclick = async (e) => {
      const b = e.target;
      b.disabled = true;
      try { await API.post('/api/caddy/start'); Toast.show('Caddy started', 'success'); } catch (err) {
        Toast.show(err.message, 'error', 8000);
        if (err.data && err.data.output) showOutput('Caddy output', err.data.output);
      }
      b.disabled = false;
      refreshTopbarStatus();
    };
    state.lastHash = window.location.hash;
    window.addEventListener('hashchange', async () => {
      if (!state.user) return;
      if (!(await leaveDirty())) { window.history.replaceState(null, '', state.lastHash || '#/dashboard'); return; }
      navigate(window.location.hash);
      state.lastHash = window.location.hash;
    });
    document.addEventListener('visibilitychange', () => { if (!document.hidden && state.user) refreshTopbarStatus(); });

    const pend = document.getElementById('topbar-pending');
    if (pend) pend.onclick = (e) => applyConfig(e.target);

    document.getElementById('login-form').onsubmit = async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('login-error');
      errEl.classList.add('hidden');
      try {
        const codeGroup = document.getElementById('login-code-group');
        const res = await API.post('/api/login', {
          username: document.getElementById('login-username').value.trim(),
          password: document.getElementById('login-password').value,
          code: codeGroup.classList.contains('hidden') ? '' : document.getElementById('login-code').value.trim(),
        });
        codeGroup.classList.add('hidden');
        document.getElementById('login-code').value = '';
        await showApp(res.user);
      } catch (err) {
        if (err.data && err.data.totp_required) {
          const g = document.getElementById('login-code-group');
          const first = g.classList.contains('hidden');
          g.classList.remove('hidden');
          document.getElementById('login-code').focus();
          if (first) return; // first step: just ask for the code
        }
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      }
    };
    document.getElementById('btn-account').onclick = () => openAccountDialog();

    const logout = async () => {
      if (!await confirmAction('Sign out of CMDdy?', { title: 'Sign out', ok: 'Sign out' })) return;
      try { await API.post('/api/logout'); } catch {}
      showLogin();
    };
    document.getElementById('btn-logout-side').onclick = logout;

    try {
      const me = await API.get('/api/me');
      await showApp(me);
    } catch {
      showLogin();
    }
  });
})();
