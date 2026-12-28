// Builds the map of every page, tab, section and setting in the web interface:
// docs/ui-map.md (the tree) and frontend/static/ui-map.json (one entry per item, for the Ctrl+K search).
//
// Run it after the interface changes:
//
//   npm install --no-save acorn@8 parse5@7
//   node build.mjs
//
// It stops with an error when a new dialog is not listed in HOME below.
import { writeFileSync } from 'node:fs';
import { page } from './tree.mjs';
import { vars } from './source.mjs';
const V = (n) => vars.get(n)[0].node;
const obj = (o) => Object.fromEntries(o.properties.map((p) => [p.key.name ?? p.key.value, p.value]));
const js = (n) =>
  n.type === 'ArrayExpression'
    ? n.elements.map(js)
    : n.type === 'ObjectExpression'
      ? Object.fromEntries(Object.entries(obj(n)).map(([k, v]) => [k, js(v)]))
      : n.type === 'Literal'
        ? n.value
        : null;
const titles = js(V('routeTitles')),
  CAT = js(V('CATEGORIES'));
const decode = (s) => s.replace(/&amp;/g, '&');
const pageCache = {};
const P = (...f) => (pageCache[f.join()] ??= page(f[0], f.slice(1)));
const REN = {
  certs: 'renderCerts',
  tls: 'renderTLS',
  threats: 'renderThreats',
  updates: 'renderUpdates',
  clientca: 'renderClientCerts',
  localdns: 'renderLocalDNS',
  ddns: 'renderDDNS',
};
const set = P('renderSettings');
const setTab = (k) => set.main.kids.find((x) => x.t === 'tab' && x.k === k);
const pick = (kids, ids) => (ids ? ids.flatMap((id) => kids.filter((k) => k.id === id)) : kids);
const pages = [];
const add = (k, kids) => pages.push({ t: 'page', name: titles[k], route: `#/${k}`, k, kids });
const tab = (k, name, kids, extra = {}) => ({ t: 'tab', k, name: decode(name), kids, ...extra });
const cat = (c) =>
  add(
    c,
    CAT[c].map((t) => {
      let kids = [];
      for (const s of t.src) {
        if (s.page) kids.push(...pick(P(REN[s.page]).main.kids, s.cards));
        else {
          const st = setTab(s.settings);
          kids.push(...pick(st ? st.kids : [], s.cards));
          if (s.settings === 'caddy') kids.unshift(set.main.kids.find((x) => x.id === 'settings-supervisor-card'));
          if (s.settings === 'webui') {
            const l = set.main.kids.find((x) => x.id === 'site-list-settings');
            if (l && !kids.includes(l)) kids.push(l);
          }
        }
      }
      return tab(t.k, t.l, kids, { help: t.help, plugin: t.plugin, admin: t.admin });
    }),
  );
const wid = {};
const dw = V('DASH_WIDGETS').elements.map((e) => ({
  g: prop(e, 'group'),
  n: prop(e, 'title'),
  id: prop(e, 'id'),
  admin: prop(e, 'admin'),
}));
function prop(o, k) {
  const p = o.properties.find((q) => q.key?.name === k);
  return p?.value.value;
}
dw.forEach((w) => (wid[w.g || 'Other'] ??= []).push({ t: 'item', name: w.n, widget: w.id, admin: w.admin, kids: [] }));
add('dashboard', [
  ...P('renderDashboard').main.kids.filter((k) => ['Auto-Refresh', 'Customize', 'Reset layout'].includes(k.name)),
  { t: 'card', name: 'Widgets', kids: Object.entries(wid).map(([n, kids]) => ({ t: 'section', name: n, kids })) },
]);
add('sites', P('renderSites').main.kids);
add('templates', P('renderTemplates').main.kids);
add('access', P('renderAccessControl').main.kids);
['threats', 'certs', 'monitoring', 'dns', 'settings', 'cmddy'].forEach(cat);
add('build', P('renderPlugins').main.kids);
add('users', P('renderUsers').main.kids);
add('requests', P('renderRequests').main.kids);
const LF = { audit: 'renderAudit', caddy: 'renderCaddyLogs', tunnel: 'renderTunnelLogs' };
add(
  'logs',
  js(V('LOG_TABS')).map(([k, l]) => tab(k, l, P(LF[k]).main.kids)),
);
const AF = { security: 'loadAccountSecurity', tokens: 'loadTokensPane', api: 'loadAPIReference' };
add(
  'account',
  js(V('ACCOUNT_TABS')).map(([k, l]) => tab(k, l, P(AF[k]).main.kids)),
);
add('help', P('renderHelp').main.kids);
// dialogs: function -> [page, tab, name]
// Where each dialog belongs: function name -> [page, tab, name].
const HOME = {
  openDashHealthSettings: ['dashboard'],
  openDashMapSettings: ['dashboard'],
  openCaddyStats: ['settings', 'caddy'],
  openSetupWizard: ['dashboard'],
  openSiteModal: ['sites', '', 'Add or Edit Host'],
  openRouteModal: ['sites', '', 'Add or Edit Route'],
  openCustomBlockEditor: ['sites', '', 'Insert or Edit Custom Directives'],
  openHostStats: ['sites', '', 'Host Statistics'],
  openBulkColour: ['sites', '', 'Colour for Selected Hosts'],
  openMigrationImport: ['sites'],
  pickHostTemplate: ['templates'],
  useTemplate: ['templates', '', 'New From Template'],
  editTemplate: ['templates', '', 'Edit Template'],
  openForwardAuthEditModal: ['access', 'forward', 'Add or Edit Forward Auth Provider'],
  openBasicAuthModal: ['access', 'basic', 'Add or Edit Basic Auth Group'],
  openAccessListModal: ['access', 'ip', 'Add or Edit IP Access List'],
  openPortalModal: ['access', 'security', 'Add or Edit Sign-In Portal'],
  openPolicyModal: ['access', 'security', 'Add or Edit Authorization Policy'],
  openSecUserModal: ['access', 'security', 'Add or Edit Local Account'],
  openDNSProviderDialog: ['certs', 'acme', 'Add or Edit DNS-01 Provider'],
  openCustomCertImport: ['certs', 'certs'],
  openClientCertIssue: ['certs', 'clientca'],
  openNotifyChannel: ['monitoring', 'notify', 'Add or Edit Provider'],
  openNotifyBulkWhen: ['monitoring', 'notify', 'When to Notify (Several Channels)'],
  openStatusHost: ['monitoring', 'status'],
  openLocalDNSServer: ['dns', 'localdns', 'Add or Edit Server'],
  openDDNSLookup: ['dns', 'ddns', 'Add or Edit Lookup'],
  openDDNSUpdater: ['dns', 'ddns', 'Add or Edit Updater'],
  loadTunnelPane: ['settings', 'tunnel'],
  tunnelFwdDialog: ['settings', 'tunnel', 'Add or Edit Port to Forward'],
  tunnelAgentDialog: ['settings', 'tunnel', 'CMDdy Agent'],
  tunnelSharedAgentDialog: ['settings', 'tunnel'],
  bindWireGuard: ['settings', 'tunnel'],
  statusEntryDialog: ['monitoring', 'status', 'Add or Edit Status Page Entry'],
  openRestoreBackup: ['cmddy', 'history'],
  openResetDialog: ['cmddy', 'history'],
  openUploadCaddy: ['build'],
  openCaddyDownloadPage: ['build'],
  openUserModal: ['users', '', 'Add or Edit User'],
  openGroupModal: ['users', '', 'Add or Edit Group'],
  openRequestDetail: ['requests'],
  openTwoFactor: ['account', 'security'],
};
const RUN = [
  'openSetupWizard',
  'openDashHealthSettings',
  'openDashMapSettings',
  'openCaddyStats',
  'openMigrationImport',
  'useTemplate',
  'pickHostTemplate',
  'editTemplate',
  'openBulkColour',
  'openResetDialog',
  'openTwoFactor',
  'openHostStats',
  'openRequestDetail',
];
// Dialogs found by function name, with the page and tab they open from.
const dl = {};
const un = new Set();
for (const p of [...Object.values(pageCache), ...RUN.map((f) => P(f))])
  for (const d of p.dialogs) {
    (dl[d.fn] ??= new Map()).set(d.line, d);
  }
const has = (n) => n.t === 'setting' || n.kids.some(has);
for (const [fn, m] of Object.entries(dl)) {
  for (const d of m.values()) {
    if (!has(d) && !(HOME[fn] || HOME[d.fn])) continue;
    const h = HOME[fn] || HOME[d.fn];
    if (!h) {
      un.add(`${fn}: ${d.name} (line ${d.line})`);
      continue;
    }
    const p = pages.find((x) => x.k === h[0]);
    const at = h[1] ? p.kids.find((x) => x.k === h[1]) : p;
    if (h[2] && !(fn === 'openRouteModal' && !d.kids.some((k) => k.t === 'tab'))) d.name = h[2];
    else if (fn === 'openRouteModal') d.name = 'Add or Edit Layer 4 Route';
    at.kids.push(d);
  }
}

if (un.size) throw new Error(`Dialogs without a place in HOME:\n${[...un].join('\n')}`);
const every = (n, f) => {
  f(n);
  n.kids.forEach((k) => every(k, f));
};
const root = { t: 'root', kids: pages };
// Names the page fills in at run time, and lists that come from the server.
const RENAME = {
  hist: 'History',
  'New provider': 'Identity Provider',
  'Update now to': 'Update now',
  'Refresh Every h': 'Refresh Every (Hours)',
};
// Groups that are empty in the interface as it is now.
const EMPTY = new Set(['Other Events']);
const OPTIONS = { 'ts-scan-group': ['Off', '/8 to /32 (/24 recommended)'] };
// The button that opens each dialog, where one button always does.
const OPENER = {
  'Setup guide': 'btn-setup-guide',
  'Caddy stats': 'btn-caddy-stats',
  'Tunnel stats': 'tn-stats-btn',
  'Add or Edit Host': 'btn-add-site',
  'Edit Template': 'tpl-new',
  'Add or Edit Forward Auth Provider': 'btn-add-fa',
  'Add or Edit Basic Auth Group': 'btn-add-ba',
  'Add or Edit IP Access List': 'btn-add-acl',
  'Add or Edit Sign-In Portal': 'sec-add-portal',
  'Add or Edit Authorization Policy': 'sec-add-policy',
  'Add or Edit Local Account': 'sec-add-user',
  'Add or Edit DNS-01 Provider': 'dns-add',
  'Import a certificate': 'btn-custom-import',
  'Issue a client certificate': 'cc-issue',
  'Add or Edit Provider': 'nc-add',
  'Add or Edit Server': 'lds-add',
  'Add or Edit Lookup': 'ddl-add',
  'Add or Edit Updater': 'ddu-add',
  'Add or Edit Port to Forward': 'tn-add',
  'CMDdy Agent': 'tn-agent-add',
  'Restore a backup': 'restore-go',
  'Reset CMDdy to a fresh install': 'reset-go',
  'Add or Edit User': 'btn-add-user',
  'Add or Edit Group': 'btn-add-group',
  'Two-factor sign-in': 'acc-2fa',
};
const PROVIDER_FIELDS = { 'nc-provider': 1, 'lds-provider': 1, 'ddu-method': 1, 'dnsp-type': 1 };
every(root, (n) => {
  n.kids = n.kids.filter((k) => !EMPTY.has(k.name));
  n.name = RENAME[n.name] || n.name;
  if (OPTIONS[n.id]) n.opts = OPTIONS[n.id];
  if (PROVIDER_FIELDS[n.id]) n.note = 'more fields follow, depending on the choice';
  // One event list per dialog: switches for one channel, No Change lists for several.
  const bulk = n.name === 'When to Notify (Several Channels)';
  if (n.t === 'dialog')
    every(n, (k) => {
      k.kids = k.kids.filter((x) => !(x.t === 'setting' && /^nw-ev-/.test(x.id) && !bulk) && !(bulk && x.kind === 'toggle' && !x.id));
    });
});

// The supervisor card shows its Setup guide button on the dashboard only.
const settingsPage = pages.find((p) => p.k === 'settings');
every(settingsPage, (n) => {
  n.kids = n.kids.filter((k) => k.id !== 'btn-setup-guide');
});

const items = [];
(function add(n, path, ctx) {
  if (n.t !== 'root') {
    path = [...path, n.name];
    if (n.t === 'page') ctx = { route: n.route };
    else if (n.t === 'tab' && !ctx.dialog && n.k) ctx = { ...ctx, route: `${ctx.route}/${n.k}` };
    else if (n.t === 'dialog') ctx = { ...ctx, dialog: n.name, opener: OPENER[n.name] };
    if (n.admin) ctx = { ...ctx, admin: true };
    if (n.plugin) ctx = { ...ctx, plugin: n.plugin };
    items.push({
      type: n.t,
      path,
      ...ctx,
      id: n.id || undefined,
      widget: n.widget,
      control: n.kind,
      info: n.info || undefined,
      options: n.opts,
    });
  }
  n.kids.forEach((k) => add(k, path, ctx));
})(root, [], {});
writeFileSync(new URL('../static/ui-map.json', import.meta.url), `[\n${items.map((i) => JSON.stringify(i)).join(',\n')}\n]\n`);

const md = (s) => s.replace(/</g, '&lt;');
const slug = (s) =>
  s
    .toLowerCase()
    .replace(/[^\w\s-]/g, '')
    .replace(/\s/g, '-');
const out = [];
const LABEL = {
  card: (s) => `**${s}**`,
  section: (s) => `*${s}*`,
  heading: (s) => `*${s}*`,
  dialog: (s) => `**${s}** (dialog)`,
  tab: (s) => `**${s}** (dialog tab)`,
  action: (s) => `${s} (button)`,
};
const line = (n, d) => {
  const extra = n.opts ? `: ${n.opts.map(md).join(' · ')}` : '';
  out.push(`${'  '.repeat(d)}- ${(LABEL[n.t] || ((s) => s))(md(n.name))}${extra}${n.note ? ` (${n.note})` : ''}`);
  n.kids.forEach((k) => line(k, d + 1));
};
for (const p of pages) {
  out.push('', `## ${p.name}`, '', `Address: \`${p.route}\``);
  const own = p.kids.filter((k) => k.t !== 'tab'),
    tabs = p.kids.filter((k) => k.t === 'tab');
  if (own.length) {
    out.push('');
    own.forEach((k) => line(k, 0));
  }
  for (const t of tabs) {
    out.push('', `### ${p.name}: ${t.name}`, '', `Address: \`${p.route}/${t.k}\`${t.admin ? ' (admins only)' : ''}`);
    if (t.kids.length) {
      out.push('');
      t.kids.forEach((k) => line(k, 0));
    }
  }
}
const n = (...t) => items.filter((i) => t.includes(i.type)).length;
writeFileSync(
  new URL('../../docs/ui-map.md', import.meta.url),
  `# Map of the interface

Every page, tab, card, section and setting in CMDdy: ${pages.length} pages, ${n('setting')} settings and ${n('action')} buttons.
Choices are listed after a colon. What you see depends on your permissions, the plugins in your Caddy and the
other settings on the page.

This page is generated from the interface by \`frontend/uimap/build.mjs\`. Don't edit it by hand.

${pages.map((p) => `- [${p.name}](#${slug(p.name)})`).join('\n')}
${out.join('\n')}
`,
);
console.log(`${items.length} items: ${pages.length} pages, ${n('setting')} settings, ${n('action')} buttons`);
