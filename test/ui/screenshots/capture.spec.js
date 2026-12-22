// Captures the README and docs screenshots (docs/screenshots/*.png) from a running CMDdy.
// Run by .github/workflows/screenshots.yml; not part of the normal UI test run.
// Shots use different themes (frontend/static/js/theme.js) to show the range: none is used
// again before every theme has been shown.
const path = require('path');
const { test, expect } = require('@playwright/test');
const { ADMIN, signIn, api } = require('../tests/helpers');

const OUT = path.resolve(__dirname, '../../../docs/screenshots');
const BACKEND = process.env.DEMO_BACKEND_PORT || '19001';

const DEMO_HOSTS = [
  { name: 'Nextcloud', hostnames: 'cloud.home.example', dest_port: BACKEND, notes: 'Family file sync' },
  { name: 'Grafana', hostnames: 'grafana.home.example', dest_port: BACKEND },
  { name: 'Home Assistant', hostnames: 'ha.home.example', dest_port: BACKEND },
  { name: 'Jellyfin', hostnames: 'media.home.example', dest_port: BACKEND },
  { name: 'Vaultwarden', hostnames: 'vault.home.example', dest_port: BACKEND },
  { name: 'Gitea', hostnames: 'git.home.example', dest_port: BACKEND },
  { name: 'SSH bastion', hostnames: 'ssh.home.example', dest_host: '10.0.0.9', dest_port: '22', health: { mode: 'tcp', timeout_sec: 1 } },
];

const SHOTS = [
  { file: 'dashboard', route: 'dashboard', theme: 'granite', wait: 6000 },
  { file: 'sites', route: 'sites', theme: 'seafoam' },
  { file: 'templates', route: 'templates', theme: 'paper' },
  { file: 'threat-blocking', route: 'threats', theme: 'crimson' },
  { file: 'web-firewall', route: 'threats/waf', theme: 'terminal' },
  { file: 'certificates-tls', route: 'certs', theme: 'frost' },
  { file: 'monitoring', route: 'monitoring', theme: 'canopy', wait: 2000 },
  { file: 'request-history', route: 'requests', theme: 'obsidian', wait: 1500 },
  { file: 'build-center', route: 'build', theme: 'mocha', wait: 4000 },
  { file: 'api-tokens', route: 'account/tokens', theme: 'dusk' },
  { file: 'help', route: 'help', theme: 'glacier' },
  { file: 'local-dns', route: 'dns/localdns', theme: 'amoled' },
  { file: 'dynamic-dns', route: 'dns/ddns', theme: 'blossom', wait: 1500 },
  { file: 'error-pages', route: 'settings/errors', theme: 'harbour' },
  // Every theme has been shown once: these use one again.
  { file: 'client-certificates', route: 'certs/clientca', theme: 'mocha' },
];
// There are no real servers behind these, so their pages get the answers below.
const now = () => new Date().toISOString();
const port = (remote_port, extra) => ({ protocol: 'tcp', remote_bind: '0.0.0.0', remote_port, local_port: remote_port === 80 ? 18080 : 18444, dest_host: '', agents: [], ...extra });
const FORWARDS = [port(80, { note: 'HTTP' }), port(443, { note: 'HTTPS' }), port(443, { protocol: 'udp', note: 'HTTP/3', agents: [1, 2] }),
  port(25565, { local_port: 25565, dest_host: '192.168.1.40', note: 'Game server', agents: [1] })];
const AGENT = { enabled: true, os_arch: 'linux-amd64', udp_port: 51820, transport: 'wireguard', has_build: true, out_of_sync: false, built_at: now(), agent_version: 'v2026.12.22.0715', server_key: 'set',
  public_key: 'mZ3r0Yq1cXk7Jt5vB8nL2wPsD4fGhA6eTuR9oiKxCjE=' };
const AGENTS = [
  { ...AGENT, id: 1, name: 'VPS Frankfurt', host: 'fra.home.example', tunnel_ip: '172.27.232.2',
    status: { state: 'partial', error: 'port forward failed: tcp 0.0.0.0:25565: bind: address already in use', endpoint: '203.0.113.10:51820',
      forwards: [{ id: 0, ok: true }, { id: 1, ok: true }, { id: 2, ok: true }, { id: 3, ok: false, error: 'bind: address already in use' }] } },
  { ...AGENT, id: 2, name: 'VPS Toronto', host: 'tor.home.example', os_arch: 'linux-arm64', tunnel_ip: '172.27.232.3',
    status: { state: 'connected', endpoint: '198.51.100.20:51820', forwards: [{ id: 0, ok: true }, { id: 1, ok: true }, { id: 2, ok: true }] } },
  { ...AGENT, id: 3, name: 'Office', host: 'office.home.example', os_arch: '', kind: 'shared', transport: 'websocket', udp_port: 443, tunnel_ip: '172.27.232.4',
    status: { state: 'connected', endpoint: 'wss://office.home.example:443/', forwards: [{ id: 0, ok: true }, { id: 1, ok: true }] } },
];
async function demoTunnel(page) {
  const status = { state: 'connected', client: 'CMDdy Agent', since: now() };
  await page.route('**/api/settings/tunnel', async (route) => {
    const res = await route.fetch();
    const d = await res.json();
    return route.fulfill({ response: res, json: { ...d, status, settings: { ...d.settings, enabled: true, client: 'wg_agent', forwards: FORWARDS } } });
  });
  await page.route('**/api/settings/tunnel/status', (route) => route.fulfill({ json: status }));
  await page.route('**/api/settings/tunnel/wg', async (route) => {
    const res = await route.fetch();
    return route.fulfill({ response: res, json: { ...(await res.json()), agents: AGENTS } });
  });
}

const LOGIN_THEME = 'abyss';
const EDITOR_THEME = 'ember';
test.use({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
test.describe.configure({ mode: 'serial' });
test.setTimeout(180000);

function useTheme(page, theme) {
  return page.addInitScript((t) => localStorage.setItem('cmddy_theme', t), theme);
}

async function settle(page, ms = 800) {
  await expect(page.locator('#main-content')).not.toBeEmpty();
  await page.evaluate(() => document.fonts && document.fonts.ready);
  await page.waitForTimeout(ms);
}

test('seed demo data', async ({ page }) => {
  await signIn(page);
  const have = new Set(((await api(page, 'GET', '/api/hosts')).data || []).map((h) => h.name));
  for (const h of DEMO_HOSTS) {
    if (have.has(h.name)) continue;
    const res = await api(page, 'POST', '/api/hosts', {
      type: 'reverse_proxy', enabled: true, port_80: true, dest_scheme: 'http', dest_host: '127.0.0.1', ...h,
    });
    expect(res.status, JSON.stringify(res.data)).toBe(201);
  }
  await api(page, 'POST', '/api/tokens', { name: 'Home Assistant automation', admin: true, expires_days: 365 });
  await api(page, 'POST', '/api/tokens', { name: 'Backup script', admin: true });
  await api(page, 'POST', '/api/threat/bans', { ip: '203.0.113.7', duration: 86400, reason: 'too many failed sign-ins' });
  await api(page, 'POST', '/api/threat/bans', { ip: '198.51.100.23', duration: 0, reason: 'scanner' });
  // Local DNS and Dynamic DNS entries stay disabled: there are no real servers behind them.
  const ld = await api(page, 'GET', '/api/localdns');
  await api(page, 'PUT', '/api/localdns/settings', { ...ld.data.settings, ip_mode: 'manual', ipv4: '192.168.1.10' });
  const ldHave = new Set((ld.data.servers || []).map((x) => x.name));
  for (const sv of [
    { name: 'Pi-hole', provider: 'pihole', url: 'http://192.168.1.2', config: { password: 'demo' }, notes: 'Basement rack' },
    { name: 'AdGuard Home', provider: 'adguard', url: 'http://192.168.1.3:3000', config: { username: 'admin', password: 'demo' } },
  ]) {
    if (!ldHave.has(sv.name)) await api(page, 'POST', '/api/localdns/servers', { enabled: false, ...sv });
  }
  const dd = await api(page, 'GET', '/api/ddns');
  if (!(dd.data.lookups || []).some((x) => x.name === 'Router WAN')) {
    await api(page, 'POST', '/api/ddns/lookups', { name: 'Router WAN', kind: 'http', family: 4, url: 'http://192.168.1.1/status.json',
      extract: 'json', pattern: 'wan.ip', allow_internal: true, enabled: false });
  }
  if (!(dd.data.updaters || []).some((x) => x.name === 'Home IP')) {
    await api(page, 'POST', '/api/ddns/updaters', { name: 'Home IP', enabled: false, method: 'dyndns2',
      config: { username: 'demo', password: 'demo' }, records: [{ name: 'home.example.net', type: 'A' }] });
  }
  const cc = await api(page, 'GET', '/api/client-certs/settings');
  if (cc.data.plugin && !cc.data.ca) {
    await api(page, 'PUT', '/api/client-certs/settings', { enabled: true, days: cc.data.settings.days });
    await api(page, 'POST', '/api/client-certs/ca', { name: 'Home CA' });
    for (const common_name of ['Laptop', 'Phone', 'Old tablet']) await api(page, 'POST', '/api/client-certs', { common_name, user_id: common_name === 'Laptop' ? 0 : null, days: 365 });
    const old = (await api(page, 'GET', '/api/client-certs')).data.find((c) => c.common_name === 'Old tablet');
    await api(page, 'POST', `/api/client-certs/${old.id}/revoke`, { reason: 'lost' });
  }
  // CMDdy starts Caddy itself; reload so it serves the demo hosts.
  let res = await api(page, 'POST', '/api/caddy/reload', { allow_missing: true });
  expect(res.status, JSON.stringify(res.data)).toBeLessThan(300);
  // The dashboard lists backends once each has had its first health check.
  await expect.poll(async () => {
    const h = await api(page, 'GET', '/api/health/summary?hours=24');
    return ((h.data || {}).rows || []).filter((r) => r.status && r.status.last_check).length;
  }, { timeout: 90000 }).toBeGreaterThanOrEqual(DEMO_HOSTS.length);
});

test('login page', async ({ page }) => {
  await useTheme(page, LOGIN_THEME);
  await page.goto('/');
  await expect(page.locator('#login-form')).toBeVisible();
  await page.fill('#login-username', ADMIN.user);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/login.png` });
});

test('app pages', async ({ page }) => {
  const themes = [LOGIN_THEME, EDITOR_THEME, ...SHOTS.map((s) => s.theme)];
  await signIn(page);
  const choices = await page.evaluate(() => window.CMDdyTheme.choices.length - 1); // without System
  expect(new Set(themes).size, 'every theme is shown before one is used again').toBe(Math.min(themes.length, choices));
  // A documentation address in place of this machine's public IP (or a failed lookup).
  await page.route('**/api/ddns', async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const d = await res.json();
    const at = new Date().toISOString();
    d.ipv4 = '203.0.113.42';
    d.lookup_results = Object.fromEntries((d.lookups || []).filter((l) => l.enabled && l.kind === 'http' && l.family === 4)
      .map((l) => [l.id, { ip: '203.0.113.42', source: l.name, at, error: '' }]));
    return route.fulfill({ response: res, json: d });
  });
  for (const s of SHOTS) {
    await page.evaluate((t) => window.CMDdyTheme.set(t), s.theme);
    await page.goto(`/#/${s.route}`);
    await settle(page, s.wait);
    await page.screenshot({ path: `${OUT}/${s.file}.png` });
  }
});

test('host editor', async ({ page }) => {
  await useTheme(page, EDITOR_THEME);
  await signIn(page);
  await page.goto('/#/sites');
  await settle(page);
  await page.locator('.site-card', { hasText: 'Nextcloud' }).locator('.btn-edit-host').click();
  await page.locator('.modal-overlay .tab-btn[data-tab="threats"]').click();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/host-editor.png` });
});

test('tunnels', async ({ page }) => {
  await useTheme(page, 'granite');
  await signIn(page);
  await demoTunnel(page);
  await page.goto('/#/settings/tunnel');
  await expect(page.locator('#tn-agents tr[data-id="1"]')).toContainText('Partial');
  await settle(page);
  await page.locator('#tn-agents').evaluate((el) => el.scrollIntoView({ block: 'center' }));
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}/tunnels.png` });
  await page.evaluate((t) => window.CMDdyTheme.set(t), 'dusk');
  await page.locator('#tn-agents tr[data-id="1"] .tn-ag-edit').click();
  await expect(page.locator('#ag-ports [data-fwd="3"]')).toContainText('Failed');
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/tunnel-agent.png` });
});
