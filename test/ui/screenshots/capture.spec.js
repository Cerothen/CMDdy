// Captures the README and docs screenshots (docs/screenshots/*.png) from a running CMDdy.
// Run by .github/workflows/screenshots.yml; not part of the normal UI test run.
// Every shot uses a different theme (frontend/static/js/theme.js) to show the range.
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
];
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
  expect(new Set(themes).size, 'each screenshot uses its own theme').toBe(themes.length);
  await signIn(page);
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
