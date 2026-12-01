// Captures the README and docs screenshots (docs/screenshots/*.png) from a running CMDdy.
// Run by .github/workflows/screenshots.yml; not part of the normal UI test run.
// Every shot is taken in the dark theme except LIGHT_SHOT, which shows the light theme.
const path = require('path');
const { test, expect } = require('@playwright/test');
const { ADMIN, signIn, api } = require('../tests/helpers');

const OUT = path.resolve(__dirname, '../../../docs/screenshots');
const LIGHT_SHOT = 'sites';
const BACKEND = process.env.DEMO_BACKEND_PORT || '19001';

const DEMO_HOSTS = [
  { name: 'Nextcloud', hostnames: 'cloud.home.example', dest_port: BACKEND, fail2ban_enabled: true, notes: 'Family file sync' },
  { name: 'Grafana', hostnames: 'grafana.home.example', dest_port: BACKEND },
  { name: 'Home Assistant', hostnames: 'ha.home.example', dest_port: BACKEND },
  { name: 'Jellyfin', hostnames: 'media.home.example', dest_port: BACKEND },
  { name: 'Vaultwarden', hostnames: 'vault.home.example', dest_port: BACKEND, fail2ban_enabled: true },
  { name: 'Gitea', hostnames: 'git.home.example', dest_port: BACKEND },
  { name: 'SSH bastion', hostnames: 'ssh.home.example', dest_host: '10.0.0.9', dest_port: '22', health: { mode: 'tcp', timeout_sec: 1 } },
];

const SHOTS = [
  { file: 'dashboard', route: 'dashboard', wait: 6000 },
  { file: 'sites', route: 'sites' },
  { file: 'templates', route: 'templates' },
  { file: 'threat-blocking', route: 'threats' },
  { file: 'web-firewall', route: 'threats/waf' },
  { file: 'certificates-tls', route: 'certs' },
  { file: 'monitoring', route: 'monitoring', wait: 2000 },
  { file: 'request-history', route: 'requests', wait: 1500 },
  { file: 'build-center', route: 'build' },
  { file: 'api-tokens', route: 'account/tokens' },
  { file: 'help', route: 'help' },
];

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
  // CMDdy starts Caddy itself; reload so it serves the demo hosts.
  let res = await api(page, 'POST', '/api/caddy/reload');
  if (res.status >= 300) res = await api(page, 'POST', '/api/caddy/start');
  expect(res.status, JSON.stringify(res.data)).toBeLessThan(300);
});

test('login page', async ({ page }) => {
  await useTheme(page, 'dark');
  await page.goto('/');
  await expect(page.locator('#login-form')).toBeVisible();
  await page.fill('#login-username', ADMIN.user);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/login.png` });
});

test('app pages', async ({ page }) => {
  await useTheme(page, 'dark');
  await signIn(page);
  for (const s of SHOTS) {
    await page.evaluate((t) => window.CMDdyTheme.set(t), s.file === LIGHT_SHOT ? 'light' : 'dark');
    await page.goto(`/#/${s.route}`);
    await settle(page, s.wait);
    await page.screenshot({ path: `${OUT}/${s.file}.png` });
  }
});

test('host editor', async ({ page }) => {
  await useTheme(page, 'dark');
  await signIn(page);
  await page.goto('/#/sites');
  await settle(page);
  await page.locator('.site-card', { hasText: 'Nextcloud' }).locator('.btn-edit-host').click();
  await page.locator('.modal-overlay .tab-btn[data-tab="threats"]').click();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/host-editor.png` });
});
