// Search (Ctrl+K) over pages, settings and hosts, and the list it uses (static/ui-map.json).
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors, resetDashboard } = require('./helpers');

const open = async (page, text) => {
  await page.keyboard.press('Control+k');
  await expect(page.locator('#search-q')).toBeFocused();
  await expect(page.locator('.search-row').first()).toBeVisible();
  if (text) await page.fill('#search-q', text);
};
const names = (page) => page.locator('.search-name').allTextContents();

test('Ctrl+K finds a setting, opens its tab and marks it', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page);
  expect(await names(page)).toContain('Threat Blocking'); // nothing typed: the pages
  await page.fill('#search-q', 'group addresses');
  await expect(page.locator('.search-row').first()).toContainText('Group Addresses By');
  await expect(page.locator('.search-row').first()).toContainText('Scanner Detection');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/#\/threats\/fail2ban$/);
  await expect(page.locator('.search-hit #ts-scan-group')).toBeInViewport();
  await expect(page.locator('#search-q')).toHaveCount(0);
  // Another setting on the tab that is already open.
  await open(page, 'longest ban');
  await page.keyboard.press('Enter');
  await expect(page.locator('.search-hit #ts-maxban, .search-hit:has([id^=ts-maxban])').first()).toBeInViewport();
  expect(errors).toEqual([]);
});

test('Search: arrow keys, Escape, no results and the top bar button', async ({ page }) => {
  await signIn(page);
  await page.click('#topbar-search');
  await expect(page.locator('.search-row[aria-selected=true]')).toHaveText(/Dashboard/);
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('.search-row[aria-selected=true]')).toHaveText(/Sites & Routes/);
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('ArrowUp');
  await expect(page.locator('.search-row').last()).toHaveAttribute('aria-selected', 'true');
  await page.fill('#search-q', 'zzqqxx');
  await expect(page.locator('#search-list')).toContainText('Nothing found');
  await page.keyboard.press('Escape');
  await expect(page.locator('#search-q')).toHaveCount(0);
  await open(page, 'certificates storage');
  await page.locator('.search-row', { hasText: 'Tab' }).first().click();
  await expect(page).toHaveURL(/#\/certs\/storage$/);
});

test('Search opens a host, and a dialog from its own button', async ({ page }) => {
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'Palette Host', type: 'reverse_proxy', hostnames: 'palette.example.com', dest_scheme: 'http', dest_host: '127.0.0.1', dest_port: '9', enabled: false });
  expect(r.status).toBeLessThan(300);
  try {
    await open(page, 'palette.example');
    await expect(page.locator('.search-row').first()).toContainText('Palette Host');
    await page.keyboard.press('Enter');
    await expect(page.locator('#h-name')).toHaveValue('Palette Host');
    // Search stays out of the way of an open dialog.
    await page.keyboard.press('Control+k');
    await expect(page.locator('#search-q')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await open(page, 'add or edit ip access list');
    await page.keyboard.press('Enter');
    await expect(page.locator('#acl-name')).toBeVisible();
    await page.keyboard.press('Escape');
    // A setting inside a dialog: its page, with where to look.
    await open(page, 'load balancing policy');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#\/sites$/);
    await expect(page.locator('#toast-container')).toContainText('Load balancer');
    await expect(page.locator('#btn-add-site')).toHaveClass(/search-hit/);
  } finally {
    await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
  }
});

test('Search lists only what the account may open', async ({ page }) => {
  await signIn(page);
  const made = await api(page, 'POST', '/api/users', { username: 'searchviewer', password: 'search-viewer-pw1', role: 'viewer' });
  expect(made.status).toBeLessThan(300);
  try {
    await page.evaluate(() => fetch('/api/logout', { method: 'POST' }));
    await signIn(page, 'searchviewer', 'search-viewer-pw1');
    await open(page);
    expect(await names(page)).not.toContain('Users & Permissions');
    await page.fill('#search-q', 'dynamic dns');
    await expect(page.locator('.search-row', { hasText: 'DDNS Updaters' })).toHaveCount(0);
  } finally {
    await page.evaluate(() => fetch('/api/logout', { method: 'POST' }));
    await signIn(page);
    const users = (await api(page, 'GET', '/api/users')).data;
    const u = (users.users || users).find((x) => x.username === 'searchviewer');
    if (u) await api(page, 'DELETE', `/api/users/${u.id}`);
  }
});

test('Search list: every address opens the tab it names', async ({ page }) => {
  test.setTimeout(120000);
  await signIn(page);
  const routes = await page.evaluate(async () => {
    const m = await (await fetch('/static/ui-map.json')).json();
    return m.filter((x) => (x.type === 'tab' && !x.dialog) || x.type === 'page').map((x) => [x.route, x.path[x.path.length - 1]]);
  });
  expect(routes.length).toBeGreaterThan(40);
  for (const [route, name] of routes.filter(([r]) => r.split('/').length === 3)) {
    await page.evaluate((r) => { window.location.hash = r; }, route);
    await expect(page.locator('#main-content .settings-tabs .tab-btn.active').first(), route).toContainText(name);
    expect(await page.evaluate(() => window.location.hash)).toBe(route);
  }
});

test('Search points at a dashboard widget, or says how to add it', async ({ page }) => {
  await signIn(page);
  await resetDashboard(page);
  await open(page, 'system at a glance');
  await page.keyboard.press('Enter');
  await expect(page.locator('.dw[data-w="sys-glance"]')).toHaveClass(/search-hit/);
  await open(page, 'load average bars');
  await page.keyboard.press('Enter');
  await expect(page.locator('#toast-container')).toContainText('not on your dashboard');
});

test('Web Firewall tab shows the Firewall Events card', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/threats/waf');
  await expect(page.locator('#thr-waf-events h3', { hasText: 'Firewall Events' })).toBeVisible();
});
