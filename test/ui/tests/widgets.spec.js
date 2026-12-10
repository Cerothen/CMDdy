// Dashboard glance widgets: host system statistics and the other compact views.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors, showWidgets } = require('./helpers');

test('host system stats are served and the glance widgets render', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const sys = await api(page, 'GET', '/api/dashboard/system');
  expect(sys.status).toBe(200);
  expect(sys.data.cpus).toBeGreaterThan(0);
  expect(sys.data.disks.length).toBeGreaterThan(0); // CI runs on Linux
  expect(sys.data.mem_available).toBe(true);

  await page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('cmddy_dash_')).forEach((k) => localStorage.removeItem(k)));
  await page.goto('/#/dashboard');
  const grid = page.locator('#dash-grid');
  // By default only Caddy, the host (glance and information) and backend health are shown.
  await expect(grid.locator('.dw[data-w="sys-glance"]')).toBeVisible();
  await expect(grid.locator('.dw[data-w="sys-info"]')).toBeVisible();
  await expect(grid.locator('.dw[data-w="health"]')).toBeVisible();
  await expect(grid.locator('.dw[data-w="perf"]')).toBeHidden();
  await expect(page.locator('[data-g="sys-glance"] .gl-tile')).toHaveCount(4);
  await expect(grid.locator('.dw[data-w="sys-cpu"]')).toBeHidden();

  await page.click('#dash-edit');
  // Add Widget lists alphabetical groups, each in alphabetical order.
  const groups = await page.locator('#dash-add optgroup').evaluateAll((gs) => gs.map((g) => ({ label: g.label, items: [...g.querySelectorAll('option')].map((o) => o.textContent) })));
  const sorted = (a) => [...a].sort((x, y) => x.localeCompare(y, undefined, { sensitivity: 'base' }));
  expect(groups.map((g) => g.label)).toEqual(sorted(groups.map((g) => g.label)));
  for (const g of groups) expect(g.items).toEqual(sorted(g.items));
  // Auto-refresh sits next to Customize.
  await expect(page.locator('#dash-toolbar #dash-refresh')).toBeVisible();
  const ids = await page.locator('#dash-add option[value^="sys-"], #dash-add option[value^="g-"]').evaluateAll((os) => os.map((o) => o.value));
  expect(ids.length).toBeGreaterThanOrEqual(16); // 18 glance widgets, 2 shown by default
  for (const id of ids) await page.selectOption('#dash-add', id);
  for (const id of ids) {
    await expect(grid.locator(`.dw[data-w="${id}"]`)).toBeVisible();
    await expect(page.locator(`[data-g="${id}"]`)).not.toBeEmpty({ timeout: 15000 });
  }
  await expect(page.locator('[data-g="sys-cpu"] svg.gl-gauge')).toBeVisible();
  await expect(page.locator('[data-g="sys-disk"] .gl-meter').first()).toBeVisible();
  await expect(page.locator('[data-g="sys-mem"] .gl-donut')).toBeVisible();
  // Charts fill in as samples arrive (one per refresh).
  await expect(page.locator('[data-g="sys-cpu-chart"] svg')).toBeVisible({ timeout: 30000 });

  // The choice is kept after a reload.
  await page.reload();
  await expect(grid.locator('.dw[data-w="sys-cpu"]')).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('dashboard SSH tunnel log widget shows the tunnel log while a tunnel is set up', async ({ page }) => {
  const errors = watchErrors(page);
  await page.route('**/api/dashboard/stats', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.global = { ...(body.global || {}), tunnel: { enabled: true, state: 'connected', client: 'builtin', remote: 'relay.example.test' } };
    await route.fulfill({ response: res, json: body });
  });
  await page.route('**/api/settings/tunnel/status', (route) => route.fulfill({ json: { state: 'connected', logs: [{ time: new Date().toISOString(), text: 'tunnel-log-marker connected' }] } }));
  await signIn(page);
  await page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('cmddy_dash_')).forEach((k) => localStorage.removeItem(k)));
  await page.goto('/#/dashboard');
  await showWidgets(page, ['tunnel-log']);
  const w = page.locator('#dash-grid .dw[data-w="tunnel-log"]');
  await expect(w).toBeVisible();
  await expect(w.locator('#dash-tunnel-log')).toContainText('tunnel-log-marker connected');
  expect(errors).toEqual([]);
});

test('dashboard auto-refresh updates values in place without rebuilding widgets', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/dashboard');
  await expect(page.locator('[data-g="sys-glance"] .gl-tile')).toHaveCount(4);
  await expect(page.locator('#dash-status-detail .badge').first()).toBeVisible();
  // Tag the current nodes, refresh every 2 seconds, and check the same nodes are still there.
  await page.evaluate(() => {
    document.querySelector('[data-g="sys-glance"] .gl-tile').cmddyTag = 1;
    document.querySelector('#dash-status-detail .badge').cmddyTag = 1;
  });
  const orig = await page.inputValue('#dash-refresh');
  await page.selectOption('#dash-refresh', '2000');
  await page.waitForTimeout(4500);
  const kept = await page.evaluate(() => [
    document.querySelector('[data-g="sys-glance"] .gl-tile').cmddyTag,
    document.querySelector('#dash-status-detail .badge').cmddyTag,
  ]);
  expect(kept).toEqual([1, 1]);
  // The page-level helper keeps a morphed element's attributes in step with the new markup.
  const morphed = await page.evaluate(() => {
    const el = document.createElement('div');
    el.innerHTML = '<p class="a">one</p><span>x</span>';
    const p = el.firstChild;
    el.morphHTML = '<p class="b">two</p>';
    return [el.firstChild === p, p.className, p.textContent, el.childNodes.length];
  });
  expect(morphed).toEqual([true, 'b', 'two', 1]);
  await page.selectOption('#dash-refresh', orig);
  expect(errors).toEqual([]);
});

test('Local DNS, Dynamic DNS and notification widgets', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const srv = await api(page, 'POST', '/api/localdns/servers', { name: 'Widget AdGuard', provider: 'adguard', enabled: false, url: 'http://127.0.0.1:9', config: { username: 'u', password: 'zz-secret-77' } });
  expect(srv.status).toBe(200);
  const got = await api(page, 'GET', '/api/dashboard/integrations');
  expect(got.status).toBe(200);
  expect(got.data.localdns.servers.map((x) => x.name)).toContain('Widget AdGuard');
  expect(JSON.stringify(got.data)).not.toContain('zz-secret-77'); // no secrets
  expect(Array.isArray(got.data.ddns.updaters)).toBe(true);
  expect(Array.isArray(got.data.ddns.history)).toBe(true);
  expect(typeof got.data.notify.sent_24h).toBe('number');

  await page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('cmddy_dash_')).forEach((k) => localStorage.removeItem(k)));
  await page.goto('/#/dashboard');
  await expect(page.locator('#dash-grid')).toBeVisible();
  const ids = ['g-localdns', 'g-public-ip', 'g-ddns', 'g-ip-history', 'g-notify', 'g-notify-24h'];
  await showWidgets(page, ids);
  await expect(page.locator('[data-g="g-localdns"]')).toContainText('Widget AdGuard', { timeout: 15000 });
  for (const id of ids) await expect(page.locator(`[data-g="${id}"]`)).not.toBeEmpty({ timeout: 15000 });
  await expect(page.locator('[data-g="g-notify-24h"] .gl-tile')).toHaveCount(2);

  await api(page, 'DELETE', `/api/localdns/servers/${srv.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
