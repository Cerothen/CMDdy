// Dashboard glance widgets: host system statistics and the other compact views.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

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
  expect(ids.length).toBeGreaterThanOrEqual(17);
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
  const w = page.locator('#dash-grid .dw[data-w="tunnel-log"]');
  await expect(w).toBeVisible();
  await expect(w.locator('#dash-tunnel-log')).toContainText('tunnel-log-marker connected');
  expect(errors).toEqual([]);
});
