// Dashboard glance widgets: host system statistics and the other compact views.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors, showWidgets, resetDashboard } = require('./helpers');

test('host system stats are served and the glance widgets render', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const sys = await api(page, 'GET', '/api/dashboard/system');
  expect(sys.status).toBe(200);
  expect(sys.data.cpus).toBeGreaterThan(0);
  expect(sys.data.disks.length).toBeGreaterThan(0); // CI runs on Linux
  expect(sys.data.mem_available).toBe(true);

  await resetDashboard(page);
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
    // The country map is drawn without text (its details are in the hover box).
    if (id === 'g-country-map') await expect(page.locator(`[data-g="${id}"]`).locator('svg.rq-map-svg, p')).toHaveCount(1, { timeout: 15000 });
    else await expect(page.locator(`[data-g="${id}"]`)).not.toBeEmpty({ timeout: 15000 });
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
  await resetDashboard(page);
  await page.goto('/#/dashboard');
  await showWidgets(page, ['tunnel-log']);
  const w = page.locator('#dash-grid .dw[data-w="tunnel-log"]');
  await expect(w).toBeVisible();
  await expect(w.locator('#dash-tunnel-log')).toContainText('tunnel-log-marker connected', { timeout: 15000 }); // filled by the next refresh
  expect(errors).toEqual([]);
});

test('the dashboard only reads the data of the widgets it shows', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await resetDashboard(page);
  const seen = new Set();
  let sockets = 0;
  page.on('request', (r) => seen.add(new URL(r.url()).pathname));
  page.on('websocket', () => { sockets += 1; });
  await page.goto('/#/dashboard');
  await expect(page.locator('[data-g="sys-glance"] .gl-tile')).toHaveCount(4);
  for (const p of ['/api/metrics', '/api/profiling', '/api/stats/sites', '/api/dashboard/stats', '/api/threat/summary', '/api/caddy/logs/stream']) expect([...seen]).not.toContain(p);
  expect(sockets).toBe(0);

  // Adding a widget loads its data right away.
  await showWidgets(page, ['x-hosts', 'live']);
  await expect(page.locator('#dx-hosts')).toContainText('/');
  await expect.poll(() => sockets).toBeGreaterThan(0);
  expect([...seen]).toContain('/api/dashboard/stats');
  expect(errors, errors.join('\n')).toEqual([]);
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

  await resetDashboard(page);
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

// Country map widget: the gear picks the time range and outcome; info appears only on hover; clicks do nothing.
test('country map widget shades countries and keeps its settings', async ({ page }) => {
  const errors = watchErrors(page);
  const queries = [];
  await page.route(/\/api\/requests\/countries\?/, (route) => {
    queries.push(new URL(route.request().url()).searchParams);
    route.fulfill({ json: { countries: [{ key: 'BR', count: 50, blocked: 5 }, { key: 'DE', count: 5, blocked: 0 }] } });
  });
  await signIn(page);
  await resetDashboard(page);
  await page.goto('/#/dashboard');
  await showWidgets(page, ['g-country-map']);
  const box = page.locator('[data-g="g-country-map"]');
  await expect(box.locator('path.has')).toHaveCount(2);
  await expect(box).not.toHaveClass(/rq-map-blocked/);
  // Default: last 24 hours, all outcomes.
  const from = Number(queries[queries.length - 1].get('from'));
  expect(Math.abs(Date.now() - 86400000 - from)).toBeLessThan(120000);
  expect(queries[queries.length - 1].get('blocked')).toBeNull();
  // No legend or notes on the widget itself.
  await expect(box.locator('.rq-map-note, .rq-map-foot')).toHaveCount(0);
  await box.locator('path[data-id="br"]').dispatchEvent('pointermove', { clientX: 10, clientY: 10 });
  const tip = box.locator('.rq-map-tip');
  await expect(tip).toContainText('Brazil');
  await expect(tip).toContainText('Requests: 50');
  await expect(tip).toContainText('Blocked: 5 (10.0%)');
  await expect(tip).toContainText('Last 24 hours · All outcomes');
  // A plain scroll is left to the page; with Ctrl it zooms the map.
  const svg = box.locator('.rq-map-svg');
  await svg.dispatchEvent('wheel', { deltaY: -100, bubbles: true, cancelable: true });
  await expect(svg).toHaveAttribute('viewBox', '0 0 1010 666');
  await svg.dispatchEvent('wheel', { deltaY: -100, ctrlKey: true, bubbles: true, cancelable: true });
  await expect(svg).not.toHaveAttribute('viewBox', '0 0 1010 666');
  await box.locator('[data-zoom="reset"]').click();
  await expect(svg).toHaveAttribute('viewBox', '0 0 1010 666');
  // Clicking a country stays on the dashboard.
  await box.locator('path[data-id="br"]').dispatchEvent('click');
  await expect(page).toHaveURL(/#\/dashboard/);
  await expect(page.locator('.modal-card')).toHaveCount(0);

  await page.locator('#gw-g-country-map .cm-gear').click();
  const dlg = page.locator('.modal-card', { hasText: 'Map Settings' });
  expect(await dlg.locator('#cm-range option').evaluateAll((os) => os.map((o) => o.textContent))).toEqual(['6 hours', '24 hours', '7 days', '30 days']);
  await dlg.locator('#cm-range').selectOption('604800');
  await dlg.locator('#cm-outcome').selectOption('blocked');
  await dlg.locator('.cm-save').click();
  await expect.poll(() => queries[queries.length - 1].get('blocked')).toBe('1');
  expect(Math.abs(Date.now() - 604800000 - Number(queries[queries.length - 1].get('from')))).toBeLessThan(120000);
  await expect(box).toHaveClass(/rq-map-blocked/);
  // Kept with the user's dashboard in the database, so they survive a reload.
  await page.evaluate(() => window.cmddyFlushDashboard());
  const saved = await api(page, 'GET', '/api/me/dashboard');
  expect(saved.data.settings['g-country-map']).toEqual({ range: '604800', outcome: 'blocked' });
  expect(saved.data.widgets.find((x) => x.id === 'g-country-map').hidden).toBe(false);
  await page.reload();
  await expect(page.locator('[data-g="g-country-map"]')).toHaveClass(/rq-map-blocked/);
  await resetDashboard(page);
  expect(errors, errors.join('\n')).toEqual([]);
});
