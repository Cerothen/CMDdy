const { test, expect } = require('@playwright/test');
const { watchErrors, signIn, api, setRefresh } = require('./helpers');

test('host list: route-only features get a route badge, a feature filter finds them, groups fold, hostnames open the site', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const stamp = Date.now();
  const fa = (await api(page, 'POST', '/api/forward-auth', { name: `sso-${stamp}`, url: 'http://sso:9000', auth_path: '/auth', preset: 'custom' })).data;
  const both = (await api(page, 'POST', '/api/hosts', { name: `feat-both-${stamp}`, hostnames: `both-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', lan_only: true })).data.id;
  const routed = (await api(page, 'POST', '/api/hosts', { name: `feat-route-${stamp}`, hostnames: `route-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  const l4 = (await api(page, 'POST', '/api/hosts', { name: `feat-l4-${stamp}`, type: 'l4', l4_protocol: 'tcp', l4_matcher: 'any', dest_host: '127.0.0.1', dest_port: '22', port_80: false, port_443: false, custom_ports: 'tcp:23460' })).data.id;
  const lanRoute = { path_matcher: '/admin/*', type: 'reverse_proxy', dest_host: '10.0.0.1', dest_port: '81', access_override: true, access: { lan_only: true, forward_auth_id: fa.id } };
  await api(page, 'POST', `/api/hosts/${both}/routes`, lanRoute);
  await api(page, 'POST', `/api/hosts/${routed}/routes`, lanRoute);

  // Forward auth used only by routes is not "unused".
  const usage = (await api(page, 'GET', '/api/access-usage')).data;
  expect((usage.forward_auth[String(fa.id)] || { hosts: [] }).hosts.length).toBe(2);

  await page.goto('/#/sites');
  const card = (id) => page.locator(`.site-card[data-id="${id}"]`);
  // LAN only on the host and a route: one badge, host colour. Only on a route: route colour.
  await expect(card(both).locator('.badge[data-feat="lan_only"]')).toHaveCount(1);
  await expect(card(both).locator('.badge-route[data-feat="lan_only"]')).toHaveCount(0);
  await expect(card(both).locator('.badge-route[data-feat="forward_auth"]')).toHaveCount(1);
  await expect(card(routed).locator('.badge-route[data-feat="lan_only"]')).toHaveCount(1);

  // Hostnames open the site in a new tab.
  const link = card(routed).locator('a.site-link');
  await expect(link).toHaveAttribute('href', `https://route-${stamp}.example.com`);
  await expect(link).toHaveAttribute('target', '_blank');

  // Feature filter: all checked features must match (host or route).
  await page.fill('#sites-filter', `feat-`);
  await page.click('#sites-feat-btn');
  await page.locator('#sites-feat input[value="forward_auth"]').check();
  await expect(card(both)).toBeVisible();
  await expect(card(routed)).toBeVisible();
  await expect(card(l4)).toBeHidden();
  await page.locator('#sites-feat input[value="routes"]').check();
  await expect(card(routed)).toBeVisible();
  await expect(page.locator('#sites-feat-btn')).toContainText('(2)');
  await page.locator('#sites-feat input[value="routes"]').uncheck();
  await page.locator('#sites-feat input[value="forward_auth"]').uncheck();
  await page.keyboard.press('Escape');
  await expect(card(l4)).toBeVisible();

  // The Layer 4 group folds and stays folded after a reload.
  await page.locator('.site-group-head[data-group="l4"] .group-fold').click();
  await expect(card(l4)).toBeHidden();
  await expect(card(both)).toBeVisible();
  await page.reload();
  await expect(card(both)).toBeVisible();
  await expect(card(l4)).toBeHidden();
  await page.locator('.site-group-head[data-group="l4"] .group-fold').click();
  await expect(card(l4)).toBeVisible();

  for (const id of [both, routed, l4]) await api(page, 'DELETE', `/api/hosts/${id}`);
  await api(page, 'DELETE', `/api/forward-auth/${fa.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('dashboard Backend Health updates rows in place, keeps its filter across refreshes and opens sites in a new tab', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  // Show every row (the table shows 5 by default).
  expect((await api(page, 'PUT', '/api/me/dashboard', { settings: { health: { rows: '0' } } })).status).toBe(200);
  await setRefresh(page, 2000);
  const stamp = Date.now();
  // The table's rows come from a stub: whether real checks have run yet depends on Caddy.
  const rows = Array.from({ length: 11 }, (_, i) => ({ id: 9000 + i, name: `hc-${i}-${stamp}`, kind: 'host', type: 'reverse_proxy', enabled: true,
    hostnames: `hc${i}-${stamp}.example.com`, status: { state: 'up', overall: 'up', mode: 'tcp', target: '127.0.0.1:9', last_ms: 5, failures: 0 }, outages: 0, down_seconds: 0 }));
  let calls = 0;
  await page.route('**/api/health/summary*', (route) => {
    calls += 1;
    // Later refreshes: one backend's response time changes, one host is removed and one added.
    const now = calls < 3 ? rows : [...rows.slice(0, 10).map((r, i) => (i === 3 ? { ...r, status: { ...r.status, last_ms: 77 } } : r)),
      { ...rows[0], id: 9100, name: `hc-new-${stamp}`, hostnames: `hcnew-${stamp}.example.com` }];
    return route.fulfill({ json: { hours: 24, rows: now } });
  });
  await page.goto('/#/dashboard');
  const box = page.locator('#dash-health .tt-search');
  await expect(box).toBeVisible();
  await box.fill(`hc-3-${stamp}`);
  await expect(page.locator('#dash-health tbody tr:not(.hidden)')).toHaveCount(1);
  const open = page.locator('#dash-health tbody tr:not(.hidden) .dh-open');
  await expect(open).toHaveAttribute('href', `https://hc3-${stamp}.example.com`);
  await expect(open).toHaveAttribute('target', '_blank');
  // Refreshes keep the table and its unchanged rows; values change in place and only the
  // removed and added hosts' rows go and come. The filter stays.
  await page.locator('#dash-health table').evaluate((t) => { t.dataset.old = '1'; });
  await page.locator('#dash-health tr[data-key="host-9003"]').evaluate((tr) => { tr.dataset.old = '1'; });
  await expect(page.locator('#dash-health tr[data-key="host-9100"]')).toHaveCount(1, { timeout: 15000 });
  await expect(page.locator('#dash-health table[data-old]')).toHaveCount(1);
  await expect(page.locator('#dash-health tr[data-key="host-9003"][data-old]')).toContainText('77');
  await expect(page.locator('#dash-health tr[data-key="host-9010"]')).toHaveCount(0);
  await expect(page.locator('#dash-health tbody tr')).toHaveCount(11);
  await expect(page.locator('#dash-health .table-toolbar')).toHaveCount(1);
  await expect(page.locator('#dash-health .tt-search')).toHaveValue(`hc-3-${stamp}`);
  await expect(page.locator('#dash-health tbody tr:not(.hidden)')).toHaveCount(1);
  expect((await api(page, 'PUT', '/api/me/dashboard', { settings: { health: {} } })).status).toBe(200);
  await setRefresh(page, 5000);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('host list: one button clears the text and feature filters', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const stamp = Date.now();
  const id = (await api(page, 'POST', '/api/hosts', { name: `clr-${stamp}`, hostnames: `clr-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  await page.goto('/#/sites');
  const card = page.locator(`.site-card[data-id="${id}"]`);
  const clear = page.locator('#sites-clear-filters');
  await expect(card).toBeVisible();
  await expect(clear).toBeDisabled();
  await page.fill('#sites-filter', 'no-such-host-xyz');
  await page.click('#sites-feat-btn');
  await page.locator('#sites-feat input[value="routes"]').check();
  await page.keyboard.press('Escape');
  await expect(card).toBeHidden();
  await expect(clear).toBeEnabled();
  await clear.click();
  await expect(card).toBeVisible();
  await expect(page.locator('#sites-filter')).toHaveValue('');
  await expect(page.locator('#sites-feat input[value="routes"]')).not.toBeChecked();
  await expect(page.locator('#sites-feat-btn')).not.toContainText('(');
  await expect(clear).toBeDisabled();
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('hosts sharing a hostname on a port get a CONFLICT badge naming the others', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const stamp = Date.now();
  const hn = `dup-${stamp}.example.com`;
  const a = (await api(page, 'POST', '/api/hosts', { name: `dup-a-${stamp}`, hostnames: hn, type: 'reverse_proxy', enabled: true, dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  const b = (await api(page, 'POST', '/api/hosts', { name: `dup-b-${stamp}`, hostnames: hn, type: 'reverse_proxy', enabled: true, dest_host: '127.0.0.1', dest_port: '81' })).data.id;
  await page.goto('/#/sites');
  const badge = (id) => page.locator(`.site-card[data-id="${id}"] .host-conflict`);
  await expect(badge(a)).toHaveText('CONFLICT');
  await expect(badge(a)).toHaveAttribute('title', new RegExp(`dup-b-${stamp}`));
  await expect(badge(b)).toHaveAttribute('title', new RegExp(`dup-a-${stamp}`));
  await api(page, 'DELETE', `/api/hosts/${a}`);
  await api(page, 'DELETE', `/api/hosts/${b}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('host list: HTTPS badges show only exceptions, and the backend status filter narrows hosts', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const stamp = Date.now();
  const secure = (await api(page, 'POST', '/api/hosts', { name: `hs-secure-${stamp}`, hostnames: `hs-secure-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', force_https: true, hsts_enabled: true, health: { mode: 'off' } })).data.id;
  const plain = (await api(page, 'POST', '/api/hosts', { name: `hs-plain-${stamp}`, hostnames: `hs-plain-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', force_https: false, hsts_enabled: false, health: { mode: 'off' } })).data.id;
  try {
    await page.goto('/#/sites');
    const card = (id) => page.locator(`.site-card[data-id="${id}"]`);
    await expect(card(secure)).toBeVisible();
    await expect(card(secure).locator('.site-title')).not.toContainText('HSTS');
    await expect(card(secure).locator('.site-title')).not.toContainText('Force HTTPS');
    await expect(card(plain).locator('.site-title')).toContainText('Not HSTS');

    // Neither host has health checks: both are "Not Monitored", neither is "Up".
    await page.fill('#sites-filter', `hs-`);
    await page.selectOption('#sites-health', 'up');
    await expect(card(secure)).toBeHidden();
    await expect(card(plain)).toBeHidden();
    await page.selectOption('#sites-health', 'none');
    await expect(card(secure)).toBeVisible();
    await expect(card(plain)).toBeVisible();
    await page.click('#sites-clear-filters');
    await expect(page.locator('#sites-health')).toHaveValue('');
  } finally {
    for (const id of [secure, plain]) await api(page, 'DELETE', `/api/hosts/${id}`);
  }
  expect(errors, errors.join('\n')).toEqual([]);
});

test('dashboard Backend Health gear sets the row limit, sort and down-only filter', async ({ page }) => {
  const errors = watchErrors(page);
  const st = (state, ms) => ({ state, overall: state, mode: 'tcp', target: '127.0.0.1:9', last_ms: ms, failures: state === 'down' ? 3 : 0 });
  const rows = Array.from({ length: 8 }, (_, i) => ({ id: 9500 + i, name: `bh-${i}`, kind: 'host', type: 'reverse_proxy', enabled: true,
    hostnames: `bh${i}.example.com`, status: st(i < 2 ? 'down' : 'up', 10 + i), outages: i, down_seconds: i * 60 }));
  await page.route('**/api/health/summary*', (route) => route.fulfill({ json: { hours: 24, rows } }));
  await signIn(page);
  expect((await api(page, 'PUT', '/api/me/dashboard', { settings: { health: {} } })).status).toBe(200);
  await page.goto('/#/dashboard');
  const card = page.locator('#dash-health-card');
  await expect(card.locator('a[href="#/monitoring/health"].btn')).toHaveCount(0);
  const names = card.locator('tbody tr td:first-child');
  // Default: 5 rows, longest down time in the last 24 hours first.
  await expect(names).toHaveText(['bh-7', 'bh-6', 'bh-5', 'bh-4', 'bh-3']);
  await expect(card.locator('.dh-count')).toHaveText('Showing 5 of 8');
  await card.locator('.dh-gear').click();
  await page.selectOption('#dh-rows', '10');
  await page.selectOption('#dh-sort', 'name');
  await page.selectOption('#dh-dir', 'asc');
  await page.locator('#dh-down').check();
  await page.locator('.dh-save').click();
  await expect(names).toHaveText(['bh-0', 'bh-1']);
  await page.evaluate(() => window.cmddyFlushDashboard && window.cmddyFlushDashboard());
  await page.reload();
  await expect(names).toHaveText(['bh-0', 'bh-1']);
  expect((await api(page, 'PUT', '/api/me/dashboard', { settings: { health: {} } })).status).toBe(200);
  expect(errors, errors.join('\n')).toEqual([]);
});
