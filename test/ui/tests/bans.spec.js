// fail2ban bans on Threat Blocking > Overview: filters, refresh on change, extend.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('bans card lives on the Overview tab, not the fail2ban tab', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/threats/fail2ban');
  await expect(page.locator('#gs-scan-card')).toBeVisible();
  await expect(page.locator('#thr-f2b-card')).toBeHidden();
  await page.goto('/#/threats/overview');
  const card = page.locator('#thr-f2b-card');
  await expect(card).toBeVisible();
  const labels = await card.locator('#thr-ban-filters label').allTextContents();
  expect(labels.map((s) => s.trim())).toEqual(['Status', 'Applies To', 'Source', 'Ban Length', 'Search']);
  // It is the last card on the Overview.
  const last = await card.evaluate((c) => [...c.parentElement.children].filter((x) => x.classList.contains('card') && !x.classList.contains('hidden')).pop().id);
  expect(last).toBe('thr-f2b-card');
});

test('bans table waits for Refresh, filters rows, and extends a ban', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const ip = '203.0.113.77';
  const other = '203.0.113.78';
  for (const x of [ip, other]) await api(page, 'POST', '/api/threat/unban', { ip: x });
  const made = await api(page, 'POST', '/api/threat/bans', { ip, duration: 3600, reason: 'ui bans test' });
  expect(made.status).toBe(201);
  await page.goto('/#/threats/overview');
  const card = page.locator('#thr-f2b-card');
  const row = card.locator(`tr[data-ban="${made.data.id}"]`);
  await expect(row).toBeVisible();
  await expect(card.locator('#thr-refresh')).toBeDisabled();

  // A ban added elsewhere does not redraw the table; Refresh lights up instead.
  await api(page, 'POST', '/api/threat/bans', { ip: other, duration: 0, reason: 'ui bans test' });
  await expect(card.locator('#thr-refresh')).toBeEnabled({ timeout: 15000 });
  await expect(card.locator('tr', { hasText: other })).toHaveCount(0);
  await card.locator('#thr-refresh').click();
  await expect(card.locator('tr', { hasText: other })).toHaveCount(1);
  await expect(card.locator('#thr-refresh')).toBeDisabled();

  await card.locator('#thr-f-len').selectOption('perm');
  await expect(row).toHaveCount(0);
  await expect(card.locator('tr', { hasText: other })).toHaveCount(1);
  await card.locator('#thr-f-len').selectOption('');
  await card.locator('#thr-f-q').fill(ip);
  await expect(card.locator('tbody tr')).toHaveCount(1);
  await card.locator('#thr-f-q').fill('');

  // Extend the temporary ban to permanent from the row menu.
  await row.locator('.menu-btn').click();
  await row.locator('.ban-ext[data-part="0"]').click();
  await expect(row.locator('.menu-btn')).toHaveCount(0);
  const list = (await api(page, 'GET', '/api/threat/bans')).data;
  expect(list.find((b) => b.id === made.data.id).expires_at).toBeFalsy();

  for (const x of [ip, other]) await api(page, 'POST', '/api/threat/unban', { ip: x });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('ban tiles say bans are not enforced when Caddy lacks caddy-fail2ban', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/threat/summary*', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.fail2ban = { ...(body.fail2ban || {}), plugin_missing: true, engine_enabled: false };
    body.hosts_fail2ban = 0;
    await route.fulfill({ response: res, json: body });
  });
  await page.goto('/#/threats/overview');
  const tile = page.locator('#thr-tiles .stat-card').first();
  await expect(tile).toContainText('Not enforced');
  await expect(tile.locator('.plugin-missing')).toBeVisible();
  await expect(tile).not.toContainText('protected');
});

test('fail2ban blocking is global with per-host Inherit, Off, Monitor Only and Monitor and Block', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const before = (await api(page, 'GET', '/api/settings')).data.fail2ban_all_hosts;
  await page.goto('/#/threats/fail2ban');
  await expect(page.locator('#gs-f2b-all')).toBeVisible();

  const r = await api(page, 'POST', '/api/hosts', { name: 'f2b-mode', hostnames: `f2b-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  expect(r.status).toBe(201);
  expect(r.data.fail2ban_mode).toBe('');
  for (const all of [false, true]) {
    expect((await api(page, 'PUT', '/api/settings', { fail2ban_all_hosts: all })).status).toBe(200);
    const h = (await api(page, 'GET', `/api/hosts/${r.data.id}`)).data;
    expect(h.fail2ban_enabled).toBe(all);
  }
  // An explicit choice wins over the global setting; partial updates keep it.
  expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { fail2ban_mode: 'off' })).status).toBe(200);
  await api(page, 'PUT', `/api/hosts/${r.data.id}`, { notes: 'kept' });
  let h = (await api(page, 'GET', `/api/hosts/${r.data.id}`)).data;
  expect([h.fail2ban_mode, h.fail2ban_enabled]).toEqual(['off', false]);
  expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { fail2ban_mode: 'maybe' })).status).toBe(400);
  expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { fail2ban_mode: 'monitor' })).status).toBe(200);
  h = (await api(page, 'GET', `/api/hosts/${r.data.id}`)).data;
  expect([h.fail2ban_mode, h.fail2ban_enabled]).toEqual(['monitor', false]);
  await api(page, 'PUT', `/api/hosts/${r.data.id}`, { fail2ban_mode: 'off' });

  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="threats"]').click();
  const sel = page.locator('#h-fail2ban-mode');
  await expect(sel.locator('option')).toHaveText(['Inherit global (monitor and block)', 'Off', 'Monitor Only', 'Monitor and Block']);
  await expect(sel).toHaveValue('off');
  await expect(page.locator('.host-bans')).toBeHidden();
  await expect(page.locator('#h-thr-ignore')).toBeHidden();
  // Monitor Only counts by the rules but blocks nobody, so only the blocking options hide.
  await sel.selectOption('monitor');
  await expect(page.locator('#h-thr-ignore')).toBeVisible();
  await expect(page.locator('.host-bans')).toBeHidden();
  await expect(page.locator('#h-fail2ban-file')).toBeHidden();
  await sel.selectOption('');
  await expect(page.locator('.host-bans')).toBeVisible();
  await page.keyboard.press('Escape');

  await api(page, 'PUT', '/api/settings', { fail2ban_all_hosts: Boolean(before) });
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('fail2ban bans accept CIDR ranges and refuse bad ones', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (const x of ['203.0.113.0/24', '2001:db8:77::/48']) await api(page, 'POST', '/api/threat/unban', { ip: x });
  const v4 = await api(page, 'POST', '/api/threat/bans', { ip: '203.0.113.9/24', duration: 3600, reason: 'ui range test' });
  expect(v4.status).toBe(201);
  expect(v4.data.ip).toBe('203.0.113.0/24');
  const v6 = await api(page, 'POST', '/api/threat/bans', { ip: '2001:db8:77::1/48', duration: 3600, reason: 'ui range test' });
  expect(v6.data.ip).toBe('2001:db8:77::/48');
  for (const bad of ['203.0.113.0/33', '0.0.0.0/0', 'example.com']) {
    expect((await api(page, 'POST', '/api/threat/bans', { ip: bad, duration: 3600 })).status).toBe(400);
  }

  await page.goto('/#/threats/overview');
  const card = page.locator('#thr-f2b-card');
  await expect(card.locator('tr', { hasText: '203.0.113.0/24' })).toHaveCount(1);
  await expect(card.locator('label[for="thr-ban-ip"]')).toHaveText('IP Address or CIDR Range');
  const input = card.locator('#thr-ban-ip');
  await input.fill('203.0.113.0/40');
  await input.blur();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await input.fill('198.51.100.0/24');
  await input.blur();
  await expect(input).not.toHaveAttribute('aria-invalid', 'true');

  for (const x of ['203.0.113.0/24', '2001:db8:77::/48']) await api(page, 'POST', '/api/threat/unban', { ip: x });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('CrowdSec blocking is global with per-host Inherit, Enabled and Disabled', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const before = (await api(page, 'GET', '/api/settings')).data.crowdsec_all_hosts;
  await page.goto('/#/threats/crowdsec');
  await expect(page.locator('#gs-cs-all')).toBeAttached();

  const r = await api(page, 'POST', '/api/hosts', { name: 'cs-mode', hostnames: `cs-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  expect(r.status).toBe(201);
  expect(r.data.crowdsec_mode).toBe('');
  for (const all of [true, false]) {
    expect((await api(page, 'PUT', '/api/settings', { crowdsec_all_hosts: all })).status).toBe(200);
    expect((await api(page, 'GET', `/api/hosts/${r.data.id}`)).data.crowdsec_enabled).toBe(all);
  }
  expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { crowdsec_mode: 'on' })).status).toBe(200);
  await api(page, 'PUT', `/api/hosts/${r.data.id}`, { notes: 'kept' });
  const h = (await api(page, 'GET', `/api/hosts/${r.data.id}`)).data;
  expect([h.crowdsec_mode, h.crowdsec_enabled]).toEqual(['on', true]);
  expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { crowdsec_mode: 'maybe' })).status).toBe(400);

  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="threats"]').click();
  const sel = page.locator('#h-crowdsec-mode');
  await expect(sel.locator('option')).toHaveText(['Inherit global (disabled)', 'Enabled', 'Disabled']);
  await expect(sel).toHaveValue('on');
  await page.keyboard.press('Escape');

  await api(page, 'PUT', '/api/settings', { crowdsec_all_hosts: Boolean(before) });
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('full Caddyfile export comes with and without snippets', async ({ page }) => {
  await signIn(page);
  // A host with fail2ban on imports the shared fail2ban snippet.
  const r = await api(page, 'POST', '/api/hosts', { name: 'snip-export', hostnames: `snip-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', fail2ban_mode: 'on' });
  expect(r.status).toBe(201);
  const text = (p) => page.evaluate(async (u) => (await fetch(u)).text(), p);
  expect(await text('/api/caddyfile/export')).toContain('import cmddy_');
  const flat = await text('/api/caddyfile/export?snippets=0');
  expect(flat).not.toContain('import cmddy_');
  expect(flat).not.toContain('(cmddy_');
  await page.goto('/#/sites');
  await expect(page.locator('#btn-export-all-flat')).toHaveCount(1);
  await expect(page.locator('#btn-export-all-flat')).toHaveText('Export full Caddyfile without snippets');
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
});

test('host Threat Blocking tab: GeoIP first, separate fail2ban and CrowdSec, own bans paged and searchable', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'thr-tab', hostnames: `thr-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', fail2ban_mode: 'on' });
  expect(r.status).toBe(201);
  const ips = Array.from({ length: 7 }, (_, i) => `198.51.100.${200 + i}`);
  for (const ip of ips) await api(page, 'POST', '/api/threat/bans', { ip, host_id: r.data.id, duration: 3600, reason: `own ${ip}` });
  await api(page, 'POST', '/api/threat/bans', { ip: '198.51.100.250', duration: 3600, reason: 'global test ban' });

  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="threats"]').click();
  const pane = page.locator('.tab-pane[data-pane="threats"]');
  const legends = (await pane.locator(':scope > fieldset > legend').allTextContents()).map((s) => s.trim());
  expect(legends.slice(0, 3).map((s) => s.split(' ')[0])).toEqual(['GeoIP', 'fail2ban', 'CrowdSec']);

  // Include Global Bans: optional with Enabled, forced on with Inherit, and shows the count.
  const glob = page.locator('#h-f2b-global');
  await expect(glob).toBeEnabled();
  await expect(page.locator('#h-f2b-global-count')).toHaveText(/^\(Currently \d+ bans\)$/);
  await glob.uncheck();
  await page.selectOption('#h-fail2ban-mode', '');
  await expect(glob).toBeDisabled();
  await expect(glob).toBeChecked();
  await page.selectOption('#h-fail2ban-mode', 'on');

  // Only this host's bans, 5 per page, with a search box.
  const table = page.locator('#h-bans');
  await expect(table.locator('tbody tr')).toHaveCount(5);
  await expect(table).not.toContainText('198.51.100.250');
  await expect(table.locator('.pager')).toContainText('Page 1 of 2');
  await table.locator('.pager [data-pg="1"]').last().click();
  await expect(table.locator('tbody tr')).toHaveCount(2);
  await page.fill('#hb-f-q', '198.51.100.203');
  await expect(table.locator('tbody tr')).toHaveCount(1);
  await page.keyboard.press('Escape');

  for (const ip of [...ips, '198.51.100.250']) await api(page, 'POST', '/api/threat/unban', { ip });
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('CrowdSec tab: AppSec is off without its module, and the access log state links to Settings', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), crowdsec: true, appsec: false } });
  });
  await page.goto('/#/threats/crowdsec');
  await page.reload();
  const sec = page.locator('#gs-cs-card fieldset.fieldset', { has: page.locator('legend', { hasText: 'AppSec (WAF)' }) });
  await expect(sec.locator('.plugin-missing')).toBeVisible();
  await expect(page.locator('#gs-as-url')).toBeDisabled();
  await expect(page.locator('#gs-as-fail')).toHaveValue('closed');
  const log = page.locator('#gs-cs-card fieldset.fieldset', { has: page.locator('legend', { hasText: 'Access Log' }) });
  await expect(log.locator('legend .badge')).toHaveText('Off');
  await expect(log.locator('a[href="#/settings/caddy"]')).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('AppSec is global with per-host Inherit, Enabled and Disabled', async ({ page }) => {
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'AppSec Mode', hostnames: 'appsec-mode.example.com', type: 'reverse_proxy', enabled: true, port_443: true, dest_host: '127.0.0.1', dest_port: '3000' });
  expect(r.data.appsec_mode).toBe('');
  try {
    expect((await api(page, 'PUT', '/api/settings', { appsec_url: 'ftp://x' })).status).toBe(400);
    expect((await api(page, 'PUT', '/api/settings', { appsec_all_hosts: true, appsec_url: 'http://127.0.0.1:7422' })).status).toBe(200);
    expect((await api(page, 'GET', `/api/hosts/${r.data.id}`)).data.appsec_enabled).toBe(true);
    expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { appsec_mode: 'off' })).status).toBe(200);
    expect((await api(page, 'GET', `/api/hosts/${r.data.id}`)).data.appsec_enabled).toBe(false);
    expect((await api(page, 'PUT', `/api/hosts/${r.data.id}`, { appsec_mode: 'maybe' })).status).toBe(400);
  } finally {
    await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
    await api(page, 'PUT', '/api/settings', { appsec_all_hosts: false, appsec_url: '' });
  }
});
