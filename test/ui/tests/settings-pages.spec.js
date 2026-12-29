const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// Proxy Settings / CMDdy Settings / DNS split, the Caddy and SSH Tunnel tabs, error pages and the status page.

test('settings are split into Proxy Settings, CMDdy Settings and DNS; old links move', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings');
  const tabs = page.locator('#cat-tabs .tab-btn');
  await expect(tabs).toHaveCount(3);
  expect(await tabs.evaluateAll((b) => b.map((x) => x.dataset.tab))).toEqual(['caddy', 'tunnel', 'errors']);
  await expect(page.locator('#page-title')).toHaveText('Proxy Settings');
  await expect(page.locator('.nav-link[data-route="settings"] .nav-label')).toHaveText('Proxy Settings');
  await expect(page.locator('.nav-link[data-route="cmddy"]')).toBeVisible();
  await page.locator('.nav-link[data-route="cmddy"]').click();
  await expect(page).toHaveURL(/#\/cmddy\/updates$/);
  expect(await page.locator('#cat-tabs .tab-btn').evaluateAll((b) => b.map((x) => x.dataset.tab))).toEqual(['updates', 'webui', 'sso', 'history']);
  await page.locator('.nav-link[data-route="dns"]').click();
  await expect(page).toHaveURL(/#\/dns\/localdns$/);
  expect(await page.locator('#cat-tabs .tab-btn').evaluateAll((b) => b.map((x) => x.dataset.tab))).toEqual(['localdns', 'ddns']);
  // Bookmarks of the old single settings page still land on the right tab.
  for (const [from, to] of [['settings/history', 'cmddy/history'], ['settings/webui', 'cmddy/webui'], ['settings/requests', 'settings/errors'], ['cmddy/localdns', 'dns/localdns'], ['cmddy/ddns', 'dns/ddns']]) {
    await page.goto(`/#/${from}`);
    await expect(page).toHaveURL(new RegExp(`#/${to}$`));
  }
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Settings > Caddy: HTTPS Upgrade is in Listening Ports and every card uses titled sections', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const pane = page.locator('.tab-pane[data-pane="caddy"]');
  const ports = pane.locator('.card', { has: page.locator('h3', { hasText: 'Listening Ports' }) });
  await expect(ports.locator('legend', { hasText: 'HTTPS Upgrade' })).toBeVisible();
  await expect(ports.locator('#gs-force-https')).toBeVisible();
  // Every option sits in a boxed section (Card > Section > Option).
  const loose = await pane.locator('.card').evaluateAll((cards) => cards.flatMap((c) => [...c.querySelectorAll('input, select, textarea')]
    .filter((el) => !el.closest('fieldset.fieldset') && el.type !== 'hidden').map((el) => el.id || el.name)));
  expect(loose).toEqual([]);
  await expect(page.locator('#settings-caddy-bottom')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Error Pages: dropdowns, per-mode fields, preview and save', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/errors');
  for (const code of ['unknown', '401', '403', '404', '429', '500', '502', '503', '504']) {
    const card = page.locator(`#ep-card-${code}`);
    await expect(card.locator('select.ep-mode')).toBeVisible();
    await expect(card.locator('.card-header .ep-preview')).toBeVisible();
  }
  await expect(page.locator('input[name="gs-unknown"]')).toHaveCount(0);
  await expect(page.locator('#ep-vars-card td', { hasText: '{{client_ip}}' })).toBeVisible();
  const c403 = page.locator('#ep-card-403');
  await expect(c403.locator('.ep-preview')).toBeDisabled();
  await page.selectOption('#ep-403-mode', 'page');
  await expect(page.locator('#ep-403-title')).toBeVisible();
  await expect(page.locator('#ep-403-html')).toBeHidden();
  await page.fill('#ep-403-title', 'Blocked at {{host}}');
  await c403.locator('.ep-preview').click();
  const frame = page.frameLocator('.modal-card .ep-frame');
  await expect(frame.locator('h1')).toHaveText('Blocked at app.example.com');
  await page.keyboard.press('Escape');
  await page.selectOption('#gs-unknown', 'redirect');
  await expect(page.locator('#gs-redirect-url')).toBeVisible();
  await page.selectOption('#gs-unknown', 'none');
  await page.locator('#settings-form button[type=submit]').click();
  await expect.poll(async () => {
    const r = (await api(page, 'GET', '/api/settings/error-pages')).data;
    return r.pages.find((p) => p.code === '403');
  }).toMatchObject({ mode: 'page', title: 'Blocked at {{host}}' });
  // Put it back for other tests.
  await page.selectOption('#ep-403-mode', 'default');
  await page.locator('#settings-form button[type=submit]').click();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Error Pages: the tab is named Error Pages; storing Custom HTML on disk swaps the HTML box for a file path', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/errors');
  await expect(page.locator('#cat-tabs .tab-btn[data-tab="errors"]')).toHaveText('Error Pages');
  // The storage card comes first.
  await expect(page.locator('.tab-pane[data-pane="errors"] .card').first()).toHaveId('ep-storage-card');
  await page.selectOption('#ep-404-mode', 'html');
  await expect(page.locator('#ep-404-html')).toBeVisible();
  await expect(page.locator('#ep-404-path')).toBeHidden();
  await page.locator('#ep-on-disk').check();
  await expect(page.locator('#ep-404-html')).toBeHidden();
  await expect(page.locator('#ep-404-path')).toBeVisible();
  await expect(page.locator('#ep-404-path')).toHaveAttribute('placeholder', /error-pages[\\/]404\.html$/);
  await expect(page.locator('#ep-card-404 .ep-preview')).toBeDisabled();
  // Built-in pages keep their title and message fields.
  await page.selectOption('#ep-403-mode', 'page');
  await expect(page.locator('#ep-403-title')).toBeVisible();
  await expect(page.locator('#ep-403-path')).toBeHidden();
  await page.locator('#settings-form button[type=submit]').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/settings/error-pages')).data.storage).toBe('disk');
  // Put it back for other tests.
  await page.locator('#ep-on-disk').uncheck();
  await page.selectOption('#ep-403-mode', 'default');
  await page.selectOption('#ep-404-mode', 'default');
  await page.locator('#settings-form button[type=submit]').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/settings/error-pages')).data.storage).toBe('caddyfile');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Monitoring > Status Page: Card > Section > Option layout, appearance settings and preview', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/monitoring/status');
  const card = page.locator('#sp-card');
  await expect(card.locator('.card-header #sp-preview')).toBeVisible();
  const legends = await card.locator('legend').evaluateAll((ls) => ls.map((l) => [...l.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join('').trim()));
  expect(legends).toEqual(expect.arrayContaining(['Publishing', 'Content', 'Appearance', 'Services Shown']));
  const loose = await card.evaluate((c) => [...c.querySelectorAll('input, select, textarea')]
    .filter((el) => !el.closest('fieldset.fieldset') && el.type !== 'hidden').map((el) => el.id));
  expect(loose).toEqual([]);
  await page.selectOption('#sp-theme', 'light');
  await page.fill('#sp-footer', 'Contact ops@example.com');
  await page.click('#sp-preview');
  const frame = page.frameLocator('.modal-card .ep-frame');
  await expect(frame.locator('footer')).toContainText('Contact ops@example.com');
  await page.keyboard.press('Escape');
  await page.click('#sp-save');
  await expect.poll(async () => (await api(page, 'GET', '/api/settings/status-page')).data)
    .toMatchObject({ theme: 'light', footer: 'Contact ops@example.com' });
  const cur = (await api(page, 'GET', '/api/settings/status-page')).data;
  await api(page, 'PUT', '/api/settings/status-page', { ...cur, theme: 'dark', footer: '' });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Caddy tab: Memory Limit saves a size or a percentage and refuses anything else', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const field = page.locator('#gs-mem-limit');
  await expect(field).toBeVisible();
  await field.fill('lots');
  expect(await field.evaluate((el) => el.checkValidity())).toBe(false);
  await field.fill('256');
  await page.locator('#settings-save-row button[type=submit]').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/settings')).data.caddy_mem_limit).toBe('256MB');
  await page.reload();
  await expect(page.locator('#gs-mem-limit')).toHaveValue('256MB');
  expect((await api(page, 'PUT', '/api/settings', { caddy_mem_limit: '' })).status).toBe(200);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Settings > SSH tunnel: a password login offers to set up key login', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const settings = { enabled: true, host: 'vps.example.com', port: 22, user: 'tun', auth: 'password', password: '••••••••', client: 'builtin', forwards: [{ remote_bind: '0.0.0.0', remote_port: 443, local_port: 443 }] };
  const status = { state: 'connected', client: 'built-in', forwards: ['0.0.0.0:443 → 127.0.0.1:443'] };
  await page.route('**/api/settings/tunnel', (r) => r.fulfill({ json: { settings, status, key_dir: '/data/tunnel', admin_port: 2019 } }));
  await page.route('**/api/settings/tunnel/status', (r) => r.fulfill({ json: status }));
  let posted = false;
  await page.route('**/api/settings/tunnel/setup-key', (r) => { posted = true; r.fulfill({ json: { settings: { ...settings, auth: 'key', password: '' }, status } }); });
  await page.goto('/#/settings/tunnel');
  const box = page.locator('#tn-keysetup-box');
  await expect(box).toBeVisible();
  await page.click('#tn-keysetup');
  const dlg = page.locator('.modal-card', { hasText: 'key login' });
  await expect(dlg).toContainText('tun@vps.example.com');
  await dlg.locator('[data-act="yes"]').click();
  await expect.poll(() => posted).toBe(true);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('log files: each stream has its own format, off by default, and it is saved', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  for (const id of ['#gs-log-caddy', '#gs-log-access', '#gs-log-cmddy']) {
    await expect(page.locator(id)).toHaveValue('off');
    expect(await page.locator(`${id} option`).evaluateAll((o) => o.map((x) => x.value))).toEqual(['off', 'standard', 'json']);
  }
  await page.selectOption('#gs-log-access', 'json');
  const saved = page.waitForResponse((r) => r.url().endsWith('/api/settings') && r.request().method() === 'PUT');
  await page.locator('#settings-save-row button[type=submit]').click();
  const body = await (await saved).json();
  expect([body.caddy_app_log, body.caddy_access_log, body.cmddy_log]).toEqual(['off', 'json', 'off']);
  await api(page, 'PUT', '/api/settings', { caddy_access_log: 'off' });
  await page.goto('/#/settings/tunnel');
  await expect(page.locator('#tn-log-format')).toHaveValue('off');
  expect(errors, errors.join('\n')).toEqual([]);
});
