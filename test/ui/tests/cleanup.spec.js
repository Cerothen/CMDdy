// UI checks for the December 2026 cleanup list.
const { test, expect } = require('@playwright/test');
const { signIn, api, showWidgets, watchErrors } = require('./helpers');

test('dashboard live log colours lines by severity, not by stream', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/dashboard');
  await showWidgets(page, ['logs']);
  const lines = page.locator('#log-viewer .log-line');
  await expect.poll(() => lines.count(), { timeout: 20000 }).toBeGreaterThan(0);
  await expect(page.locator('#log-viewer .log-stream-stderr')).toHaveCount(0);
  const info = page.locator('#log-viewer .log-sev-info').first();
  await expect(info).toBeVisible();
  const [infoColour, textColour] = await info.evaluate((el) => [getComputedStyle(el).color, getComputedStyle(document.body).color]);
  expect(infoColour).toBe(textColour);
});

test('sidebar brand name is not clipped at the bottom', async ({ page }) => {
  await signIn(page);
  const overflow = await page.locator('.sidebar-header .brand-title').evaluate((el) => getComputedStyle(el).overflowY);
  expect(overflow).toBe('visible');
});

test('help viewer is centred in the page', async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 900 });
  await signIn(page);
  await page.goto('/#/help');
  const doc = await page.locator('#help-doc').boundingBox();
  const main = await page.locator('#main-content').boundingBox();
  expect(Math.abs((doc.x + doc.width / 2) - (main.x + main.width / 2))).toBeLessThanOrEqual(24);
});

test('new API token scopes use a select per feature and create a scoped token', async ({ page }) => {
  await signIn(page);
  await page.click('#btn-account');
  await page.locator('.account-tabs .tab-btn[data-tab="tokens"]').click();
  const sels = page.locator('.tok-scope');
  await expect(sels.first()).toBeVisible();
  await expect(page.locator('#account-pane input[type=radio]')).toHaveCount(0);
  await page.click('#tok-allview');
  await expect(sels.first()).toHaveValue('view');
  await page.fill('#tok-name', 'select-scopes');
  await page.click('#tok-create');
  await expect(page.locator('#tok-val')).toBeVisible();
  const toks = (await api(page, 'GET', '/api/tokens')).data.tokens;
  const t = toks.find((x) => x.name === 'select-scopes');
  expect(Object.values(t.scopes).every((v) => v === 'view')).toBe(true);
});

test('Monitoring & Alerts keeps Statistics, Statistics API and Status page side by side', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/monitoring');
  const keys = await page.locator('#cat-tabs .tab-btn').evaluateAll((bs) => bs.map((b) => b.dataset.tab));
  const i = keys.indexOf('stats');
  expect(keys.slice(i, i + 3)).toEqual(['stats', 'statsapi', 'status']);
});

test('host editor greys out Force HTTPS when it is forced globally', async ({ page }) => {
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'forced-https', hostnames: `forced-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  await api(page, 'PUT', '/api/settings', { global_force_https: true });
  try {
    await page.goto('/#/sites');
    await page.reload();
    await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
    await page.locator('#site-modal-tabs .tab-btn[data-tab="tls"]').click();
    await expect(page.locator('#h-force-https')).toBeDisabled();
    await expect(page.locator('#h-force-https-global')).toHaveText('Forced globally');
  } finally {
    await api(page, 'PUT', '/api/settings', { global_force_https: false });
    await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
  }
});

// Pretends Caddy lacks some plugins: capabilities come from the real server with keys turned off.
async function withoutPlugins(page, off, extra = {}) {
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    off.forEach((k) => { body[k] = false; });
    await route.fulfill({ response: res, json: { ...body, ...extra } });
  });
}

test('missing plugins show one banner each at the top of a global settings tab', async ({ page }) => {
  await withoutPlugins(page, ['security', 'ratelimit', 'waf', 'geoip']);
  await signIn(page);
  await page.goto('/#/access/security');
  const sec = page.locator('#acc-sec > .tab-banners .plugin-banner');
  await expect(sec).toHaveCount(1);
  await page.goto('/#/access/ratelimit');
  await page.reload();
  const rl = page.locator('#acc-rl > .tab-banners .plugin-banner');
  await expect(rl).toHaveCount(1);
  await expect(page.locator('#acc-rl .card .plugin-banner')).toHaveCount(0); // not nested in the options
  await page.goto('/#/threats/waf');
  await page.reload();
  await expect(page.locator('#cat-pane > .tab-banners .plugin-banner')).toHaveCount(1);
  await expect(page.locator('#cat-pane .card .plugin-banner')).toHaveCount(0);
  // Sites & Routes host dialogs keep their own inline notes (no tab banners there).
  await page.goto('/#/sites');
  await expect(page.locator('#main-content > .tab-banners')).toHaveCount(0);
});

test('GeoIP tab: missing database is a top banner and the global country filter has its own card', async ({ page }) => {
  await page.route('**/api/geoip/status', (route) => route.fulfill({ json: { exists: false, path: '/nowhere/geo.mmdb' } }));
  await withoutPlugins(page, [], { geoip_db: { exists: false, path: '/nowhere/geo.mmdb' } });
  await signIn(page);
  await page.goto('/#/threats/geoip');
  await expect(page.locator('#geo-db-banner #geo-missing')).toBeVisible();
  await expect(page.locator('#gs-geo-filter-card h3')).toHaveText('Global Country Filter');
  await expect(page.locator('#gs-geo-filter-card #gs-geoip-mode')).toBeVisible();
  // Style guide: options sit in titled sections inside the cards.
  const db = page.locator('.tab-pane[data-pane="geoip"] .card').filter({ has: page.locator('#geo-status') });
  await expect(db.locator('fieldset.fieldset > legend')).toHaveText([/^Database File/, /^DB-IP Lite/, /^MaxMind GeoLite2/, /^Attribution/]);
  await expect(db.locator('fieldset.fieldset').filter({ hasText: 'MaxMind GeoLite2' }).locator('#ts-mm-key')).toHaveCount(1);
  await expect(page.locator('#gs-geo-filter-card fieldset.fieldset > legend')).toHaveText([/^Country Filter/]);
});

test('GeoIP tab: a downloaded database can be refreshed from its source, reloading Caddy', async ({ page }) => {
  const geo = { exists: true, path: '/data/geoip/dbip-country-lite.mmdb', size: 4096, modified: new Date().toISOString(), source: 'dbip' };
  await page.route('**/api/geoip/status', (route) => route.fulfill({ json: geo }));
  await withoutPlugins(page, [], { geoip_db: geo });
  let sent = null;
  await page.route('**/api/geoip/download', (route) => { sent = route.request().postDataJSON(); return route.fulfill({ json: { ...geo, reloaded: true } }); });
  await signIn(page);
  await page.goto('/#/threats/geoip');
  const btn = page.locator('#geo-status #geo-refresh');
  await expect(btn).toBeVisible();
  await btn.click();
  await expect(page.locator('.toast', { hasText: 'refreshed and Caddy reloaded' })).toBeVisible();
  expect(sent).toEqual({ source: 'dbip', edition: 'country', reload: true });
  // A database CMDdy didn't download has nothing to refresh from.
  geo.source = '';
  geo.path = '/srv/custom.mmdb';
  await page.reload();
  await expect(page.locator('#geo-status .info-banner')).toBeVisible();
  await expect(page.locator('#geo-refresh')).toHaveCount(0);
});

test('GeoIP tab: automatic database updates offer 1 to 30 days or never and save', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const before = (await api(page, 'GET', '/api/threat/settings')).data;
  await page.goto('/#/threats/geoip');
  const sel = page.locator('#ts-geo-update');
  await expect(sel.locator('option')).toHaveText(['Never', 'Every day', 'Every 4 days', 'Every 7 days', 'Every 14 days', 'Every 30 days']);
  await expect(sel).toHaveValue(String(before.geoip_update_days || 0));
  await expect(page.locator('fieldset.fieldset', { hasText: 'Database File' }).locator('#ts-geo-update')).toHaveCount(1);
  await sel.selectOption('7');
  await page.locator('#settings-form button[type=submit]').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/threat/settings')).data.geoip_update_days).toBe(7);
  expect((await api(page, 'PUT', '/api/threat/settings', { geoip_update_days: 3 })).status).toBe(400);
  await api(page, 'PUT', '/api/threat/settings', { geoip_update_days: before.geoip_update_days || 0 });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('certificates tab offers importing certificates, and hosts pick a custom certificate from a list', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/certs/certs');
  await expect(page.locator('#certs-custom-card h3')).toHaveText('Imported Certificates');
  await page.click('#btn-custom-import');
  await expect(page.locator('#custom-cert-file')).toBeAttached();
  await expect(page.locator('.modal-card', { hasText: 'Import a certificate' })).toContainText('PKCS#12');
  await page.keyboard.press('Escape');
  const r = await api(page, 'POST', '/api/hosts', { name: 'custom-cert', hostnames: `cc-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="tls"]').click();
  await page.selectOption('#h-tls-mode', 'custom');
  await expect(page.locator('#h-tls-custom')).toBeVisible();
  await expect(page.locator('input#h-tls-cert[type=hidden]')).toBeAttached(); // no free-typed paths
  await page.keyboard.press('Escape');
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
});

test('a running Caddy build shows the build notification on every page, with the log and a cancel button', async ({ page }) => {
  let build = { state: 'idle', output: '', steps: 6 };
  let cancels = 0;
  await page.route('**/api/plugins/build', (route) => {
    if (route.request().method() === 'POST') {
      build = { state: 'running', source: 'build_center', output: 'go: downloading a\n', step: 3, steps: 6, stage: 'Downloading modules', elapsed: 5 };
      return route.fulfill({ status: 202, json: build });
    }
    return route.fulfill({ json: build });
  });
  await page.route('**/api/plugins/build/cancel', (route) => {
    cancels++;
    build = { state: 'cancelled', error: 'The build was cancelled', output: 'go: downloading a\nBuild cancelled.\n', steps: 6 };
    return route.fulfill({ status: 202, json: build });
  });
  await page.setViewportSize({ width: 1280, height: 600 });
  await signIn(page);
  await page.goto('/#/build');
  await page.click('#btn-build-caddy');
  await page.click('.modal-footer [data-act="build"]');
  const bar = page.locator('#build-sticky');
  await expect(bar).toBeVisible(); // on the Build Center too, instead of a log in the card
  await expect(page.locator('#build-output')).toHaveCount(0);
  await expect(bar.locator('#bs-open')).toBeHidden();
  await page.goto('/#/dashboard');
  await expect(bar).toBeVisible();
  await expect(bar.locator('.bs-stage')).toHaveText('Downloading modules');
  await expect(bar.locator('.bs-meta')).toContainText('Step 3 of 6');
  await expect(bar.locator('#bs-open')).toBeVisible();
  await bar.locator('#bs-log').click();
  await expect(page.locator('#bl-out')).toContainText('go: downloading a');
  await page.click('#bl-cancel');
  await page.locator('.modal-footer [data-act="yes"]').click();
  await expect(page.locator('#bl-stage')).toContainText('Cancelled');
  await expect(page.locator('#bl-cancel')).toBeHidden();
  expect(cancels).toBe(1);
  await expect(bar).toBeHidden();
});

test('clicking a request shows why it was blocked as the decision steps', async ({ page }) => {
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 1, rows: [
    { id: 7, ts: new Date().toISOString(), host: 'shop.example.com', host_id: 42, method: 'GET', path: '/admin', status: 403, duration_ms: 3, ip: '203.0.113.9', country: 'XX', category: 'blocked_ip', reason: 'IP access list' },
  ] } }));
  await page.route('**/api/hosts/42/test-request', (route) => route.fulfill({ json: {
    verdict: 'Blocked (403)', ip: '203.0.113.9', path: '/admin',
    steps: [{ rule: 'LAN only', result: 'skip', detail: 'off' }, { rule: 'IP access list "Office"', result: 'block', detail: '203.0.113.9 is not allowed', section: 'Access Control' }],
  } }));
  await signIn(page);
  await page.goto('/#/requests');
  await page.locator('.rq-row[data-id="7"]').click();
  const box = page.locator('#rd-why-box');
  await expect(box.locator('legend')).toHaveText('Why was this blocked?');
  await expect(box.locator('.tester-verdict')).toContainText('Blocked (403)');
  await expect(box.locator('.tester-steps li')).toHaveCount(2);
  await expect(box.locator('.tester-steps li.tester-block')).toContainText('IP access list "Office"');
});

test('admins edit a user\'s theme and language, tokens and two-factor sign-in in the user dialog', async ({ page }) => {
  await signIn(page);
  const name = `acct${Date.now()}`;
  await api(page, 'POST', '/api/users', { username: name, password: 'acct-password-1', role: 'viewer' });
  const users = (await api(page, 'GET', '/api/users')).data;
  const u = users.find((x) => x.username === name);
  await page.goto('/#/users');
  await page.locator(`.btn-edit-user[data-id="${u.id}"]`).click();
  const box = page.locator('#u-account');
  await expect(box.locator('#u-theme')).toBeVisible();
  await box.locator('#u-lang').selectOption('de');
  await expect.poll(async () => (await api(page, 'GET', `/api/users/${u.id}/account`)).data.language).toBe('de');
  await expect(box).toContainText('No API tokens.');
  await page.keyboard.press('Escape');
  await api(page, 'DELETE', `/api/users/${u.id}`);
});

test('the language picked in My account is saved to the profile', async ({ page }) => {
  await signIn(page);
  await page.click('#btn-account');
  await expect(page.locator('#acc-lang')).toBeVisible();
  await expect(page.locator('#account-pane')).toContainText('Saved to your account');
  const r = await api(page, 'PUT', '/api/me/language', { language: 'en' });
  expect(r.status).toBe(200);
  expect((await api(page, 'GET', '/api/me')).data.language).toBe('en');
});

test('Settings > Web UI chooses what host items show, and nested routes can be listed', async ({ page }) => {
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'list-opts', hostnames: `opts-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80', notes: 'a note here' });
  const id = r.data.id;
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/api/*', type: 'reverse_proxy', dest_host: '10.0.0.2', dest_port: '9000' });
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/a/very/long/path/that/goes/on/*', type: 'reverse_proxy', dest_host: '10.0.0.3', dest_port: '9000' });
  try {
    await page.goto('/#/cmddy/webui');
    const card = page.locator('#site-list-settings');
    await expect(card).toBeVisible();
    await card.locator('.sl-opt[data-k="notes"]').uncheck();
    await card.locator('.sl-opt[data-k="ports"]').uncheck();
    await card.locator('.sl-opt[data-k="stats"]').uncheck();
    await card.locator('.sl-opt[data-k="routes"]').check();
    await card.locator('#sl-save').click();
    await expect.poll(async () => (await api(page, 'GET', '/api/site-list')).data.routes).toBe(true);
    await page.goto('/#/sites');
    const item = page.locator(`.site-card[data-id="${id}"]`);
    await expect(item.locator('.site-name').first()).toHaveText('list-opts');
    await expect(item.locator('.bulk-sel')).toBeVisible();
    await expect(item.locator('.btn-edit-host')).toBeVisible();
    await expect(item.locator('.site-notes')).toHaveCount(0);
    // Hidden notes leave a badge that shows them on hover.
    await expect(item.locator('.site-title .site-notes-badge')).toHaveAttribute('title', 'a note here');
    await expect(item.locator('.site-ports')).toHaveCount(0);
    await expect(item.locator('.site-stats')).toHaveCount(0);
    const routes = item.locator('.site-route');
    await expect(routes).toHaveCount(2);
    await expect(routes.locator('.site-name')).toContainText(['/api/*', /^Route #\d+$/]);
  } finally {
    await api(page, 'PUT', '/api/settings/site-list', { notes: true, ports: true, stats: true, routes: false });
    await api(page, 'DELETE', `/api/hosts/${id}`);
  }
});

test('sites: a selected host the filter would hide stays as a slim name-only row until unselected', async ({ page }) => {
  await signIn(page);
  const stamp = Date.now();
  const a = (await api(page, 'POST', '/api/hosts', { name: `keep-${stamp}`, hostnames: `keep-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  const b = (await api(page, 'POST', '/api/hosts', { name: `other-${stamp}`, hostnames: `other-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  try {
    await page.goto('/#/sites');
    const ca = page.locator(`.site-card[data-id="${a}"]`);
    const cb = page.locator(`.site-card[data-id="${b}"]`);
    await ca.locator('.bulk-sel').check();
    await page.fill('#sites-filter', `other-${stamp}`);
    await expect(cb).toBeVisible();
    await expect(ca).toBeVisible();
    await expect(ca).toHaveClass(/filtered-selected/);
    await expect(ca.locator('.site-name')).toBeVisible();
    await expect(ca.locator('.site-meta')).toBeHidden();
    await expect(ca.locator('.site-actions')).toBeHidden();
    const [small, normal] = await Promise.all([ca, cb].map((l) => l.evaluate((el) => parseFloat(getComputedStyle(el).fontSize))));
    expect(small).toBeLessThan(normal);
    await ca.locator('.bulk-sel').uncheck();
    await expect(ca).toBeHidden();
  } finally {
    await api(page, 'DELETE', `/api/hosts/${a}`);
    await api(page, 'DELETE', `/api/hosts/${b}`);
  }
});

test('sign-in portals show the automatic cookie domain and hosts the sign-in cannot reach', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/security', async (route) => {
    const res = await route.fetch();
    const portal = { id: 1, name: 'Main', hostname: 'auth.example.com', cookie_domain: '', local_store: true, providers: [] };
    await route.fulfill({ response: res, json: { ...(await res.json()), config: { portals: [portal], policies: [] }, portal_reach: { 1: { cookie_domain: 'example.com', unreachable: ['app.example.org'] } } } });
  });
  await page.goto('/#/access/security');
  await expect(page.locator('#acc-sec tbody tr').first()).toContainText('example.com Automatic');
  await expect(page.locator('#acc-sec .sec-unreachable')).toContainText('app.example.org');
});
