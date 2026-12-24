// UI checks for the certificates, Caddy binaries and Build Center rework.
const { test, expect } = require('@playwright/test');
const { ADMIN, signIn, setInstalled, watchErrors } = require('./helpers');

const fakeCert = (n) => ({ id: `acme/${n}.example.com`, name: `${n}.example.com`, subject: `${n}.example.com`, names: [`${n}.example.com`],
  issuer_name: "Let's Encrypt", status: 'valid', not_after: '2099-01-01T00:00:00Z', has_key: true, hosts: [] });

test('certificates: two row buttons, the rest in a menu, bulk actions for the selection', async ({ page }) => {
  const errors = watchErrors(page);
  let bulk = null;
  await page.route('**/api/certs', (route) => (route.request().method() === 'GET'
    ? route.fulfill({ json: { certificates: [fakeCert('a'), fakeCert('b')], wildcards: [], storage: { dir: '/x', exists: true }, can_export_keys: true } })
    : route.continue()));
  await page.route('**/api/certs/bulk', (route) => { bulk = route.request().postDataJSON(); return route.fulfill({ json: { done: 2, failed: {} } }); });
  await signIn(page);
  await page.goto('/#/certs/certs');
  const row = page.locator('.cert-row').first();
  await expect(row.locator('td.row-actions > .btn')).toHaveText(['Details', 'Re-issue']);
  await row.locator('.menu-btn').click();
  await expect(row.locator('.menu-pop .menu-item')).toHaveText(['Export .crt', 'Export .key', 'Export .pem', 'Delete']);
  await page.keyboard.press('Escape');

  await expect(page.locator('#cert-bulk-actions')).toBeHidden();
  await page.locator('#cert-bulk-all').check();
  await expect(page.locator('#cert-bulk-count')).toHaveText('2 selected');
  await page.locator('#cert-bulk-actions .menu-btn').click();
  await page.locator('[data-cbulk="delete"]').click();
  await page.locator('.modal-footer [data-act="yes"]').click();
  await expect.poll(() => bulk && bulk.action).toBe('delete');
  expect(bulk.ids).toEqual(['acme/a.example.com', 'acme/b.example.com']);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('settings: upload a Caddy executable shows the server check result', async ({ page }) => {
  const errors = watchErrors(page);
  let uploaded = 0;
  await page.route('**/api/caddy/binaries/upload', (route) => { uploaded = route.request().postDataBuffer().length; return route.fulfill({ status: 400, json: { error: 'not a Caddy executable for this system: it is not a Go program (Caddy is one)' } }); });
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await page.click('#gs-bin-upload');
  await expect(page.locator('#cu-go')).toBeDisabled();
  await page.setInputFiles('#cu-file', { name: 'caddy', mimeType: 'application/octet-stream', buffer: Buffer.from('not caddy') });
  await page.click('#cu-go');
  await expect(page.locator('#cu-err')).toContainText('not a Caddy executable');
  expect(uploaded).toBe(9);
  await expect(page.locator('#cu-progress')).toBeHidden();
  await expect(page.locator('#cu-go')).toBeEnabled();
  await expect(page.locator('#gs-bin-download')).toBeVisible();
  expect(errors.filter((e) => !/400/.test(e)), errors.join('\n')).toEqual([]);
});

test('settings: a Caddy upload shows its progress and stops when the dialog closes', async ({ page }) => {
  const errors = watchErrors(page);
  let aborted = false;
  page.on('requestfailed', (r) => { if (r.url().endsWith('/api/caddy/binaries/upload')) aborted = true; });
  await page.route('**/api/caddy/binaries/upload', () => { /* never answers */ });
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await page.click('#gs-bin-upload');
  await expect(page.locator('#cu-progress')).toBeHidden();
  await page.setInputFiles('#cu-file', { name: 'caddy', mimeType: 'application/octet-stream', buffer: Buffer.from('not caddy') });
  await page.click('#cu-go');
  await expect(page.locator('#cu-progress')).toBeVisible();
  await expect(page.locator('#cu-progress [role="progressbar"]')).toHaveAttribute('aria-valuenow', /^\d+$/);
  await expect(page.locator('#cu-go')).toBeDisabled();
  await page.click('#cu-cancel');
  await expect.poll(() => aborted).toBe(true);
  expect(errors, errors.join('\n')).toEqual([]);
});

test("build center: Caddy's download page opens with the plugins of the next build", async ({ page }) => {
  const errors = watchErrors(page);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: [
    { id: 1, module_path: 'github.com/mholt/caddy-l4', version: '', enabled: true },
    { id: 2, module_path: 'github.com/hslatman/caddy-crowdsec-bouncer/http', version: 'v0.9.2', enabled: true },
    { id: 3, module_path: 'github.com/caddy-dns/cloudflare', version: '', enabled: false },
  ] }));
  await signIn(page);
  await page.goto('/#/build');
  await page.click('#bc-get-page');
  await expect(page.locator('#cd-plugins')).toContainText('mholt/caddy-l4');
  const u = new URL(await page.locator('#cd-open').getAttribute('href'));
  expect(u.origin + u.pathname).toBe('https://caddyserver.com/download');
  expect(u.searchParams.getAll('package')).toEqual(['github.com/mholt/caddy-l4', 'github.com/hslatman/caddy-crowdsec-bouncer/http', 'github.com/hslatman/caddy-crowdsec-bouncer']);
  await page.click('#cd-upload');
  await expect(page.locator('#cu-file')).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('setup guide can download the official Caddy instead of building one', async ({ page }) => {
  const errors = watchErrors(page);
  await setInstalled(page, false);
  let caddy = false;
  let posts = 0;
  await page.route('**/api/status', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), caddy_available: caddy } });
  });
  await page.route('**/api/setup/caddy-build', (route) => {
    if (route.request().method() === 'POST') posts++;
    return route.fulfill({ json: { state: 'idle', output: '', caddy_available: caddy } });
  });
  await page.route('**/api/caddy/binaries/download', (route) => {
    caddy = true;
    return route.fulfill({ status: 201, json: { binary: { name: 'caddy_official_20990101-000000' }, version: 'v2.10.0', activated: true, running: false } });
  });
  await page.goto('/');
  await page.fill('#login-username', ADMIN.user);
  await page.fill('#login-password', ADMIN.pass);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('.wz-title')).toHaveText('Installing Caddy');
  await expect(page.locator('#wz-next')).toBeDisabled();
  await page.click('#wz-cb-download');
  await expect(page.locator('#wz-cb-state')).toContainText('Caddy is ready');
  await expect(page.locator('#wz-next')).toBeEnabled();
  await expect(page.locator('#wz-cb-choose')).toBeHidden();
  expect(posts).toBe(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('settings: binaries table pins the one in use, pages by 5 and lists modules per binary', async ({ page }) => {
  const errors = watchErrors(page);
  const builds = Array.from({ length: 9 }, (_, i) => ({ name: `caddy_std_2099010${i}-000000`, path: `/d/bin/caddy_std_2099010${i}-000000`, size: 1000, built_at: '2099-01-01T00:00:00Z', plugins: [], source: 'build' }));
  await page.route('**/api/caddy/binaries', (route) => route.fulfill({ json: { current: builds[6].path, yaml_bin: '/usr/bin/caddy', yaml_bin_found: true, target: 'linux/amd64', binaries: builds } }));
  await page.route('**/api/caddy/binaries/modules?*', (route) => route.fulfill({ json: { modules: ['http', 'http.handlers.reverse_proxy', 'tls'] } }));
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const rows = page.locator('#binaries-list .bin-row');
  await expect(rows).toHaveCount(5);
  await expect(rows.first()).toHaveAttribute('data-name', builds[6].name);
  await expect(rows.first().locator('td.row-actions > .btn')).toHaveText(['Modules']);
  await expect(rows.nth(1).locator('td.row-actions > .btn')).toHaveText(['Modules', 'Use']);
  await page.click('#bin-next');
  await expect(rows.first()).toHaveAttribute('data-name', builds[6].name);
  await expect(page.locator('#bin-pager')).toContainText('Page 2 of 3');
  await rows.first().locator('.bin-mods').click();
  await expect(page.locator('#bm-count')).toHaveText('3 modules');
  await page.fill('#bm-filter', 'reverse');
  await expect(page.locator('#bm-list div:visible')).toHaveCount(1);
  await page.click('#bm-close');
  await rows.nth(1).locator('.bin-sel').check();
  await expect(page.locator('#bin-bulk-count')).toHaveText('1 selected');
  await expect(page.locator('#bin-bulk-actions')).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('settings: a stored binary downloads from its row menu, the config.yaml one does not', async ({ page }) => {
  const errors = watchErrors(page);
  const name = 'caddy_std_20990101-000000';
  await page.route('**/api/caddy/binaries', (route) => route.fulfill({ json: { current: `/d/bin/${name}`, yaml_bin: '/usr/bin/caddy', yaml_bin_found: true, target: 'linux/amd64', binaries: [{ name, path: `/d/bin/${name}`, size: 1000, built_at: '2099-01-01T00:00:00Z', plugins: [], source: 'build' }] } }));
  await page.route(`**/api/caddy/binaries/${name}/download`, (route) => route.fulfill({ contentType: 'application/octet-stream', headers: { 'Content-Disposition': `attachment; filename="${name}"` }, body: 'caddy' }));
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const rows = page.locator('#binaries-list .bin-row');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(1).locator('.bin-dl')).toHaveCount(0);
  await rows.first().locator('.menu-btn').click();
  const dl = page.waitForEvent('download');
  await page.locator('.bin-dl').click();
  expect((await dl).suggestedFilename()).toBe(name);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('settings: switching to a build without needed plugins names them and asks first', async ({ page }) => {
  const errors = watchErrors(page);
  const builds = ['caddy_full_20990101-000000', 'caddy_bare_20990102-000000'].map((name) => ({ name, path: `/d/bin/${name}`, size: 1000, built_at: '2099-01-01T00:00:00Z', plugins: [], source: 'build' }));
  await page.route('**/api/caddy/binaries', (route) => route.fulfill({ json: { current: builds[0].path, yaml_bin: '/usr/bin/caddy', yaml_bin_found: true, target: 'linux/amd64', binaries: builds } }));
  const bodies = [];
  await page.route('**/api/caddy/binary', (route) => {
    const body = route.request().postDataJSON();
    bodies.push(body);
    if (!body.allow_missing) {
      return route.fulfill({ status: 409, json: { error: 'missing', code: 'missing_plugins', missing: [
        { feature: 'waf', name: 'Web application firewall (Coraza)', module: 'github.com/corazawaf/coraza-caddy/v2' },
        { feature: 'geoip', name: 'GeoIP country filter', module: 'github.com/porech/caddy-maxmind-geolocation' },
        { feature: 'ratelimit', name: 'Rate limits', module: 'github.com/mholt/caddy-ratelimit' },
      ] } });
    }
    return route.fulfill({ json: { status: 'selected', restarted: false, disabled: [{ feature: 'waf' }, { feature: 'geoip' }, { feature: 'ratelimit' }] } });
  });
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await page.locator(`#binaries-list .bin-row[data-name="${builds[1].name}"] .bin-use`).click();
  const text = page.locator('.confirm-text');
  await expect(text).toBeVisible();
  // With Caddy running, the restart is confirmed first.
  if (/restart Caddy now/.test(await text.textContent())) {
    await page.locator('[data-act="yes"]').click();
    await expect(text).toContainText('will be disabled');
  }
  await expect(text).toContainText('Web application firewall (Coraza), GeoIP country filter & Rate limits');
  await expect(text).toContainText('will be disabled');
  await expect(page.locator('.confirm-target')).toHaveText(builds[1].name);
  await page.locator('[data-act="yes"]').click();
  await expect(page.locator('.toast').filter({ hasText: '3 features are now left out' })).toBeVisible();
  expect(bodies.map((b) => !!b.allow_missing)).toEqual([false, true]);
  expect(errors, errors.join('\n')).toEqual([]);
});
