// UI checks for the second December 2026 cleanup list.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors, resetDashboard } = require('./helpers');

test('Build Center links to the binary picker in Settings > Caddy instead of listing builds', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/build');
  const titles = await page.locator('#bc-lock > .card h3').allTextContents();
  expect(titles[0]).toBe('Current Caddy Binary');
  expect(titles).not.toContain('Built Caddy binaries');
  expect(titles).not.toContain('Modules in the current binary');
  await page.click('#btn-choose-binary');
  await expect(page).toHaveURL(/#\/settings\/caddy/);
  await expect(page.locator('#binaries-list .bin-row').first()).toBeVisible();
  // The running binary is listed first and highlighted.
  if (await page.locator('#binaries-list .bin-row.bin-inuse').count()) {
    await expect(page.locator('#binaries-list .bin-row').first()).toHaveClass(/bin-inuse/);
    const bg = await page.locator('#binaries-list .bin-row.bin-inuse > td').first().evaluate((td) => getComputedStyle(td).backgroundImage);
    expect(bg).toContain('gradient');
  }
});

test('host dialog: route changes enable Save and are only stored with the host', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'route-draft', hostnames: `draft-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/a/*', type: 'reverse_proxy', dest_host: '10.0.0.1', dest_port: '81' });
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/b/*', type: 'reverse_proxy', dest_host: '10.0.0.2', dest_port: '82' });
  const routes = async () => ((await api(page, 'GET', `/api/hosts/${id}/routes`)).data || []).map((x) => x.path_matcher);
  const open = async () => {
    await page.goto('/#/sites');
    await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
    await page.locator('.tab-btn[data-tab="routes"]').click();
    await expect(page.locator('#routes-wrap tbody tr')).toHaveCount((await routes()).length);
  };
  const save = page.locator('.modal-footer-fixed button[type=submit]').last();

  // Reordering only: Save lights up, nothing is stored until Save; moving back disables it again.
  await open();
  await expect(save).toBeDisabled();
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeEnabled();
  expect(await routes()).toEqual(['/a/*', '/b/*']);
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeDisabled();

  // Add, delete and disable, then cancel: nothing changes on the server.
  await page.locator('#routes-wrap tr[data-i="0"] .r-toggle').click();
  await expect(save).toBeEnabled();
  await page.click('#h-cancel');
  await expect.poll(routes).toEqual(['/a/*', '/b/*']);

  // Add a route, delete one, reorder, then save the host: all of it is stored.
  await open();
  await page.click('#btn-add-route');
  await page.fill('#r-path', '/c/*');
  await page.locator('#route-form #r-upstreams .ep-host').first().fill('10.0.0.3');
  await page.locator('#route-form #r-upstreams .ep-pt').first().fill('83');
  await page.getByRole('button', { name: 'Add route', exact: true }).click();
  await expect(page.locator('#routes-wrap tbody tr')).toHaveCount(3);
  expect(await routes()).toEqual(['/a/*', '/b/*']);
  await page.locator('#routes-wrap tr[data-i="0"] .r-del').click();
  await page.locator('[data-act="yes"]').click();
  await expect(page.locator('#routes-wrap tbody tr')).toHaveCount(2);
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(routes).toEqual(['/c/*', '/b/*']);
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('dashboard widgets can be removed, added back, resized and reordered, and the layout is kept', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await resetDashboard(page);
  await page.goto('/#/dashboard');
  const grid = page.locator('#dash-grid');
  const w = (id) => grid.locator(`.dw[data-w="${id}"]`);
  await expect(w('supervisor')).toBeVisible();
  await expect(w('supervisor').locator('.dw-tools')).toBeHidden();
  await page.click('#dash-edit');
  await expect(w('supervisor').locator('.dw-tools')).toBeVisible();
  // The default dashboard shows Caddy, the host and backend health; add the others used below.
  await expect(w('perf')).toBeHidden();
  for (const id of ['perf', 'binary', 'logs']) await page.selectOption('#dash-add', id);

  await w('perf').locator('.dw-remove').click();
  await expect(w('perf')).toBeHidden();
  await expect(page.locator('#dash-add option[value="perf"]')).toHaveCount(1);
  await w('health').locator('.dw-width').selectOption('6');
  const widthOf = (id) => w(id).evaluate((el) => el.getBoundingClientRect().width);
  const full = await widthOf('supervisor');
  expect(await widthOf('health')).toBeLessThan(full * 0.6);

  // Dragging the GridStack corner handle sets a fixed height; Auto Height clears it.
  const corner = w('binary').locator('.ui-resizable-se');
  await corner.scrollIntoViewIfNeeded();
  const box = await corner.boundingBox();
  // The handle is a rotated square: press its centre, not a corner.
  const cx = box.x + box.width / 2, cy = box.y + box.height / 2;
  await page.mouse.move(cx, cy);
  await page.mouse.down();
  await page.mouse.move(cx, cy + 150, { steps: 8 });
  await page.mouse.up();
  await expect(w('binary')).toHaveClass(/dw-fixed/);
  await expect(w('binary').locator('.dw-autoh')).toBeEnabled();

  // The arrow buttons move a widget; page order follows the grid order.
  await w('logs').locator('.dw-prev').click();
  const order = () => grid.locator('.dw').evaluateAll((els) => els.map((e) => e.dataset.w));
  const before = await order();
  const at = before.indexOf('logs');
  await w('logs').locator('.dw-next').click();
  await expect.poll(async () => (await order()).indexOf('logs')).toBe(at + 1);
  await w('logs').locator('.dw-prev').click();
  await expect.poll(async () => (await order()).indexOf('logs')).toBe(at);
  for (let i = 0; i < at; i++) await w('logs').locator('.dw-prev').click();
  await expect.poll(() => grid.locator('.dw').first().getAttribute('data-w')).toBe('logs');

  // The layout is kept in the database, so it survives a reload (and another browser).
  await page.evaluate(() => window.cmddyFlushDashboard());
  const saved = await api(page, 'GET', '/api/me/dashboard');
  expect(saved.data.widgets.find((x) => x.id === 'perf').hidden).toBe(true);
  expect(saved.data.widgets.find((x) => x.id === 'binary').auto).toBe(false);
  await page.reload();
  await expect(grid.locator('.dw').first()).toHaveAttribute('data-w', 'logs');
  await expect(w('perf')).toBeHidden();
  await expect(w('binary')).toHaveClass(/dw-fixed/);
  expect(await widthOf('health')).toBeLessThan(full * 0.6);

  await page.click('#dash-edit');
  await page.selectOption('#dash-add', 'perf');
  await expect(w('perf')).toBeVisible();
  await expect.poll(() => grid.locator('.dw').last().getAttribute('data-w')).toBe('perf');
  await page.click('#dash-reset');
  await page.locator('[data-act="yes"]').click();
  await expect(grid.locator('.dw').first()).toHaveAttribute('data-w', 'supervisor');
  // Reset goes back to the default widgets, which leave the binary widget out.
  await expect(w('binary')).toBeHidden();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Settings > Caddy shows the supervisor on top, no live logs, and a Caddy stats dialog', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const top = page.locator('#settings-supervisor-card');
  await expect(top).toBeVisible();
  await expect(top.locator('#dash-status-detail')).not.toHaveText('Checking status...');
  const yTop = (await top.boundingBox()).y;
  const yForm = (await page.locator('#settings-form').boundingBox()).y;
  expect(yTop).toBeLessThan(yForm);
  // Live logs are on the Logs page now.
  await expect(page.locator('#dash-logs-card')).toHaveCount(0);

  await page.click('#btn-caddy-stats');
  const dlg = page.locator('.modal-card', { hasText: 'Caddy stats' });
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('#metric-requests')).toBeVisible();
  await expect(dlg.locator('#per-service-body')).not.toContainText('Loading metrics...');
  await expect(dlg.locator('#dash-binary')).not.toContainText('Loading...');
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);

  // Other settings tabs hide both cards.
  await page.goto('/#/settings/tunnel');
  await expect(page.locator('#settings-supervisor-card')).toBeHidden();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Settings > SSH tunnel: no log or statistics cards; status light, PID and stats button sit on the SSH Tunnel card', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/tunnel');
  const cards = page.locator('#tunnel-pane > .card');
  await expect(cards).toHaveCount(1);
  await expect(cards.first()).toHaveAttribute('id', 'tn-card');
  await expect(page.locator('#tn-log, #tn-top-card, #tn-log-card')).toHaveCount(0);
  const head = cards.first().locator('.card-header');
  await expect(head.locator('#tn-head-state .status-dot')).toBeVisible();
  await expect(head.locator('#tn-stats-btn')).toBeVisible();
  await expect(page.locator('#tunnel-pane #tn-status')).toHaveCount(0);
  await expect(page.locator('#tunnel-pane #tn-hist')).toHaveCount(0);
  await page.click('#tn-stats-btn');
  const dlg = page.locator('.modal-card', { hasText: 'Tunnel stats' });
  await expect(dlg.locator('#tn-status')).toBeVisible();
  await expect(dlg.locator('#tn-hist')).not.toContainText('Loading...');
  await dlg.locator('#tn-ranges .tab-btn[data-range="hour"]').click();
  await expect(dlg.locator('#tn-ranges .tab-btn[data-range="hour"]')).toHaveClass(/active/);
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

// Self-signed test certificate (valid until 2126) for the import dialog.
const IMPORT_CERT = "-----BEGIN CERTIFICATE-----\nMIIBvDCCAWKgAwIBAgIUO+r8S4i+PvgTnJ6rA7rXx+PyvTAwCgYIKoZIzj0EAwIw\nITEfMB0GA1UEAwwWaW1wb3J0LXVpLmV4YW1wbGUudGVzdDAgFw0yNjEyMDEyMjA1\nNTlaGA8yMTI2MTEwNzIyMDU1OVowITEfMB0GA1UEAwwWaW1wb3J0LXVpLmV4YW1w\nbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFIe0SFZkdGAwZ5ZZ8Hx\nZuw/QtDeCDXtuFhAPfb6yBV640DqPELfAye2JjDVhBLYWVLqOmYTjstZAKavIIKf\n9VmjdjB0MB0GA1UdDgQWBBSzvAv/GtqywN2fVbcFDgd65l+NEzAfBgNVHSMEGDAW\ngBSzvAv/GtqywN2fVbcFDgd65l+NEzAPBgNVHRMBAf8EBTADAQH/MCEGA1UdEQQa\nMBiCFmltcG9ydC11aS5leGFtcGxlLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIhAMov\nbFjSMNFyqz56/i9BZxjOeqed6fAHnkgEd6fHIkKOAiBtTRnQhzkfljrBgmNra0n4\neLbBpucw7DHCyiEEzsrRUw==\n-----END CERTIFICATE-----\n";
const IMPORT_KEY = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4yQ9Vfu1RoPQQVXx\np3AHvJZwyHIeXI7vAmXPnqMpUaihRANCAARSHtEhWZHRgMGeWWfB8WbsP0LQ3gg1\n7bhYQD32+sgVeuNA6jxC3wMntiYw1YQS2FlS6jpmE47LWQCmryCCn/VZ\n-----END PRIVATE KEY-----\n";

test('Certificates: + Import opens the import dialog and imports a certificate', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/certs/certs');
  const card = page.locator('#certs-custom-card');
  await expect(card.locator('.card-header #btn-custom-import')).toBeVisible();
  await expect(card.locator('#custom-form')).toHaveCount(0); // no inline form any more
  await card.locator('#btn-custom-import').click();
  const dlg = page.locator('.modal-card', { hasText: 'Import a certificate' });
  await expect(dlg.locator('#custom-form')).toBeVisible();
  await dlg.locator('#custom-cancel').click();
  await expect(dlg).toHaveCount(0);

  await card.locator('#btn-custom-import').click();
  await dlg.locator('#custom-name').fill('ui-import-test');
  await dlg.locator('#custom-cert').fill(IMPORT_CERT);
  await dlg.locator('#custom-key').fill(IMPORT_KEY);
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  await expect(dlg).toHaveCount(0);
  const row = card.locator('.custom-cert-row', { hasText: 'ui-import-test' });
  await expect(row).toBeVisible();
  await api(page, 'DELETE', `/api/custom-certs/${await row.getAttribute('data-id')}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('IP access lists accept list URLs with a refresh interval and show their download state', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/access/ip');
  await page.click('#btn-add-acl');
  await page.fill('#acl-name', `url-list-${Date.now()}`);
  const row = page.locator('#acl-rules .acl-rule').first();
  await expect(row.locator('.acl-refresh-hours')).toBeHidden();
  await row.locator('.acl-type').selectOption('url');
  await expect(row.locator('.acl-refresh-hours')).toBeVisible();
  await row.locator('.acl-action').selectOption('deny');
  // An address that has no IP list: the list is saved and the download is retried later.
  await row.locator('.acl-value').fill('http://127.0.0.1:1/no-list.netset');
  await row.locator('.acl-every').fill('6');
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  // Nothing above the deny rule allows the LAN: Cancel goes back to the form, unsaved.
  await expect(page.locator('.confirm-text')).toContainText('no rule above it allows your LAN');
  await page.click('[data-act="no"]');
  await expect(page.locator('#acl-rules .acl-rule')).toHaveCount(1);
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  await page.click('[data-act="alt"]');
  await expect(page.locator('.toast', { hasText: 'could not be downloaded' })).toBeVisible();
  const src = page.locator('#acl-list .acl-source', { hasText: '127.0.0.1:1/no-list.netset' });
  await expect(src).toContainText('not downloaded');
  await expect(src.locator('.badge-danger')).toBeVisible();
  const lists = (await api(page, 'GET', '/api/access-lists')).data;
  const mine = lists.find((l) => (l.sources || []).some((s) => s.url === 'http://127.0.0.1:1/no-list.netset'));
  expect(mine.rules).toHaveLength(1);
  expect(mine.rules[0]).toMatchObject({ type: 'url', action: 'deny', refresh_hours: 6 });
  // Saving again and accepting puts the LAN rule above the list; then nothing is asked.
  const edit = page.locator(`#acl-list .acl-edit[data-id="${mine.id}"]`);
  await edit.click();
  await page.fill('#acl-desc', 'with a LAN rule');
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  await page.click('[data-act="yes"]');
  const rules = async () => (await api(page, 'GET', '/api/access-lists')).data.find((l) => l.id === mine.id).rules;
  await expect.poll(async () => (await rules()).length).toBe(2);
  const saved = await rules();
  expect(saved[0]).toMatchObject({ type: 'lan', action: 'allow' });
  expect(saved[0].comment).toContain('Anti-lockout');
  expect(saved[1]).toMatchObject({ type: 'url', action: 'deny' });
  await expect(page.locator('#acl-form')).toHaveCount(0);
  await edit.click();
  await page.fill('#acl-desc', 'saved again');
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  await expect(page.locator('#acl-form')).toHaveCount(0);
  await expect(page.locator('.confirm-text')).toHaveCount(0);
  await api(page, 'DELETE', `/api/access-lists/${mine.id}`);
});

test('a downloaded list rule offers suggested blocklists', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/access/ip');
  await page.click('#btn-add-acl');
  const row = page.locator('#acl-rules .acl-rule').first();
  const quick = row.locator('.acl-blocklist');
  await expect(quick).toBeHidden();
  await row.locator('.acl-type').selectOption('url');
  await expect(quick.locator('option')).toHaveCount(11);
  await expect(quick.locator('option').nth(5)).toContainText('NetAPI');
  await quick.selectOption({ index: 5 });
  await expect(row.locator('.acl-action')).toHaveValue('deny');
  await expect(row.locator('.acl-value')).toHaveValue('https://netapi.com/api2/netapi-compromised-ips.txt');
  await expect(row.locator('.acl-every')).toHaveValue('6');
  // A second list goes on its own line and keeps the shorter interval; no list is added twice.
  await quick.selectOption({ index: 3 });
  await quick.selectOption({ index: 3 });
  await expect(row.locator('.acl-value')).toHaveValue('https://netapi.com/api2/netapi-compromised-ips.txt\nhttps://www.spamhaus.org/drop/drop.txt');
  await expect(row.locator('.acl-every')).toHaveValue('6');
  // An allow rule with lists is left alone.
  await row.locator('.acl-action').selectOption('allow');
  await quick.selectOption({ index: 1 });
  await expect(page.locator('.toast', { hasText: 'Add the blocklist to a Deny rule' })).toBeVisible();
  await expect(row.locator('.acl-value')).not.toHaveValue(/firehol/);
});

test('Settings > Updates lists recent releases with install buttons and warns before a downgrade', async ({ page }) => {
  const errors = watchErrors(page);
  const releases = Array.from({ length: 8 }, (_, i) => {
    const tag = `v2026.0${8 - i}.01.0000`;
    return { tag, url: `https://github.com/Cerothen/CMDdy/releases/tag/${tag}`, notes: `### New\n- Thing ${i}`, prerelease: i % 2 === 0,
      published: `2026-0${8 - i}-01T00:00:00Z`, installed: i === 3, older: i > 3 };
  });
  let installed = null;
  await page.route('**/api/updates/releases', (route) => route.fulfill({ json: { current: '2026.05.01.0000', releases, install: { kind: 'portable', self_update: true } } }));
  await page.route('**/api/updates/install', (route) => { installed = route.request().postDataJSON(); return route.fulfill({ status: 409, json: { error: 'test stop' } }); });
  await signIn(page);
  await page.goto('/#/cmddy/updates');
  const card = page.locator('#upd-releases-card');
  const rows = card.locator('.rel-row');
  await expect(rows).toHaveCount(8);
  await expect(rows.nth(0).locator('.rel-link')).toHaveAttribute('href', releases[0].url);
  await expect(rows.nth(0)).toContainText('pre-release');
  await expect(rows.nth(1)).toContainText('release');
  await expect(rows.nth(3).locator('.rel-install')).toHaveCount(0); // the running version
  await expect(rows.nth(3)).toContainText('installed');
  await rows.nth(0).locator('.rel-notes summary').click();
  await expect(rows.nth(0).locator('.rel-notes')).toContainText('Thing 0');

  // Older release: a downgrade warning; cancelling installs nothing.
  await rows.nth(5).locator('.rel-install').click();
  const dlg = page.locator('.modal-card', { hasText: 'Downgrade CMDdy?' });
  await expect(dlg).toContainText('not supported');
  await dlg.locator('[data-act="no"]').click();
  expect(installed).toBeNull();
  // Newer release: installs that tag.
  await rows.nth(0).locator('.rel-install').click();
  await page.locator('[data-act="yes"]').click();
  await expect.poll(() => installed).toEqual({ tag: releases[0].tag });
  expect(errors.filter((e) => !e.includes('409')), errors.join('\n')).toEqual([]);
});
