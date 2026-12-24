// Settings > History & backup: snapshot limit, pinning, paging and the reset dialog.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('config history: limit, pins and pages newest first', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (let i = 0; i < 3; i++) expect((await api(page, 'POST', '/api/snapshots', { note: `ui-hist-${i}` })).status).toBe(200);
  await page.goto('/#/cmddy/history');
  const pane = page.locator('#history-pane');
  await expect(pane.locator('#hist-keep')).toBeVisible();
  await expect(pane.locator('tr[data-name]').first()).toContainText('ui-hist-2');
  await expect(pane.locator('#hist-pager')).toBeVisible();

  const row = pane.locator('tr[data-name]').first();
  await row.locator('.hist-pin').click();
  await expect(pane.locator('tr[data-name]').first().locator('.badge', { hasText: 'Pinned' })).toBeVisible();
  const l = await api(page, 'GET', '/api/snapshots?per_page=1');
  expect(l.data.pinned).toBeGreaterThanOrEqual(1);
  expect(l.data.snapshots.length).toBe(1);
  await pane.locator('tr[data-name]').first().locator('.hist-pin').click();
  await expect(pane.locator('tr[data-name]').first().locator('.badge', { hasText: 'Pinned' })).toHaveCount(0);

  await pane.locator('#hist-keep').fill('60');
  await pane.locator('#hist-keep-save').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/snapshots')).data.keep).toBe(60);
  expect((await api(page, 'PUT', '/api/snapshots/settings', { keep: 50 })).status).toBe(200);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('reset to a fresh install asks for the password and refuses a wrong one', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/cmddy/history');
  await page.click('#reset-go');
  const dlg = page.locator('.modal-overlay');
  await expect(dlg.locator('#rs-secret')).toHaveAttribute('type', 'password');
  await expect(dlg.locator('#rs-go')).toBeDisabled();
  await dlg.locator('#rs-secret').fill('definitely-wrong');
  await dlg.locator('#rs-go').click();
  await expect(dlg.locator('#rs-err')).toContainText('wrong password');
  await dlg.locator('#rs-cancel').click();
  await expect(dlg).toHaveCount(0);
  // Nothing was reset: still signed in, data still there.
  expect((await api(page, 'GET', '/api/me')).status).toBe(200);
});

test('restore a backup: upload, pick parts and see what needs attention', async ({ page }) => {
  const errors = watchErrors(page);
  let sent = null;
  let dropped = 0;
  const part = (key, more) => ({ key, detail: '', available: true, default: true, ...more });
  await page.route('**/api/backup/upload', (route) => route.fulfill({ json: {
    id: 'abc', version: 'v1', platform: 'linux/amd64', this_platform: 'freebsd/amd64', same_install: false,
    parts: [part('hosts', { detail: '3 hosts, 5 routes' }), part('tunnels'), part('users', { default: false }),
      part('binaries', { available: false, default: false, reason: 'Built for linux/amd64' })],
  } }));
  await page.route('**/api/backup/upload/abc', (route) => { dropped++; return route.fulfill({ json: { status: 'deleted' } }); });
  await page.route('**/api/backup/restore', (route) => { sent = route.request().postDataJSON(); return route.fulfill({ json: { status: 'restored', warnings: ['App: the folder /srv/app is not on this system.'] } }); });
  await signIn(page);
  await page.goto('/#/cmddy/history');
  const upload = async () => {
    await page.click('#restore-go');
    await expect(page.locator('#rb-upload')).toBeDisabled();
    await page.setInputFiles('#rb-file', { name: 'cmddy-backup.zip', mimeType: 'application/zip', buffer: Buffer.from('zip') });
    await page.click('#rb-upload');
    await expect(page.locator('.rb-part[value=hosts]')).toBeChecked();
  };
  await upload();
  await page.click('#rb-cancel2');
  await expect.poll(() => dropped).toBe(1);

  await upload();
  await expect(page.locator('.restore-parts')).toContainText('3 hosts, 5 routes');
  await expect(page.locator('.restore-parts')).toContainText('Built for linux/amd64');
  await expect(page.locator('.rb-part[value=binaries]')).toBeDisabled();
  await expect(page.locator('.rb-part[value=users]')).not.toBeChecked();
  await expect(page.locator('#rb-pause')).toBeChecked();
  await page.locator('.rb-part[value=tunnels]').uncheck();
  await expect(page.locator('#rb-pause')).toBeDisabled();
  await page.locator('.rb-part[value=tunnels]').check();
  await page.click('#rb-restore');
  await page.locator('.modal-overlay [data-act=yes]').click();
  await expect(page.locator('.modal-overlay')).toContainText('/srv/app is not on this system');
  expect(sent).toEqual({ id: 'abc', parts: ['hosts', 'tunnels'], pause: true });
  await page.click('#rn-close');
  expect(dropped).toBe(1);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('full backup: Caddy builds say which system they are for', async ({ page }) => {
  await page.route('**/api/caddy/binaries', (route) => route.fulfill({ json: { target: 'linux/amd64', binaries: [] } }));
  await signIn(page);
  await page.goto('/#/cmddy/history');
  await expect(page.locator('#bk-binaries-note')).toBeHidden();
  await page.locator('#bk-binaries').check();
  await expect(page.locator('#bk-binaries-note')).toContainText('only run on linux/amd64');
});
