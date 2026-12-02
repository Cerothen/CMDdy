// Settings > History & backup: snapshot limit, pinning, paging and the reset dialog.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('config history: limit, pins and pages newest first', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (let i = 0; i < 3; i++) expect((await api(page, 'POST', '/api/snapshots', { note: `ui-hist-${i}` })).status).toBe(200);
  await page.goto('/#/settings/history');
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
  await page.goto('/#/settings/history');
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
