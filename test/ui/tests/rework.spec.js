// UI checks for the certificates, Caddy binaries and Build Center rework.
const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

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
