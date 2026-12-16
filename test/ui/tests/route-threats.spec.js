// Route editor: Threat Blocking has its own inherit / own choice, apart from Access Control.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('route Threat Blocking source is chosen apart from Access Control', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'route-threats', hostnames: `thr-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/t/*', type: 'reverse_proxy', dest_host: '10.0.0.1', dest_port: '81' });
  const route = async () => ((await api(page, 'GET', `/api/hosts/${id}/routes`)).data || [])[0];

  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
  await page.locator('.tab-btn[data-tab="routes"]').click();
  await page.locator('#routes-wrap tr[data-i="0"] .r-edit').click();
  await page.locator('#route-modal-tabs .tab-btn[data-tab="threats"]').click();
  const own = page.locator('#r-thr-own');
  await expect(page.locator('input[name="r-thr-src"][value="inherit"]')).toBeChecked();
  await expect(own).toBeHidden();
  await page.locator('input[name="r-thr-src"][value="own"]').check();
  await expect(own).toBeVisible();
  await expect(own.locator('.ra-threats').first()).toBeVisible();
  // Access Control keeps its own choice.
  await page.locator('#route-modal-tabs .tab-btn[data-tab="access"]').click();
  await expect(page.locator('input[name="r-acc-src"][value="inherit"]')).toBeChecked();
  await expect(page.locator('#route-form .r-acc-own').first()).toBeHidden();
  await page.getByRole('button', { name: 'Update route', exact: true }).click();
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();
  await expect.poll(async () => (await route()).threat_override).toBe(true);
  expect((await route()).access_override).toBe(false);
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
