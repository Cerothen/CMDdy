const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// Certificates & TLS > Client Certificates, and a host's Allowed Clients picker.

test('client certificates: enable, create the CA, issue, revoke and pick allowed clients on a host', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const before = (await api(page, 'GET', '/api/client-certs/settings')).data;
  test.skip(!before.plugin, 'the test Caddy lacks the revocation plugin');

  await page.goto('/#/certs/clientca');
  await expect(page.locator('#cat-tabs .tab-btn[data-tab="clientca"]')).toHaveText('Client Certificates');
  await expect(page.locator('#cc-settings-card h3')).toHaveText('Client Certificates');
  if (!before.settings.enabled) {
    await expect(page.locator('#cc-ca-card')).toHaveCount(0);
    await page.locator('#cc-enabled').check();
    await page.locator('#cc-settings-form button[type="submit"]').click();
  }
  await expect(page.locator('#cc-ca-card')).toBeVisible();
  if (!before.ca) {
    await page.locator('#cc-ca-new').click();
    await expect(page.locator('#cc-ca-dl')).toBeVisible();
  }

  // Issue a certificate for the signed-in admin: the key is offered once.
  await page.locator('#cc-issue').click();
  await page.selectOption('#cci-user', { index: 1 });
  await page.fill('#cci-cn', 'ui-test-cert');
  await page.locator('.modal-card button[type="submit"]', { hasText: 'Issue certificate' }).click();
  await expect(page.locator('#cci-p12')).toBeVisible();
  await expect(page.locator('#cci-pw-out')).toHaveAttribute('type', 'password');
  await page.locator('#cci-close').click();
  const row = page.locator('.cc-row', { hasText: 'ui-test-cert' }).first();
  await expect(row.locator('.badge')).toHaveText('Valid');

  // The host editor's Allowed Clients picker lists the certificate.
  const host = await api(page, 'POST', '/api/hosts', { name: 'cc-host', hostnames: `cc-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${host.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="tls"]').click();
  await expect(page.locator('#h-cc-box legend')).toContainText('Client Certificate');
  await expect(page.locator('#h-cc-allow-group')).toBeHidden();
  await page.selectOption('#h-cc-mode', 'on');
  await expect(page.locator('#h-cc-allow-group')).toBeVisible();
  await page.locator('#h-cc-allow-picker .cp-toggle').click();
  await page.fill('#h-cc-allow-picker .cp-search', 'ui-test-cert');
  await page.locator('#h-cc-allow-picker .cp-item:not(.hidden) input').first().check();
  await page.locator('#h-cc-allow-picker .cp-toggle').click();
  await page.locator('.modal-card button[type="submit"]', { hasText: 'Save host' }).click();
  await expect.poll(async () => ((await api(page, 'GET', `/api/hosts/${host.data.id}`)).data.client_auth || {}).mode).toBe('picked');
  // Sites & Routes flags the host, and warns when the Caddy build can't check certificates.
  await page.goto('/#/sites');
  await expect(page.locator(`.site-card[data-id="${host.data.id}"] .cc-badge`)).toHaveText('Client Cert');
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    route.fulfill({ response: res, json: { ...(await res.json()), client_revocation: false } });
  });
  await page.reload();
  await expect(page.locator(`.site-card[data-id="${host.data.id}"] .cc-badge`)).toContainText('Blocked: needs');
  await page.unroute('**/api/plugins/capabilities');
  await api(page, 'DELETE', `/api/hosts/${host.data.id}`);

  // Revoke it.
  await page.goto('/#/certs/clientca');
  await page.locator('.cc-row', { hasText: 'ui-test-cert' }).first().locator('.cc-revoke').click();
  await page.locator('.modal-card [data-act="yes"]').click();
  await expect(page.locator('.cc-row', { hasText: 'ui-test-cert' }).first().locator('.badge')).toHaveText('Revoked');

  if (!before.settings.enabled) await api(page, 'PUT', '/api/client-certs/settings', { enabled: false, days: before.settings.days });
  expect(errors, errors.join('\n')).toEqual([]);
});
