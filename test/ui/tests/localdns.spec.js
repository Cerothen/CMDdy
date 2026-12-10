const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// CMDdy Settings > Local DNS: sync settings, server table and the add-server dialog.

test('local DNS: settings, server table and provider dialog', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const got = await api(page, 'GET', '/api/localdns');
  expect(got.status).toBe(200);
  expect(got.data.providers.map((p) => p.key)).toEqual(expect.arrayContaining(['adguard', 'pihole', 'opnsense_unbound', 'opnsense_dnsmasq', 'technitium']));
  expect(got.data.settings.host_mode).toBe('exclude');

  // Manual mode needs an address; a bad interval is refused.
  expect((await api(page, 'PUT', '/api/localdns/settings', { ...got.data.settings, ip_mode: 'manual', ipv4: '', ipv6: '' })).status).toBe(400);
  expect((await api(page, 'PUT', '/api/localdns/settings', { ...got.data.settings, interval_seconds: 5 })).status).toBe(400);
  expect((await api(page, 'PUT', '/api/localdns/settings', { ...got.data.settings, ip_mode: 'manual', ipv4: '192.168.1.10', interval_seconds: 0 })).status).toBe(200);

  const made = await api(page, 'POST', '/api/localdns/servers', { name: 'UI Pi-hole', provider: 'pihole', enabled: false,
    url: 'http://127.0.0.1:9', config: { password: 's3cret' } });
  expect(made.status).toBe(200);
  expect(made.data.config.password).not.toBe('s3cret'); // masked
  // Saving the mask keeps the stored secret.
  const again = await api(page, 'PUT', `/api/localdns/servers/${made.data.id}`, { ...made.data, notes: 'Basement' });
  expect(again.status).toBe(200);
  expect(again.data.config.password).toBe(made.data.config.password);

  await page.goto('/#/cmddy/localdns');
  await expect(page.locator('#ld-ipv4')).toHaveValue('192.168.1.10');
  const row = page.locator('.ld-table tbody tr', { hasText: 'UI Pi-hole' });
  await expect(row).toBeVisible();
  await expect(row.locator('.row-actions > .btn')).toHaveCount(2);
  await expect(row.locator('.menu-pop .lds-del')).toHaveCount(1);
  // No bulk actions here, so no checkboxes.
  await expect(page.locator('.ld-table input[type="checkbox"]')).toHaveCount(0);

  await page.locator('#lds-add').click();
  const dlg = page.locator('.modal-overlay').last();
  await dlg.locator('#lds-provider').selectOption('opnsense_unbound');
  await expect(dlg.locator('#ncf-key')).toBeVisible();
  await expect(dlg.locator('#lds-url')).toHaveAttribute('placeholder', /https:/);
  await dlg.locator('#lds-provider').selectOption('technitium');
  await expect(dlg.locator('#ncf-token')).toBeVisible();
  await expect(dlg.locator('#ncf-key')).toHaveCount(0);
  const bad = await dlg.evaluate((d) => [...d.querySelectorAll('.form-group > label, fieldset.fieldset > legend')]
    .map((el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim())
    .filter((x) => x && window.cmddyProperCase(x) !== x));
  expect(bad).toEqual([]);
  await dlg.locator('.modal-x').click();

  await api(page, 'DELETE', `/api/localdns/servers/${made.data.id}`);
  await api(page, 'PUT', '/api/localdns/settings', got.data.settings);
  expect(errors, errors.join('\n')).toEqual([]);
});
