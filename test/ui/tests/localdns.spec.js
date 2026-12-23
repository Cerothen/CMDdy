const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// DNS > Local DNS: LAN address, server table and the add-server dialog (per-server hosts and schedule).

test('local DNS: settings, server table and provider dialog', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const got = await api(page, 'GET', '/api/localdns');
  expect(got.status).toBe(200);
  expect(got.data.providers.map((p) => p.key)).toEqual(expect.arrayContaining(['adguard', 'pihole', 'opnsense_unbound', 'opnsense_dnsmasq', 'technitium', 'unifi', 'openwrt']));
  expect(got.data.settings.host_mode).toBeUndefined(); // host selection is per server

  // Manual mode needs an address.
  expect((await api(page, 'PUT', '/api/localdns/settings', { ...got.data.settings, ip_mode: 'manual', ipv4: '', ipv6: '' })).status).toBe(400);
  expect((await api(page, 'PUT', '/api/localdns/settings', { ...got.data.settings, ip_mode: 'manual', ipv4: '192.168.1.10' })).status).toBe(200);

  const srv = { name: 'UI Pi-hole', provider: 'pihole', enabled: false, url: 'http://127.0.0.1:9', config: { password: 's3cret' } };
  // A bad interval or host selection is refused.
  expect((await api(page, 'POST', '/api/localdns/servers', { ...srv, interval_seconds: 5 })).status).toBe(400);
  expect((await api(page, 'POST', '/api/localdns/servers', { ...srv, host_mode: 'some' })).status).toBe(400);
  const made = await api(page, 'POST', '/api/localdns/servers', { ...srv, host_mode: 'include', host_ids: [999999], interval_seconds: 600, sync_on_apply: false });
  expect(made.status).toBe(200);
  expect(made.data.host_mode).toBe('include');
  expect(made.data.host_ids).toEqual([]); // unknown hosts are dropped
  expect(made.data.interval_seconds).toBe(600);
  expect(made.data.sync_on_apply).toBe(false);
  expect(made.data.config.password).not.toBe('s3cret'); // masked
  // Saving the mask keeps the stored secret.
  const again = await api(page, 'PUT', `/api/localdns/servers/${made.data.id}`, { ...made.data, notes: 'Basement' });
  expect(again.status).toBe(200);
  expect(again.data.config.password).toBe(made.data.config.password);

  // Wildcards: only names like *.example.com, offered from the wildcard certificates.
  expect((await api(page, 'PUT', `/api/localdns/servers/${made.data.id}`, { ...made.data, wildcards: ['example.net'] })).status).toBe(400);
  const wild = await api(page, 'POST', '/api/wildcards', { domain: 'ld.example.net', enabled: false });
  expect(wild.status).toBe(201);

  await page.goto('/#/dns/localdns');
  await expect(page.locator('#ld-ipv4')).toHaveValue('192.168.1.10');
  const row = page.locator('.ld-table tbody tr', { hasText: 'UI Pi-hole' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('Only 0');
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
  // UniFi shows only the fields of the chosen sign-in.
  await dlg.locator('#lds-provider').selectOption('unifi');
  await expect(dlg.locator('#ncf-api_key')).toBeVisible();
  await expect(dlg.locator('#ncf-username')).toBeHidden();
  await dlg.locator('#ncf-auth').selectOption('password');
  await expect(dlg.locator('#ncf-username')).toBeVisible();
  await expect(dlg.locator('#ncf-api_key')).toBeHidden();
  await expect(dlg.locator('#ncf-api_key')).not.toHaveAttribute('required', '');
  await dlg.locator('#lds-provider').selectOption('technitium');
  // Hosts and Schedule are tabs of the server; hosts are picked from a searchable list, not a wall of checkboxes.
  await expect(dlg.locator('#lds-tabs .tab-btn')).toHaveText(['Connection', 'Hosts', 'Schedule', 'Notes']);
  await dlg.locator('#lds-tabs .tab-btn[data-tab="hosts"]').click();
  await expect(dlg.locator('#lds-hostmode')).toHaveValue('exclude');
  await dlg.locator('#lds-hosts-picker .cp-toggle').click();
  await expect(dlg.locator('#lds-hosts-picker .cp-search')).toBeFocused();
  await dlg.locator('#lds-hosts-picker .cp-search').fill('zz-no-such-host');
  await expect(dlg.locator('#lds-hosts-picker .cp-item:not(.hidden)')).toHaveCount(0);
  await dlg.locator('#lds-hosts-picker .cp-toggle').click(); // close the list before switching tabs
  await expect(dlg.locator('#lds-hosts-picker .cp-panel')).toBeHidden();
  await dlg.locator('#lds-wildcards-picker .cp-toggle').click();
  await dlg.locator('#lds-wildcards-picker .cp-item', { hasText: '*.ld.example.net' }).click();
  await expect(dlg.locator('#lds-wildcards')).toHaveValue('*.ld.example.net');
  await dlg.locator('#lds-wildcards-picker .cp-toggle').click();
  await expect(dlg.locator('#lds-nowild')).toBeHidden();
  // Pi-hole can't hold them.
  await dlg.locator('#lds-tabs .tab-btn[data-tab="conn"]').click();
  await dlg.locator('#lds-provider').selectOption('pihole');
  await dlg.locator('#lds-tabs .tab-btn[data-tab="hosts"]').click();
  await expect(dlg.locator('#lds-wild')).toBeHidden();
  await expect(dlg.locator('#lds-nowild')).toContainText('Pi-hole');
  await dlg.locator('#lds-tabs .tab-btn[data-tab="sched"]').click();
  await expect(dlg.locator('#lds-interval')).toBeVisible();
  await expect(dlg.locator('#lds-onapply')).toBeChecked();
  const bad = await dlg.evaluate((d) => [...d.querySelectorAll('.form-group > label, fieldset.fieldset > legend')]
    .map((el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim())
    .filter((x) => x && window.cmddyProperCase(x) !== x));
  expect(bad).toEqual([]);
  await dlg.locator('.modal-x').click();

  await api(page, 'DELETE', `/api/wildcards/${wild.data.id}`);
  await api(page, 'DELETE', `/api/localdns/servers/${made.data.id}`);
  await api(page, 'PUT', '/api/localdns/settings', got.data.settings);
  expect(errors, errors.join('\n')).toEqual([]);
});
