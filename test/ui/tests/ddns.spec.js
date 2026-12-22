const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// DNS > Dynamic DNS: IP lookups (custom regex / JSON path, internal IPs) and updaters.

const properCaseProblems = (dlg) => dlg.evaluate((d) => [...d.querySelectorAll('.form-group > label, fieldset.fieldset > legend')]
  .map((el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim())
  .filter((x) => x && window.cmddyProperCase(x) !== x));

test('dynamic DNS: seeded lookups, custom lookup and updater dialogs', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const got = await api(page, 'GET', '/api/ddns');
  expect(got.status).toBe(200);
  expect(Array.isArray(got.data.hostnames)).toBe(true);
  expect(got.data.lookups[0].kind).toBe('tunnel');
  expect(got.data.providers.map((p) => p.id)).toEqual(expect.arrayContaining(['cloudflare', 'duckdns', 'porkbun', 'route53', 'rfc2136']));

  // A custom lookup: regex needs a pattern; headers are masked.
  expect((await api(page, 'POST', '/api/ddns/lookups', { name: 'Bad', kind: 'http', family: 4, url: 'https://example.com', extract: 'regex', pattern: '' })).status).toBe(400);
  const look = await api(page, 'POST', '/api/ddns/lookups', { name: 'Router WAN', kind: 'http', family: 4, url: 'http://192.168.1.1/status.json',
    extract: 'json', pattern: 'wan.ip', allow_internal: true, enabled: false, headers: { Authorization: 'Bearer s3cret' } });
  expect(look.status).toBe(200);
  expect(look.data.headers.Authorization).not.toBe('Bearer s3cret');

  const upd = await api(page, 'POST', '/api/ddns/updaters', { name: 'No-IP', enabled: false, method: 'dyndns2',
    config: { username: 'me', password: 'pw' }, records: [{ name: 'home.example.net', type: 'A' }] });
  expect(upd.status).toBe(200);
  expect(upd.data.config.password).not.toBe('pw');

  const wild = await api(page, 'POST', '/api/wildcards', { domain: 'wild.example.net', enabled: false });
  expect(wild.status).toBe(201);

  await page.goto('/#/dns/ddns');
  const lrow = page.locator('.dd-lookups tbody tr', { hasText: 'Router WAN' });
  await expect(lrow).toBeVisible();
  await expect(lrow.locator('.row-actions > .btn')).toHaveCount(2);
  const urow = page.locator('.dd-updaters tbody tr', { hasText: 'No-IP' });
  await expect(urow).toBeVisible();
  await expect(urow.locator('.menu-pop .ddu-del')).toHaveCount(1);

  await lrow.locator('.ddl-edit').click();
  let dlg = page.locator('.modal-overlay').last();
  await expect(dlg.locator('#ddl-pattern')).toHaveValue('wan.ip');
  await expect(dlg.locator('#ddl-internal')).toBeChecked();
  await dlg.locator('#ddl-extract').selectOption('auto');
  await expect(dlg.locator('#ddl-pattern')).toBeDisabled();
  await dlg.locator('#ddl-kind').selectOption('tunnel');
  await expect(dlg.locator('#ddl-method')).toBeHidden();
  expect(await properCaseProblems(dlg)).toEqual([]);
  await dlg.locator('.modal-x').click();

  await page.locator('#ddu-add').click();
  dlg = page.locator('.modal-overlay').last();
  await dlg.locator('#ddu-method').selectOption('libdns');
  await dlg.locator('#ddu-cred').selectOption('static');
  await dlg.locator('#ddu-provider').selectOption('porkbun');
  await expect(dlg.locator('#ncf-api_secret_key')).toHaveAttribute('type', 'password');
  await dlg.locator('#ddu-method').selectOption('http');
  await expect(dlg.locator('#ncf-url')).toBeVisible();
  // Records come from the hosts' hostnames, plus any typed host name.
  await dlg.locator('#ddu-a-picker .cp-toggle').click();
  const search = dlg.locator('#ddu-a-picker .cp-search');
  // Names of wildcard certificates are offered too.
  await expect(dlg.locator('#ddu-a-picker')).toContainText('*.wild.example.net');
  await search.fill('not a host');
  await expect(dlg.locator('#ddu-a-picker .cp-add')).toBeHidden();
  await search.fill('extra.example.net');
  await expect(dlg.locator('#ddu-a-picker .cp-add')).toBeVisible();
  await search.press('Enter');
  await expect(dlg.locator('#ddu-a')).toHaveValue('extra.example.net');
  await expect(dlg.locator('#ddu-a-picker .cp-chips .chip')).toHaveCount(1);
  expect(await properCaseProblems(dlg)).toEqual([]);
  await dlg.locator('.modal-x').click();

  await api(page, 'DELETE', `/api/wildcards/${wild.data.id}`);
  await api(page, 'DELETE', `/api/ddns/updaters/${upd.data.id}`);
  await api(page, 'DELETE', `/api/ddns/lookups/${look.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
