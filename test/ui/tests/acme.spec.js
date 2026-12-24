const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

test('ACME page uses sections, the public certificates badge sits in the card header, and TLS versions and on-demand TLS save', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/certs/acme');
  const card = page.locator('.card', { has: page.locator('#tls-form') });
  await expect(card.locator('fieldset.fieldset > legend')).toHaveText([/^ACME Issuance/, /^Certificate Lifetime & Renewal/, /^TLS Versions/, /^On-Demand TLS/]);
  await expect(card.locator('.card-header #tls-acme-state .badge')).toHaveText(/Public certificates (on|off)/);
  await expect(card.locator('#tls-form p.muted')).toHaveCount(0); // explanations live in ⓘ popovers
  // Renewal Threshold shares a row with the certificate lifetime (side by side on wide screens).
  await page.selectOption('#tls-ca', 'production');
  const row = page.locator('.form-row', { has: page.locator('#tls-renew-ratio') });
  await expect(row.locator('#tls-profile')).toHaveCount(1);
  await page.setViewportSize({ width: 1400, height: 900 });
  const [a, b] = await Promise.all(['#tls-profile', '#tls-renew-ratio'].map((s) => page.locator(s).boundingBox()));
  expect(Math.abs(a.y - b.y)).toBeLessThan(4);

  const before = (await api(page, 'GET', '/api/tls')).data;
  await page.selectOption('#tls-protocols', 'tls1.3');
  await page.check('#tls-ondemand');
  await page.fill('#tls-od-interval', '60');
  await page.fill('#tls-od-burst', '5');
  await page.click('#tls-form button[type=submit]');
  await expect(page.locator('.toast').last()).toContainText(/saved/i);
  const saved = (await api(page, 'GET', '/api/tls')).data;
  expect([saved.tls_protocols, saved.on_demand, saved.on_demand_interval, saved.on_demand_burst]).toEqual(['tls1.3', true, 60, 5]);
  const bad = await api(page, 'PUT', '/api/tls', { ...before, on_demand_interval: 60, on_demand_burst: 0 });
  expect(bad.status).toBe(400);
  await api(page, 'PUT', '/api/tls', before);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('ACME Issuance: DNS resolvers default to blank, validate and save in order', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/certs/acme');
  const before = (await api(page, 'GET', '/api/tls')).data;
  const input = page.locator('#tls-resolvers');
  await expect(input).toHaveValue((before.resolvers || []).join(' '));
  await expect(input).toHaveAttribute('placeholder', /operating system/);
  await input.fill('1.1.1.1 dns.example');
  await page.click('#tls-form button[type=submit]');
  await expect(page.locator('.field-error', { hasText: 'dns.example' })).toBeVisible();
  await input.fill('9.9.9.9  1.1.1.1:53 [2606:4700:4700::1111]:53');
  await page.click('#tls-form button[type=submit]');
  await expect(page.locator('.toast').last()).toContainText(/saved/i);
  expect((await api(page, 'GET', '/api/tls')).data.resolvers).toEqual(['9.9.9.9', '1.1.1.1:53', '[2606:4700:4700::1111]:53']);
  // Clients that leave resolvers out keep them; the server rejects names.
  const { resolvers, ...rest } = (await api(page, 'GET', '/api/tls')).data;
  await api(page, 'PUT', '/api/tls', rest);
  expect((await api(page, 'GET', '/api/tls')).data.resolvers).toEqual(resolvers);
  expect((await api(page, 'PUT', '/api/tls', { ...rest, resolvers: ['dns.google'] })).status).toBe(400);
  await api(page, 'PUT', '/api/tls', { ...before, resolvers: before.resolvers || [] });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('host TLS tab inherits the global TLS versions and on-demand issuance', async ({ page }) => {
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'od-host', hostnames: `od-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${r.data.id}"] .btn-edit-host`).click();
  await page.locator('#site-modal-tabs .tab-btn[data-tab="tls"]').click();
  await expect(page.locator('#h-tls-protocols')).toHaveValue('');
  await expect(page.locator('#h-tls-protocols option[value="default"]')).toHaveCount(1);
  await expect(page.locator('#h-tls-ondemand option')).toHaveText(['Inherit global', 'Enabled', 'Disabled']);
  await page.selectOption('#h-tls-mode', 'custom');
  await expect(page.locator('#h-tls-ondemand')).toBeHidden();
  await page.keyboard.press('Escape');
  const bad = await api(page, 'PUT', `/api/hosts/${r.data.id}`, { ...r.data, tls_on_demand: 'maybe' });
  expect(bad.status).toBe(400);
  await api(page, 'DELETE', `/api/hosts/${r.data.id}`);
});

test('Certificates in Use: long hostname lists collapse to a count that opens the list', async ({ page }) => {
  const errors = watchErrors(page);
  const names = ['*.example.com', 'example.com', ...Array.from({ length: 10 }, (_, i) => `h${i}.example.com`)];
  const soon = new Date(Date.now() + 60 * 86400000).toISOString();
  await page.route('**/api/certs/in-use', (route) => route.fulfill({ json: { checked_at: new Date().toISOString(), certs: [
    { hostnames: names, hosts: ['A', 'B', 'C', 'D', 'E'], status: 'ok', issuer: 'Test CA', not_after: soon, lifetime_hours: 2160, auto_renews: true },
    { hostnames: ['one.example.com', 'two.example.com'], hosts: ['One'], status: 'ok', issuer: 'Test CA', not_after: soon, lifetime_hours: 2160, auto_renews: true },
  ] } }));
  await signIn(page);
  await page.goto('/#/certs/certs');
  const cells = page.locator('#certs-inuse td.inuse-names');
  await expect(cells).toHaveCount(2);
  const more = cells.first().locator('.badge-more').first();
  await expect(more).toHaveText('12 hostnames');
  await expect(cells.first().locator('.badge-more').nth(1)).toHaveText('5 hosts');
  await expect(cells.first()).not.toContainText('h9.example.com');
  await more.click();
  await expect(page.locator('.ui-pop-list.mono li')).toHaveCount(12);
  await expect(page.locator('.ui-pop-list li').first()).toHaveText('*.example.com');
  await page.keyboard.press('Escape');
  // Short lists stay inline.
  await expect(cells.nth(1)).toContainText('one.example.com, two.example.com');
  await expect(cells.nth(1).locator('.badge-more')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('a new DNS-01 provider is not the default, and a wildcard is offered it by name', async ({ page }) => {
  await signIn(page);
  const before = (await api(page, 'GET', '/api/dns-providers')).data;
  const made = await api(page, 'POST', '/api/dns-providers', { name: 'Wild DNS', provider: 'cloudflare', credentials: '{"api_token":"tok"}' });
  expect(made.status).toBe(201);
  try {
    const list = (await api(page, 'GET', '/api/dns-providers')).data;
    expect(list.find((p) => p.id === made.data.id).default).toBe(false);
    await page.goto('/#/certs/wildcards');
    const sel = page.locator('#wild-dns');
    await expect(sel.locator('option', { hasText: 'Wild DNS' })).toHaveCount(1);
    if (!before.length) await expect(sel).toHaveValue(String(made.data.id));
  } finally {
    await api(page, 'DELETE', `/api/dns-providers/${made.data.id}`);
  }
});
