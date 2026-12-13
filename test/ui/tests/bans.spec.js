// fail2ban bans on Threat Blocking > Overview: filters, refresh on change, extend.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('bans card lives on the Overview tab, not the fail2ban tab', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/threats/fail2ban');
  await expect(page.locator('#gs-scan-card')).toBeVisible();
  await expect(page.locator('#thr-f2b-card')).toBeHidden();
  await page.goto('/#/threats/overview');
  const card = page.locator('#thr-f2b-card');
  await expect(card).toBeVisible();
  const labels = await card.locator('#thr-ban-filters label').allTextContents();
  expect(labels.map((s) => s.trim())).toEqual(['Status', 'Applies To', 'Source', 'Ban Length', 'Search']);
  // It is the last card on the Overview.
  const last = await card.evaluate((c) => [...c.parentElement.children].filter((x) => x.classList.contains('card') && !x.classList.contains('hidden')).pop().id);
  expect(last).toBe('thr-f2b-card');
});

test('bans table waits for Refresh, filters rows, and extends a ban', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const ip = '203.0.113.77';
  const other = '203.0.113.78';
  for (const x of [ip, other]) await api(page, 'POST', '/api/threat/unban', { ip: x });
  const made = await api(page, 'POST', '/api/threat/bans', { ip, duration: 3600, reason: 'ui bans test' });
  expect(made.status).toBe(201);
  await page.goto('/#/threats/overview');
  const card = page.locator('#thr-f2b-card');
  const row = card.locator(`tr[data-ban="${made.data.id}"]`);
  await expect(row).toBeVisible();
  await expect(card.locator('#thr-refresh')).toBeDisabled();

  // A ban added elsewhere does not redraw the table; Refresh lights up instead.
  await api(page, 'POST', '/api/threat/bans', { ip: other, duration: 0, reason: 'ui bans test' });
  await expect(card.locator('#thr-refresh')).toBeEnabled({ timeout: 15000 });
  await expect(card.locator('tr', { hasText: other })).toHaveCount(0);
  await card.locator('#thr-refresh').click();
  await expect(card.locator('tr', { hasText: other })).toHaveCount(1);
  await expect(card.locator('#thr-refresh')).toBeDisabled();

  await card.locator('#thr-f-len').selectOption('perm');
  await expect(row).toHaveCount(0);
  await expect(card.locator('tr', { hasText: other })).toHaveCount(1);
  await card.locator('#thr-f-len').selectOption('');
  await card.locator('#thr-f-q').fill(ip);
  await expect(card.locator('tbody tr')).toHaveCount(1);
  await card.locator('#thr-f-q').fill('');

  // Extend the temporary ban to permanent from the row menu.
  await row.locator('.menu-btn').click();
  await row.locator('.ban-ext[data-part="0"]').click();
  await expect(row.locator('.menu-btn')).toHaveCount(0);
  const list = (await api(page, 'GET', '/api/threat/bans')).data;
  expect(list.find((b) => b.id === made.data.id).expires_at).toBeFalsy();

  for (const x of [ip, other]) await api(page, 'POST', '/api/threat/unban', { ip: x });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('ban tiles say bans are not enforced when Caddy lacks caddy-fail2ban', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/threat/summary*', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.fail2ban = { ...(body.fail2ban || {}), plugin_missing: true, engine_enabled: false };
    body.hosts_fail2ban = 0;
    await route.fulfill({ response: res, json: body });
  });
  await page.goto('/#/threats/overview');
  const tile = page.locator('#thr-tiles .stat-card').first();
  await expect(tile).toContainText('Not enforced');
  await expect(tile.locator('.plugin-missing')).toBeVisible();
  await expect(tile).not.toContainText('protected');
});
