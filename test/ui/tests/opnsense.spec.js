const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Web ports set in OPNsense: CMDdy shows the ports and the web GUI host, locked.

const withOPNsense = (page) => page.route('**/api/status', async (route) => {
  const res = await route.fetch();
  const json = await res.json();
  await route.fulfill({ response: res, json: { ...json, http_port: 80, https_port: 443, opnsense: { addresses: ['192.168.1.1', 'fd00::1'], gui_scheme: 'https', gui_port: 7443 } } });
});

test('the listening ports are locked and say where to unlock them', async ({ page }) => {
  const errors = watchErrors(page);
  await withOPNsense(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await expect(page.locator('#gs-http-port')).toBeDisabled();
  await expect(page.locator('#gs-https-port')).toBeDisabled();
  await expect(page.locator('#gs-https-port')).toHaveValue('443');
  await expect(page.locator('#gs-ports-locked')).toContainText('Services > CMDdy');
  await page.locator('#settings-form button[type=submit]').click();
  await expect(page.locator('.toast', { hasText: 'Settings saved' })).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('the web GUI host is listed with no way to change it, and fits a phone', async ({ page }) => {
  const errors = watchErrors(page);
  await withOPNsense(page);
  await page.setViewportSize({ width: 360, height: 740 });
  await signIn(page);
  await page.goto('/#/sites');
  const host = page.locator('.site-managed');
  await expect(host.locator('.site-name')).toHaveText('OPNsense Web GUI');
  await expect(host.locator('a[href="https://[fd00::1]"]')).toBeVisible();
  await expect(host.locator('.btn, .menu-btn, input')).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('nothing is locked without OPNsense', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await expect(page.locator('#gs-http-port')).toBeEnabled();
  await expect(page.locator('#gs-ports-locked')).toHaveCount(0);
  await page.goto('/#/sites');
  await expect(page.locator('#sites-list')).toBeVisible();
  await expect(page.locator('.site-managed')).toHaveCount(0);
});
