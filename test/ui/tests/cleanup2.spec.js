// UI checks for the second December 2026 cleanup list.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('Build Center lists built binaries right under the current binary', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/build');
  const titles = await page.locator('#bc-lock > .card h3').allTextContents();
  expect(titles[0]).toBe('Current Caddy binary');
  expect(titles[1]).toBe('Built Caddy binaries');
});
