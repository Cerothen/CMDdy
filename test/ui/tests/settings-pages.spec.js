const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Server Settings / CMDdy Settings split, the Caddy and SSH Tunnel tabs, error pages and the status page.

test('settings are split into Server Settings and CMDdy Settings; old links move', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings');
  const tabs = page.locator('#cat-tabs .tab-btn');
  await expect(tabs).toHaveCount(3);
  expect(await tabs.evaluateAll((b) => b.map((x) => x.dataset.tab))).toEqual(['caddy', 'tunnel', 'errors']);
  await expect(page.locator('.nav-link[data-route="cmddy"]')).toBeVisible();
  await page.locator('.nav-link[data-route="cmddy"]').click();
  await expect(page).toHaveURL(/#\/cmddy\/updates$/);
  expect(await page.locator('#cat-tabs .tab-btn').evaluateAll((b) => b.map((x) => x.dataset.tab))).toEqual(['updates', 'webui', 'sso', 'history']);
  // Bookmarks of the old single settings page still land on the right tab.
  for (const [from, to] of [['settings/history', 'cmddy/history'], ['settings/webui', 'cmddy/webui'], ['settings/requests', 'settings/errors']]) {
    await page.goto(`/#/${from}`);
    await expect(page).toHaveURL(new RegExp(`#/${to}$`));
  }
  expect(errors, errors.join('\n')).toEqual([]);
});
