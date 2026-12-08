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

test('Settings > Caddy: HTTPS Upgrade is in Listening Ports and every card uses titled sections', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const pane = page.locator('.tab-pane[data-pane="caddy"]');
  const ports = pane.locator('.card', { has: page.locator('h3', { hasText: 'Listening Ports' }) });
  await expect(ports.locator('legend', { hasText: 'HTTPS Upgrade' })).toBeVisible();
  await expect(ports.locator('#gs-force-https')).toBeVisible();
  // Every option sits in a boxed section (Card > Section > Option).
  const loose = await pane.locator('.card').evaluateAll((cards) => cards.flatMap((c) => [...c.querySelectorAll('input, select, textarea')]
    .filter((el) => !el.closest('fieldset.fieldset') && el.type !== 'hidden').map((el) => el.id || el.name)));
  expect(loose).toEqual([]);
  await expect(page.locator('#settings-caddy-bottom')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});
