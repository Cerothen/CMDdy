// UI checks for the December 2026 cleanup list.
const { test, expect } = require('@playwright/test');
const { signIn, api } = require('./helpers');

test('dashboard live log colours lines by severity, not by stream', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/dashboard');
  const lines = page.locator('#log-viewer .log-line');
  await expect.poll(() => lines.count(), { timeout: 20000 }).toBeGreaterThan(0);
  await expect(page.locator('#log-viewer .log-stream-stderr')).toHaveCount(0);
  const info = page.locator('#log-viewer .log-sev-info').first();
  await expect(info).toBeVisible();
  const [infoColour, textColour] = await info.evaluate((el) => [getComputedStyle(el).color, getComputedStyle(document.body).color]);
  expect(infoColour).toBe(textColour);
});

test('sidebar brand name is not clipped at the bottom', async ({ page }) => {
  await signIn(page);
  const overflow = await page.locator('.sidebar-header .brand-title').evaluate((el) => getComputedStyle(el).overflowY);
  expect(overflow).toBe('visible');
});

test('help viewer is centred in the page', async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 900 });
  await signIn(page);
  await page.goto('/#/help');
  const doc = await page.locator('#help-doc').boundingBox();
  const main = await page.locator('#main-content').boundingBox();
  expect(Math.abs((doc.x + doc.width / 2) - (main.x + main.width / 2))).toBeLessThanOrEqual(24);
});

test('new API token scopes use a select per feature and create a scoped token', async ({ page }) => {
  await signIn(page);
  await page.click('#btn-account');
  await page.locator('.account-tabs .tab-btn[data-tab="tokens"]').click();
  const sels = page.locator('.tok-scope');
  await expect(sels.first()).toBeVisible();
  await expect(page.locator('#account-pane input[type=radio]')).toHaveCount(0);
  await page.click('#tok-allview');
  await expect(sels.first()).toHaveValue('view');
  await page.fill('#tok-name', 'select-scopes');
  await page.click('#tok-create');
  await expect(page.locator('#tok-val')).toBeVisible();
  const toks = (await api(page, 'GET', '/api/tokens')).data.tokens;
  const t = toks.find((x) => x.name === 'select-scopes');
  expect(Object.values(t.scopes).every((v) => v === 'view')).toBe(true);
});

test('Monitoring & Alerts keeps Statistics, Statistics API and Status page side by side', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/monitoring');
  const keys = await page.locator('#cat-tabs .tab-btn').evaluateAll((bs) => bs.map((b) => b.dataset.tab));
  const i = keys.indexOf('stats');
  expect(keys.slice(i, i + 3)).toEqual(['stats', 'statsapi', 'status']);
});
