const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// The review before Apply highlights the changed words of a line that was edited.
test('Review Changes: changed words of an edited line are highlighted', async ({ page }) => {
  const errors = watchErrors(page);
  await page.route('**/api/caddyfile/diff', (r) => r.fulfill({
    json: {
      changed: true, applied_exists: true, running: true, pending_hosts: [],
      diff: {
        added: 1, removed: 1, lines: [
          { op: ' ', text: 'example.com {', a: 1, b: 1 },
          { op: '-', text: '\timport cmddy_geoip @cmddy_geoblock db deny_countries CN', a: 2, marks: [[54, 56]] },
          { op: '+', text: '\timport cmddy_geoip @cmddy_geoblock db deny_countries RU <é>', b: 2, marks: [[54, 60]] },
        ],
      },
    },
  }));
  await page.route('**/api/caddy/validate', (r) => r.fulfill({ json: { valid: true } }));
  await signIn(page);
  await page.goto('/#/sites');
  await page.locator('#btn-apply-reload').evaluate((b) => b.click());
  const view = page.locator('.review-diff .diff-view');
  await expect(view).toBeVisible();
  await expect(view.locator('.diff-del .diff-word')).toHaveText('CN');
  await expect(view.locator('.diff-add .diff-word')).toHaveText('RU <é>');
  await expect(view.locator('.diff-same .diff-word')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});
