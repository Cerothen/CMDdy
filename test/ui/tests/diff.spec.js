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

// Clicking a changed host's chip opens the diff and scrolls to that host's lines.
test('Review Changes: host chips jump to their part of the diff', async ({ page }) => {
  const errors = watchErrors(page);
  const filler = Array.from({ length: 300 }, (_, i) => ({ op: ' ', text: `\t# filler ${i}`, a: i + 3, b: i + 3, host: 1 }));
  await page.route('**/api/caddyfile/diff', (r) => r.fulfill({
    json: {
      changed: true, applied_exists: true, running: true,
      pending_hosts: [{ id: 1, name: 'one.example', enabled: true }, { id: 2, name: 'two.example', enabled: true }, { id: 5, name: 'same.example', enabled: true }],
      diff: {
        added: 450, removed: 1, lines: [
          { op: '-', text: '\trespond 200', a: 1, host: 1 },
          { op: '+', text: '\trespond 201', b: 1, host: 1 },
          ...filler,
          { op: ' ', text: '# Host: two.example (id 2, type http)', a: 400, b: 400, host: 2 },
          { op: '+', text: '\trespond 204', b: 401, host: 2 },
        ],
      },
    },
  }));
  await page.route('**/api/caddy/validate', (r) => r.fulfill({ json: { valid: true } }));
  await signIn(page);
  await page.goto('/#/sites');
  await page.locator('#btn-apply-reload').evaluate((b) => b.click());
  await expect(page.locator('.review-diff')).not.toHaveAttribute('open', '');
  await expect(page.locator('span.chip', { hasText: 'same.example' })).toBeVisible();
  await page.locator('[data-jump-host="2"]').click();
  const target = page.locator('.diff-add[data-host="2"]');
  await expect(target).toHaveClass(/diff-jump/);
  await expect(target).toBeInViewport();
  expect(errors, errors.join('\n')).toEqual([]);
});
