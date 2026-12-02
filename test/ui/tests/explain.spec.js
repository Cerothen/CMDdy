// "Why was this blocked?" placement, request quick-ban and the compact plugin table.
const { test, expect } = require('@playwright/test');
const { signIn } = require('./helpers');

const result = {
  verdict: 'Blocked by GeoIP country filter', ip: '203.0.113.9', path: '/admin', method: 'GET', host_name: 'Shop',
  steps: [{ rule: 'fail2ban', result: 'pass', detail: 'Not banned.' }, { rule: 'GeoIP country filter', result: 'block', detail: 'Country XX is in the blocked list.' }],
};

test('dashboard widget explains a request by hostname', async ({ page }) => {
  let body = null;
  await page.route('**/api/test-request', (route) => { body = route.request().postDataJSON(); route.fulfill({ json: result }); });
  await signIn(page);
  await page.goto('/#/dashboard');
  const card = page.locator('#dash-why-card');
  await card.locator('#dw-why-host').fill('shop.example.com');
  await card.locator('#dw-why-ip').fill('203.0.113.9');
  await card.locator('#dw-why-method').selectOption('POST');
  await card.locator('#dw-why-go').click();
  await expect(card.locator('.tester-verdict')).toContainText('Blocked by GeoIP country filter');
  await expect(card.locator('.tester-steps li')).toHaveCount(2);
  expect(body).toMatchObject({ host: 'shop.example.com', ip: '203.0.113.9', method: 'POST' });
});

test('request popup explains the recorded request and warns about drift', async ({ page }) => {
  let body = null;
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 1, rows: [
    { id: 9, ts: Date.now(), host: 'shop.example.com', host_id: 42, method: 'GET', path: '/admin', status: 403, ip: '203.0.113.9', category: 'blocked_ip', reason: 'ip' },
  ] } }));
  await page.route('**/api/hosts/42/test-request', (route) => { body = route.request().postDataJSON(); route.fulfill({ json: { ...result, verdict: 'Allowed', drift: true, historical: true, status: 403, steps: [] } }); });
  await signIn(page);
  await page.goto('/#/requests');
  await page.locator('.rq-row[data-id="9"]').click();
  await expect(page.locator('#rd-why-box .tester-drift')).toBeVisible();
  expect(body.request_id).toBe(9);
});
