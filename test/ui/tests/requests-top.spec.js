const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Requests summary: each top list shows 5 entries; the button beside its title picks from the top 100.
test('requests summary shows the top 5 and picks several of the top 100', async ({ page }) => {
  const errors = watchErrors(page);
  const ips = Array.from({ length: 30 }, (_, i) => ({ key: `203.0.113.${i + 1}`, count: 100 - i }));
  const summary = { total: 1000, avg_ms: 5, p95_ms: 9, bucket_sec: 3600, buckets: [{ ts: Date.now(), by_group: { permitted: 1000 } }],
    categories: [{ key: 'permitted', count: 900 }, { key: 'blocked_acl', count: 60 }, { key: 'auth', count: 40 }],
    hosts: [{ key: 'app.example.com', count: 1000 }], ips, paths: [{ key: '/', count: 1000 }], statuses: [{ key: '200', count: 1000 }] };
  const queries = [];
  await page.route(/\/api\/requests\/summary\?/, (route) => { queries.push(new URL(route.request().url()).searchParams); route.fulfill({ json: summary }); });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 0, rows: [] } }));
  await signIn(page);
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  await page.goto('/#/requests');
  const ipList = page.locator('.rq-top', { has: page.locator('h4', { hasText: 'Client IPs' }) });
  await expect(ipList.locator('li')).toHaveCount(5);
  await ipList.locator('.rq-more').click();
  const dlg = page.locator('.modal-card', { hasText: 'Client IPs' });
  await expect(dlg.locator('.rq-picker-cb')).toHaveCount(30);
  await dlg.locator('.rq-picker-filter').fill('203.0.113.2');
  await expect(dlg.locator('tbody tr:not(.hidden)')).toHaveCount(11); // .2 and .20-.29
  await dlg.locator('.rq-picker-filter').fill('');
  await dlg.locator('.rq-picker-cb[value="203.0.113.7"]').check();
  await dlg.locator('.rq-picker-cb[value="203.0.113.25"]').check();
  await dlg.locator('.rq-picker-apply').click();
  await expect(page.locator('#rf-ip')).toHaveValue('203.0.113.7, 203.0.113.25');
  await expect.poll(() => queries.length && queries[queries.length - 1].get('ip')).toBe('203.0.113.7, 203.0.113.25');
  // Picking several outcomes filters on all of them.
  const outList = page.locator('.rq-top', { has: page.locator('h4', { hasText: 'Outcomes' }) });
  await outList.locator('.rq-more').click();
  const od = page.locator('.modal-card', { hasText: 'Outcomes' });
  await od.locator('.rq-picker-cb[value="blocked_acl"]').check();
  await od.locator('.rq-picker-cb[value="auth"]').check();
  await od.locator('.rq-picker-apply').click();
  await expect.poll(() => queries[queries.length - 1].get('cat')).toBe('blocked_acl,auth');
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  expect(errors, errors.join('\n')).toEqual([]);
});
