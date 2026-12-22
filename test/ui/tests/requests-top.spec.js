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

// The summary card is there before its numbers are, with the loading animation when they take a while.
test('requests summary card stays in place while it loads', async ({ page }) => {
  const errors = watchErrors(page);
  const answer = (ip) => ({ total: 5, avg_ms: 5, p95_ms: 9, bucket_sec: 3600, buckets: [{ ts: Date.now(), by_group: { permitted: 5 } }],
    categories: [{ key: 'permitted', count: 5 }], hosts: [], ips: [{ key: ip, count: 5 }], paths: [], statuses: [],
    countries: [{ key: 'VC', count: 5 }], country_map: [] });
  const waiting = [];
  await page.route(/\/api\/requests\/summary\?/, (route) => { waiting.push(route); });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 0, rows: [] } }));
  await signIn(page);
  await page.evaluate(() => localStorage.setItem('cmddy_req_filter', JSON.stringify({ country: 'CA, US' })));
  await page.goto('/#/requests');
  const card = page.locator('#rq-summary-card');
  await expect(card.locator('.loading-cover img')).toBeVisible();
  expect((await card.boundingBox()).height).toBeGreaterThan(600);
  await expect(page.locator('#rf-country')).toHaveValue('CA, US'); // a saved list stays selected
  await expect.poll(() => waiting.length).toBe(1);
  await waiting[0].fulfill({ json: answer('203.0.113.1') });
  await expect(card).toContainText('203.0.113.1');
  await expect(card.locator('.loading-cover')).toBeHidden();
  // A long name is cut off on its line.
  const name = card.locator('.rq-top li button', { hasText: 'VC - ' });
  expect(await name.evaluate((el) => getComputedStyle(el).textOverflow)).toBe('ellipsis');
  // A new search keeps the old numbers under the animation; only the newest answer counts.
  const search = page.locator('#rq-filters button[type="submit"]');
  await search.click();
  await expect(card.locator('.loading-cover')).toBeVisible();
  await expect(card).toContainText('203.0.113.1');
  await search.click();
  await expect.poll(() => waiting.length).toBe(3);
  await waiting[2].fulfill({ json: answer('203.0.113.3') });
  await expect(card).toContainText('203.0.113.3');
  await waiting[1].fulfill({ json: answer('203.0.113.2') });
  await page.waitForTimeout(200);
  await expect(card).toContainText('203.0.113.3');
  await expect(card.locator('.loading-cover')).toBeHidden();
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  expect(errors, errors.join('\n')).toEqual([]);
});

// The globe beside Countries opens a world map shaded by requests, with totals and blocks on hover.
test('requests summary country map shows totals and blocked per country', async ({ page }) => {
  const errors = watchErrors(page);
  const summary = { total: 130, avg_ms: 5, p95_ms: 9, bucket_sec: 3600, buckets: [{ ts: Date.now(), by_group: { permitted: 130 } }],
    categories: [{ key: 'permitted', count: 120 }, { key: 'blocked_acl', count: 10 }], hosts: [{ key: 'app.example.com', count: 130 }],
    ips: [{ key: '203.0.113.1', count: 130 }], paths: [{ key: '/', count: 130 }], statuses: [{ key: '200', count: 130 }],
    countries: [{ key: 'BR', count: 100 }, { key: 'DE', count: 20 }],
    country_map: [{ key: 'BR', count: 100, blocked: 8 }, { key: 'DE', count: 20, blocked: 2 }] };
  const queries = [];
  await page.route(/\/api\/requests\/summary\?/, (route) => { queries.push(new URL(route.request().url()).searchParams); route.fulfill({ json: summary }); });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 0, rows: [] } }));
  await signIn(page);
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  await page.goto('/#/requests');
  const list = page.locator('.rq-top', { has: page.locator('h4', { hasText: 'Countries' }) });
  await list.locator('.rq-map-btn').click();
  const dlg = page.locator('.modal-card', { hasText: 'Requests by Country' });
  await expect(dlg.locator('.rq-map-svg path.has')).toHaveCount(2);
  await expect(dlg.locator('path[data-id="fr"]')).not.toHaveClass(/has/);
  await expect(dlg).toContainText('10 requests have no known country');
  await expect(dlg.locator('.rq-map-note')).toHaveText('Based on the current filters: Time: 24 hours');
  await expect(dlg.locator('.rq-map')).not.toHaveClass(/rq-map-blocked/);
  // More requests, deeper shade.
  const shade = (id) => dlg.locator(`path[data-id="${id}"]`).evaluate((el) => parseFloat(el.style.getPropertyValue('--p')));
  expect(await shade('br')).toBeGreaterThan(await shade('de'));
  await dlg.locator('path[data-id="de"]').dispatchEvent('pointermove', { clientX: 10, clientY: 10 });
  const tip = dlg.locator('.rq-map-tip');
  await expect(tip).toBeVisible();
  await expect(tip).toContainText('Germany');
  await expect(tip).toContainText('Requests: 20');
  await expect(tip).toContainText('Blocked: 2 (10.0%)');
  // Clicking a country filters on it.
  await dlg.locator('path[data-id="br"]').dispatchEvent('click');
  await expect(dlg).toHaveCount(0);
  await expect(page.locator('#rf-country')).toHaveValue('BR');
  await expect(page.locator('#rf-country-search')).toHaveValue('BR - Brazil');
  await expect(list.locator('li button').first()).toHaveText('BR - Brazil');
  await expect(list.locator('li button').first()).toHaveAttribute('title', 'BR - Brazil');
  await expect.poll(() => queries[queries.length - 1].get('country')).toBe('BR');
  // A blocked outcome filter shades the map in the danger colour, and the note lists the filters.
  await page.locator('#rf-outcome').selectOption('blocked');
  await page.locator('#rq-filters button[type="submit"]').click();
  await expect.poll(() => queries[queries.length - 1].get('blocked')).toBe('1');
  await list.locator('.rq-map-btn').click();
  const bdlg = page.locator('.modal-card', { hasText: 'Requests by Country' });
  await expect(bdlg.locator('.rq-map')).toHaveClass(/rq-map-blocked/);
  await expect(bdlg.locator('.rq-map-note')).toContainText('Outcome: Blocked (any)');
  await expect(bdlg.locator('.rq-map-note')).toContainText('Country: BR');
  await bdlg.locator('.modal-x').click();
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  expect(errors, errors.join('\n')).toEqual([]);
});
