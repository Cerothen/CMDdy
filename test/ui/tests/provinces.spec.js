const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Provinces need a City database, so the answers that depend on one are given here.
const PROVINCES = { edition: 'city', ready: true, provinces: { CA: [{ code: 'AB', name: 'Alberta' }, { code: 'ON', name: 'Ontario' }, { code: 'QC', name: 'Québec' }] } };
const CITY = { exists: true, path: '/data/geoip/GeoLite2-City.mmdb', size: 4096, modified: new Date().toISOString(), source: 'maxmind', edition: 'city' };
const MAP = [{ key: 'CA', count: 1000, blocked: 50, provinces: [{ key: 'ON', count: 700, blocked: 35 }, { key: 'QC', count: 200, blocked: 5 }] }, { key: 'BR', count: 20, blocked: 0 }];

async function mockCaps(page, geo) {
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), geoip: true, geoip_db: geo } });
  });
  await page.route('**/api/geoip/status', (route) => route.fulfill({ json: geo }));
}

async function openRequests(page) {
  const queries = [];
  await page.route('**/api/geoip/provinces', (route) => route.fulfill({ json: PROVINCES }));
  await page.route(/\/api\/requests\/summary\?/, (route) => {
    queries.push(new URL(route.request().url()).searchParams);
    route.fulfill({ json: { total: 1020, avg_ms: 5, p95_ms: 9, bucket_sec: 3600, buckets: [{ ts: Date.now(), by_group: { permitted: 1020 } }],
      categories: [{ key: 'permitted', count: 1020 }], hosts: [], ips: [], paths: [], statuses: [], countries: MAP.map(({ key, count }) => ({ key, count })), country_map: MAP } });
  });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 0, rows: [] } }));
  await signIn(page);
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  await page.goto('/#/requests');
  await expect.poll(() => queries.length).toBeGreaterThan(0);
  return (k) => queries[queries.length - 1].get(k);
}

test('country picker finds provinces and swaps them with the whole country', async ({ page }) => {
  const errors = watchErrors(page);
  await mockCaps(page, CITY);
  await page.route('**/api/geoip/provinces', (route) => route.fulfill({ json: PROVINCES }));
  await signIn(page);
  await page.goto('/#/threats/geoip');
  const value = page.locator('#gs-geoip-countries');
  const picker = page.locator('#gs-geoip-countries-picker');
  await picker.locator('.cp-toggle').click();
  if (await value.inputValue()) await picker.locator('.cp-clear').click();
  await picker.locator('.cp-search').fill('ont');
  await expect(picker.locator('.cp-item').first()).toContainText('Ontario, Canada');
  await picker.locator('.cp-search').press('Enter');
  await expect(value).toHaveValue('CA-ON');
  // Accents don't matter.
  await picker.locator('.cp-search').fill('quebec');
  await picker.locator('.cp-item input[value="CA-QC"]').check();
  await expect(value).toHaveValue('CA-ON,CA-QC');
  // The whole country replaces its provinces, and its chip opens their list.
  await picker.locator('.cp-search').fill('canada');
  await picker.locator('.cp-item input[value="CA"]').click();
  await expect(value).toHaveValue('CA');
  await expect(picker.locator('.chip')).toContainText('Canada: All');
  await picker.locator('.chip-open').click();
  await expect(picker.locator('.cp-item')).toHaveCount(4);
  await picker.locator('.cp-item input[value="CA-AB"]').check();
  await expect(value).toHaveValue('CA-AB');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('country picker says provinces need a City database', async ({ page }) => {
  await mockCaps(page, { ...CITY, edition: 'country', path: '/data/geoip/dbip-country-lite.mmdb' });
  await page.route('**/api/geoip/provinces', (route) => route.fulfill({ json: { edition: 'country', ready: true, provinces: {} } }));
  await signIn(page);
  await page.goto('/#/threats/geoip');
  await page.locator('#gs-geoip-countries-picker .cp-toggle').click();
  await expect(page.locator('#gs-geoip-countries-picker .cp-note')).toContainText('City database');
  await expect(page.locator('#gs-geoip-countries-picker .cp-more')).toHaveCount(0);
  await expect(page.locator('#geo-fill-start')).toBeDisabled();
});

test('GeoIP tab: download a City database and fill in past requests', async ({ page }) => {
  const errors = watchErrors(page);
  await mockCaps(page, CITY);
  let sent = null;
  let fill = { running: false, total: 0, done: 0, filled: 0, cancelled: false };
  await page.route('**/api/geoip/download', (route) => { sent = route.request().postDataJSON(); return route.fulfill({ json: CITY }); });
  await page.route('**/api/requests/provinces', (route) => {
    const m = route.request().method();
    if (m === 'POST') fill = { running: true, total: 500, done: 100, filled: 340, cancelled: false };
    if (m === 'DELETE') fill = { ...fill, running: false, cancelled: true };
    return route.fulfill({ json: fill });
  });
  await signIn(page);
  await page.goto('/#/threats/geoip');
  await expect(page.locator('#geo-status')).toContainText('City database ready');
  await expect(page.locator('#geo-edition')).toHaveValue('city');
  await page.locator('#geo-refresh').click();
  await expect.poll(() => sent).toEqual({ source: 'maxmind', edition: 'city', reload: true });
  // DB-IP's free City file has no province codes, so it is always the Country one.
  await page.locator('#geo-dl-dbip').click();
  await expect.poll(() => sent).toEqual({ source: 'dbip', edition: 'country', reload: false });
  await page.locator('#geo-fill-start').click();
  await expect(page.locator('#geo-fill')).toContainText('100 of 500 addresses');
  await page.locator('#geo-fill-cancel').click();
  await expect(page.locator('#geo-fill')).toContainText('Cancelled: 340 requests filled in.');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('requests: Public and LAN apply at once, provinces are a second level under the country', async ({ page }) => {
  const errors = watchErrors(page);
  const last = await openRequests(page);
  await page.locator('#rf-net [data-net="public"]').click();
  await expect(page.locator('#rf-net [data-net="public"]')).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => last('net')).toBe('public');
  await expect(page.locator('.rf-province')).toBeHidden();
  // The Countries list shows countries; the arrow shows their provinces.
  const list = page.locator('.rq-top', { has: page.locator('h4', { hasText: 'Countries' }) });
  await list.locator('.rq-more').first().click();
  const dlg = page.locator('.modal-card', { hasText: 'Countries' });
  await expect(dlg.locator('tbody tr:not(.hidden)')).toHaveCount(2);
  await dlg.locator('.rq-expand[data-cc="CA"]').click();
  await expect(dlg.locator('tbody tr:not(.hidden)')).toHaveCount(5); // Ontario, Québec and Unknown
  await dlg.locator('.rq-picker-cb[value="CA"]').check();
  await dlg.locator('.rq-picker-cb[value="CA-ON"]').check();
  await expect(dlg.locator('.rq-picker-cb[value="CA"]')).not.toBeChecked();
  await dlg.locator('.rq-picker-apply').click();
  await expect.poll(() => last('country')).toBe('CA-ON');
  expect(last('net')).toBe('public');
  await expect(page.locator('#rf-country')).toHaveValue('CA');
  await expect(page.locator('#rf-province-search')).toHaveValue('Ontario');
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  expect(errors, errors.join('\n')).toEqual([]);
});

test('requests map splits a country into provinces when zoomed in', async ({ page }) => {
  const errors = watchErrors(page);
  const last = await openRequests(page);
  await page.locator('.rq-map-btn').click();
  const dlg = page.locator('.modal-card', { hasText: 'Requests by Country' });
  const svg = dlg.locator('.rq-map-svg');
  const canada = dlg.locator('path[data-id="ca"]');
  await expect(canada).toHaveClass(/has/);
  await expect(dlg.locator('.rq-map-provinces path')).toHaveCount(0);
  const b = await svg.boundingBox();
  await page.mouse.move(b.x + b.width * 0.24, b.y + b.height * 0.42);
  for (let i = 0; i < 4; i++) await page.mouse.wheel(0, -120);
  const ontario = dlg.locator('path[data-code="CA-ON"]');
  await expect(ontario).toHaveClass(/has/);
  await expect(canada).toBeHidden();
  await expect(dlg.locator('path[data-code="CA-AB"]')).not.toHaveClass(/has/);
  await ontario.dispatchEvent('pointermove', { clientX: 10, clientY: 10 });
  await expect(dlg.locator('.rq-map-tip')).toContainText('Requests: 700');
  await expect(dlg.locator('.rq-map-tip')).toContainText('100 in Canada without a known province');
  // Zoomed out, the provinces roll up into the country again.
  await dlg.locator('[data-zoom="reset"]').click();
  await expect(dlg.locator('.rq-map-provinces path')).toHaveCount(0);
  await expect(canada).toBeVisible();
  // Dragging moves the map and doesn't filter; clicking a province does.
  await page.mouse.move(b.x + b.width * 0.24, b.y + b.height * 0.42);
  for (let i = 0; i < 4; i++) await page.mouse.wheel(0, -120);
  await expect(ontario).toHaveCount(1);
  const before = await svg.getAttribute('viewBox');
  await page.mouse.down();
  await page.mouse.move(b.x + b.width * 0.24 + 80, b.y + b.height * 0.42 + 30, { steps: 5 });
  await page.mouse.up();
  await expect(svg).not.toHaveAttribute('viewBox', before);
  await expect(dlg).toHaveCount(1);
  await dlg.locator('path[data-code="CA-QC"]').dispatchEvent('pointerdown', { pointerId: 9, button: 0 });
  await dlg.locator('path[data-code="CA-QC"]').dispatchEvent('pointerup', { pointerId: 9, button: 0 });
  await dlg.locator('path[data-code="CA-QC"]').dispatchEvent('click');
  await expect.poll(() => last('country')).toBe('CA-QC');
  await page.evaluate(() => localStorage.removeItem('cmddy_req_filter'));
  expect(errors, errors.join('\n')).toEqual([]);
});
