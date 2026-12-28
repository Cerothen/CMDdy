// "Why was this blocked?" placement, request quick-ban and the compact plugin table.
const { test, expect } = require('@playwright/test');
const { signIn, api, showWidgets } = require('./helpers');

const result = {
  verdict: 'Blocked by GeoIP country filter', ip: '203.0.113.9', path: '/admin', method: 'GET', host_name: 'Shop',
  steps: [{ rule: 'fail2ban', result: 'pass', detail: 'Not banned.' }, { rule: 'GeoIP country filter', result: 'block', detail: 'Country XX is in the blocked list.' }],
};

test('dashboard widget explains a request by hostname', async ({ page }) => {
  let body = null;
  await page.route('**/api/test-request', (route) => { body = route.request().postDataJSON(); route.fulfill({ json: result }); });
  await signIn(page);
  // A full load: a hash change would draw the dashboard a second time, over the filled form.
  await page.goto('/?p=dash#/dashboard');
  await showWidgets(page, ['why-blocked']);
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

test('request popup bans an unbanned IP and then offers to extend the ban', async ({ page }) => {
  let bans = [];
  const posts = [];
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), fail2ban: true } });
  });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 1, rows: [
    { id: 11, ts: Date.now(), host: 'shop.example.com', host_id: 0, method: 'GET', path: '/login', status: 401, ip: '198.51.100.7', category: 'auth' },
  ] } }));
  await page.route(/\/api\/threat\/bans(\?.*)?$/, (route) => {
    if (route.request().method() === 'POST') {
      const b = route.request().postDataJSON();
      posts.push(b);
      bans = [{ id: 1, ip: b.ip, host_id: 0, expires_at: new Date(Date.now() + 3600e3).toISOString() }];
      return route.fulfill({ status: 201, json: bans[0] });
    }
    return route.fulfill({ json: bans });
  });
  await signIn(page);
  await page.goto('/#/requests');
  await page.locator('.rq-row[data-id="11"]').click();
  const btn = page.locator('#rd-ban');
  await expect(btn).toHaveText('Ban IP');
  await btn.click();
  await expect(btn).toHaveText('Extend ban');
  await expect(page.locator('#rd-ban-state')).toContainText('Banned until');
  await btn.click();
  await expect.poll(() => posts.length).toBe(2);
  expect(posts[0]).toMatchObject({ ip: '198.51.100.7', extend: false });
  expect(posts[1]).toMatchObject({ ip: '198.51.100.7', extend: true });
});

test('request popup unbans the client and adds exemptions', async ({ page }) => {
  const ip = '198.51.100.8';
  let bans = [
    { id: 1, ip, host_id: 0, expires_at: new Date(Date.now() + 3600e3).toISOString() },
    { id: 2, ip: '198.51.100.0/24', host_id: 0, expires_at: null },
  ];
  let settings = { ignore_ips: '192.0.2.1', crowdsec_ignore_ips: '', policy: { ban_time: 3600 } };
  let threat = { ignore_ips: '' };
  const unbans = [];
  const puts = [];
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), fail2ban: true, crowdsec: false } });
  });
  await page.route(/\/api\/requests\?/, (route) => route.fulfill({ json: { total: 1, rows: [
    { id: 12, ts: Date.now(), host: 'shop.example.com', host_id: 42, method: 'GET', path: '/login', status: 403, ip, category: 'blocked_fail2ban' },
  ] } }));
  await page.route('**/api/hosts/42/test-request', (route) => route.fulfill({ json: result }));
  await page.route('**/api/hosts/42', (route) => {
    if (route.request().method() === 'PUT') { const b = route.request().postDataJSON(); puts.push(['host', b]); threat = { ...threat, ...b.threat }; }
    return route.fulfill({ json: { id: 42, name: 'Shop', can_edit: true, fail2ban_enabled: true, threat } });
  });
  await page.route('**/api/threat/settings', (route) => {
    if (route.request().method() === 'PUT') { const b = route.request().postDataJSON(); puts.push(['all', b]); settings = { ...settings, ...b }; }
    return route.fulfill({ json: settings });
  });
  await page.route(/\/api\/threat\/bans(\?.*)?$/, (route) => route.fulfill({ json: bans }));
  await page.route('**/api/threat/unban', (route) => {
    const b = route.request().postDataJSON();
    unbans.push(b);
    bans = bans.filter((x) => x.ip !== b.ip);
    return route.fulfill({ json: { lifted: 1 } });
  });
  await signIn(page);
  await page.goto('/#/requests');
  await page.locator('.rq-row[data-id="12"]').click();

  // Filters on the left; exemption, unban, ban and close on the right, coloured by what they do.
  await expect(page.locator('.footer-left button')).toHaveText(['Same host', 'Same client IP']);
  const unban = page.locator('#rd-unban');
  await expect(unban).toHaveClass(/btn-primary/);
  await expect(page.locator('#rd-ban')).toHaveClass(/btn-danger/);
  await expect(page.locator('#rd-close')).toHaveClass(/btn-secondary/);

  // A range ban is only lifted after a confirmation that names the range.
  await expect(page.locator('#rd-ban-state')).toContainText('Range 198.51.100.0/24 banned permanently');
  await unban.click();
  await expect(page.locator('.confirm-target')).toHaveText('198.51.100.0/24');
  await page.locator('.modal-footer [data-act="yes"]').click();
  await expect(page.locator('#rd-ban-state')).toHaveText('Not banned');
  await expect(unban).toBeHidden();
  expect(unbans).toEqual([{ ip, host_id: 0 }, { ip: '198.51.100.0/24', host_id: 0 }]);

  // Exemptions are added to the list that is there, and can't be added twice.
  const menu = page.locator('#rd-exempt .menu-btn');
  await menu.click();
  await page.locator('[data-part="fail2ban:all"]').click();
  await expect.poll(() => puts.length).toBe(1);
  expect(puts[0]).toEqual(['all', { ignore_ips: `192.0.2.1\n${ip}` }]);
  await expect(page.locator('[data-part="fail2ban:all"]')).toBeDisabled();
  await menu.click();
  await page.keyboard.press('Escape');
  await expect(page.locator('#rd-exempt-menu')).toBeHidden();
  await expect(page.locator('#rd-close')).toBeVisible();
  await menu.click();
  await page.locator('[data-part="fail2ban:host"]').click();
  await expect.poll(() => puts.length).toBe(2);
  expect(puts[1]).toEqual(['host', { threat: { ignore_ips: ip } }]);
});

test('build page plugin table keeps each plugin on one compact row', async ({ page }) => {
  await page.setViewportSize({ width: 1400, height: 900 });
  await signIn(page);
  await page.goto('/#/build');
  const row = page.locator('#supported-plugins tr.sp-row').first();
  await expect(row).toBeVisible();
  const h = await row.evaluate((el) => el.getBoundingClientRect().height);
  expect(h).toBeLessThan(40);
});

test('host statistics popup has no "Why was this blocked?" tester', async ({ page }) => {
  await signIn(page);
  const id = (await api(page, 'POST', '/api/hosts', { name: `stats-nowhy-${Date.now()}`, hostnames: `nowhy-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${id}"] .btn-stats-host`).click();
  await expect(page.locator('#st-ranges')).toBeVisible();
  await expect(page.locator('#st-why')).toHaveCount(0);
});
