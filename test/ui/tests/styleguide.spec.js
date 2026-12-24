const fs = require('fs');
const path = require('path');
const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Checks for the rules in STYLEGUIDE.md: Proper Case, shared primitives, validation,
// theme tokens. Sites & Routes is deliberately not covered (out of scope for now).

test('headers, sections, tabs and field labels use Proper Case', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const bad = [];
  for (const r of ['settings/caddy', 'settings/tunnel', 'settings/errors', 'monitoring/status', 'monitoring/health', 'monitoring/stats', 'certs/acme', 'certs/certs', 'threats/geoip', 'access', 'build']) {
    await page.goto(`/#/${r}`);
    await expect(page.locator('#main-content')).not.toBeEmpty();
    await page.waitForTimeout(600);
    const found = await page.evaluate(() => {
      const own = (el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim();
      const sel = '#main-content .settings-tabs .tab-btn, #main-content .card-header h3, #main-content fieldset.fieldset > legend, #main-content .form-group > label:not(.toggle-label)';
      return [...document.querySelectorAll(sel)].filter((el) => el.offsetParent).map(own)
        .filter((x) => x && /[a-z]/i.test(x) && window.cmddyProperCase(x) !== x);
    });
    found.forEach((x) => bad.push(`${r}: "${x}"`));
  }
  expect(bad, bad.join('\n')).toEqual([]);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Proper Case keeps acronyms, brands and connecting words', async ({ page }) => {
  await signIn(page);
  const out = await page.evaluate(() => ['ssh tunnel', 'default dns-01 provider', 'fail2ban rules', 'caddy-security policies', 'two-factor sign-in', 'look at the geoip database', 'hide access & admin api logs']
    .map((s) => window.cmddyProperCase(s)));
  expect(out).toEqual(['SSH Tunnel', 'Default DNS-01 Provider', 'fail2ban Rules', 'caddy-security Policies', 'Two-Factor Sign-In', 'Look at the GeoIP Database', 'Hide Access & Admin API Logs']);
});

test('info popovers open on hover and on click, themed and opaque', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const btn = page.locator('#main-content .info-btn:visible').first();
  await expect(btn).toBeVisible();
  const pop = page.locator('#ui-pop');
  await btn.hover();
  await expect(pop).toBeVisible();
  await expect(pop).not.toBeEmpty();
  await page.mouse.move(0, 0);
  await expect(pop).toBeHidden();
  await btn.click();
  await expect(pop).toBeVisible();
  await expect(btn).toHaveAttribute('aria-expanded', 'true');
  for (const palette of ['', 'paper', 'amoled', 'glacier']) {
    await page.evaluate((p) => { if (p) document.documentElement.dataset.palette = p; else delete document.documentElement.dataset.palette; }, palette);
    const bg = await pop.evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(bg, `popover background in ${palette || 'default'} theme`).toMatch(/^rgb\(/);
  }
  await page.keyboard.press('Escape');
  await expect(pop).toBeHidden();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('secret fields have a show/hide toggle', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/threats/geoip');
  const key = page.locator('#ts-mm-key');
  await expect(key).toHaveAttribute('type', 'password');
  const toggle = page.locator('#ts-mm-key + .secret-toggle');
  await toggle.click();
  await expect(key).toHaveAttribute('type', 'text');
  await expect(toggle).toHaveAttribute('aria-pressed', 'true');
  await toggle.click();
  await expect(key).toHaveAttribute('type', 'password');
});

test('dynamic selects are searchable and keep the native value', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/certs/acme');
  const native = page.locator('#tls-dns-default');
  const box = page.locator('#tls-dns-default-search');
  await expect(box).toBeVisible();
  await box.click();
  const list = page.locator('.ss-list:not(.hidden)');
  await expect(list).toBeVisible();
  await box.fill('zzzz-no-such-provider');
  await expect(list.locator('.ss-none')).toBeVisible();
  await box.fill('None');
  await list.locator('li[data-v="0"]').click();
  await expect(native).toHaveValue('0');
  await expect(list).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('validator.js rules show errors beneath the field', async ({ page }) => {
  await signIn(page);
  expect(await page.evaluate(() => typeof window.validator === 'object' && window.validator.isIP('192.0.2.1') && window.validator.isIPRange('10.0.0.0/8'))).toBe(true);
  await page.goto('/#/certs/acme');
  const email = page.locator('#tls-email');
  await email.fill('not-an-email');
  const err = page.locator('#tls-email ~ .field-error, #tls-email + .field-error');
  await expect(err).toHaveText(/email/i);
  await expect(email).toHaveAttribute('aria-invalid', 'true');
  await email.fill('admin@example.com');
  await expect(err).toHaveCount(0);
  await page.goto('/#/threats/fail2ban');
  const ignore = page.locator('#ts-ignore');
  if (await ignore.count()) {
    await ignore.fill('10.0.0.0/8\nnot-an-ip');
    await expect(page.locator('#ts-ignore + .field-error')).toContainText('not-an-ip');
    await ignore.fill('10.0.0.0/8\n192.0.2.7');
    await expect(page.locator('#ts-ignore + .field-error')).toHaveCount(0);
    await ignore.fill('192.0.2.7\nhome.example.org');
    await expect(page.locator('#ts-ignore + .field-error')).toHaveCount(0);
    await ignore.fill('bad_name.example');
    await expect(page.locator('#ts-ignore + .field-error')).toContainText('bad_name.example');
  }
});

test('unsaved settings warn before leaving the page', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings/caddy');
  const field = page.locator('#gs-restart-max');
  await expect(field).toBeVisible();
  await field.fill('7');
  await page.evaluate(() => { window.location.hash = '#/dashboard'; });
  const dlg = page.locator('.modal-card', { hasText: 'Unsaved Changes' });
  await expect(dlg).toBeVisible();
  await dlg.locator('[data-act="no"]').click();
  await expect(page).toHaveURL(/#\/settings\/caddy/);
  await page.evaluate(() => { window.location.hash = '#/dashboard'; });
  await page.locator('.modal-card [data-act="yes"]').click();
  await expect(page).toHaveURL(/#\/dashboard/);
});

test('app.css uses theme tokens instead of literal colours', async () => {
  const css = fs.readFileSync(path.join(__dirname, '../../../frontend/static/css/app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  const allowed = ['.tf-qr img', '.switch .slider::before'];
  const bad = [];
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const sel = m[1].trim();
    if (sel.startsWith(':root') || sel.startsWith('@') || allowed.some((a) => sel.includes(a))) continue;
    const body = m[2].replace(/--[\w-]+\s*:[^;]+;?/g, '');
    if (/#[0-9a-f]{3,8}\b|rgba?\(/i.test(body)) bad.push(`${sel} { ${body.trim().slice(0, 80)} }`);
  }
  expect(bad, bad.join('\n')).toEqual([]);
});

test('vendored libraries load and are the pinned versions', async ({ page }) => {
  await signIn(page);
  const v = await page.evaluate(() => ({ validator: window.validator && window.validator.version, grid: typeof window.GridStack }));
  const want = fs.readFileSync(path.join(__dirname, '../../../frontend/static/vendor/validator/VERSION'), 'utf8').trim();
  expect(v.validator).toBe(want);
  expect(v.grid).toBe('function');
});

test('toasts sit below the title bar, and at the top once it is scrolled away', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings/caddy');
  await expect(page.locator('#settings-form button[type=submit]')).toBeVisible();
  const pending = page.locator('#topbar-pending');
  const top = () => page.locator('.toast').first().evaluate((el) => el.getBoundingClientRect().top);
  const barBottom = () => page.locator('.topbar').evaluate((el) => el.getBoundingClientRect().bottom);
  await page.route('**/api/settings', (route) => (route.request().method() === 'PUT' ? route.fulfill({ json: {} }) : route.continue()));
  await page.evaluate(() => { document.getElementById('settings-form').requestSubmit(); window.scrollTo(0, 0); });
  await expect(page.locator('.toast').first()).toBeVisible();
  expect(await top()).toBeGreaterThanOrEqual(await barBottom());
  // The Apply button can be clicked while the toast is there.
  await pending.evaluate((el) => el.classList.remove('hidden'));
  await pending.click({ trial: true, timeout: 2000 });
  await page.evaluate(() => window.scrollTo(0, 400));
  await expect.poll(top).toBeLessThan(30);
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect.poll(async () => (await top()) >= (await barBottom())).toBe(true);
});
