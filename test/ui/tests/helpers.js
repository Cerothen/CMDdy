const { expect } = require('@playwright/test');

const ADMIN = { user: process.env.CMDDY_USER || 'admin', pass: process.env.CMDDY_PASSWORD || 'ui-test-pw' };

// Collects uncaught page errors and console errors so a test can fail on them.
function watchErrors(page) {
  const errors = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errors.push(`console: ${m.text()}`);
  });
  return errors;
}

async function signIn(page, user = ADMIN.user, pass = ADMIN.pass) {
  // Skip the first-run setup guide; it opens over the page for an admin with no hosts.
  await page.addInitScript(() => localStorage.setItem('cmddy_setup_seen', '1'));
  await page.goto('/');
  await expect(page.locator('#login-form')).toBeVisible();
  await page.fill('#login-username', user);
  await page.fill('#login-password', pass);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#app-shell')).toBeVisible();
}

// api calls the JSON API with the page's session (same origin, so CSRF checks pass).
async function api(page, method, path, body) {
  return page.evaluate(async ([m, p, b]) => {
    const r = await fetch(p, { method: m, headers: { 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined });
    let data = null;
    try { data = await r.json(); } catch (_) { /* empty */ }
    return { status: r.status, data };
  }, [method, path, body]);
}

module.exports = { ADMIN, watchErrors, signIn, api };
