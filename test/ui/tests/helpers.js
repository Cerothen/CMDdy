const { expect } = require('@playwright/test');

const ADMIN = { user: process.env.CMDDY_USER || 'admin', pass: process.env.CMDDY_PASSWORD || 'ui-test-pw' };

// Collects uncaught page errors and console errors so a test can fail on them.
function watchErrors(page) {
  const errors = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    // Preview frames are sandboxed on purpose: scripts in them (the test driver's included) are blocked.
    if (m.type() === 'error' && !/Failed to load resource|Blocked script execution in 'about:srcdoc'/.test(m.text())) errors.push(`console: ${m.text()}`);
  });
  return errors;
}

// setInstalled makes the page see the installed flag as value: while it is
// false, admins get the first-run setup guide at every sign-in.
async function setInstalled(page, value) {
  const patch = async (route, wrapped) => {
    const res = await route.fetch();
    let body;
    try { body = await res.json(); } catch (_) { return route.fulfill({ response: res }); }
    if (res.ok()) {
      if (wrapped && body && body.user) body.user.installed = value;
      if (!wrapped && body) body.installed = value;
    }
    return route.fulfill({ response: res, json: body });
  };
  await page.route('**/api/me', (route) => (route.request().method() === 'GET' ? patch(route, false) : route.continue()));
  await page.route('**/api/login', (route) => patch(route, true));
}

async function signIn(page, user = ADMIN.user, pass = ADMIN.pass) {
  // Skip the first-run setup guide (shown to admins until setup is complete).
  await setInstalled(page, true);
  await page.goto('/');
  await expect(page.locator('#login-form')).toBeVisible();
  await page.fill('#login-username', user);
  await page.fill('#login-password', pass);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#app-shell')).toBeVisible();
  // The first page is drawn a moment after the shell shows; going elsewhere before that draws
  // the next page twice.
  await expect(page.locator('.nav-link.active')).toHaveCount(1);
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

// Resets the signed-in user's dashboard (kept in the database) to the defaults, after any
// change the page has not sent yet. Open the dashboard (page.goto('/#/dashboard')) afterwards.
async function resetDashboard(page) {
  // Leave the dashboard first so a layout it is still drawing is not saved over the reset.
  await page.goto('/#/account');
  await page.evaluate(() => (window.cmddyFlushDashboard ? window.cmddyFlushDashboard() : null));
  const r = await api(page, 'DELETE', '/api/me/dashboard');
  expect(r.status).toBe(200);
}

// setRefresh saves the user's Auto-Refresh interval and reloads the page so it applies.
async function setRefresh(page, ms) {
  await page.evaluate(() => (window.cmddyFlushDashboard ? window.cmddyFlushDashboard() : null));
  const r = await api(page, 'PUT', '/api/me/dashboard', { refresh_ms: ms });
  expect(r.status).toBe(200);
  await page.reload();
  await expect(page.locator('#app-shell')).toBeVisible();
}

// Adds dashboard widgets that are hidden by default (the dashboard must be open).
async function showWidgets(page, ids) {
  await page.click('#dash-edit');
  for (const id of ids) await page.selectOption('#dash-add', id);
  await page.click('#dash-edit');
}

module.exports = { ADMIN, watchErrors, signIn, setInstalled, api, showWidgets, resetDashboard, setRefresh };
