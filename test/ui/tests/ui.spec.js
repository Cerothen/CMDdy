const { test, expect } = require('@playwright/test');
const { ADMIN, watchErrors, signIn, setInstalled, api, setRefresh } = require('./helpers');

const ROUTES = ['dashboard', 'sites', 'templates', 'access', 'threats', 'certs', 'monitoring', 'logs',
  'requests', 'build', 'users', 'audit', 'settings', 'help', 'account'];

// Counts POST /api/setup/complete (the guide marking the installation as set up)
// without changing the real installation state.
async function watchSetupComplete(page) {
  const seen = { n: 0 };
  await page.route('**/api/setup/complete', (route) => { seen.n++; return route.fulfill({ json: { installed: true } }); });
  return seen;
}

test('setup guide opens at sign-in until installed, and its optional steps can be skipped', async ({ page }) => {
  await setInstalled(page, false);
  const done = await watchSetupComplete(page);
  await page.goto('/');
  await page.fill('#login-username', ADMIN.user);
  await page.fill('#login-password', ADMIN.pass);
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#app-shell')).toBeVisible();
  const overlay = page.locator('.modal-overlay');
  // Caddy is available in CI, so the guide starts on the first optional step.
  await expect(overlay.locator('.wz-title')).toHaveText('How will people reach your sites?');
  await expect(page.locator('#wz-skip')).toBeVisible();
  await page.click('#wz-skip');
  await expect(overlay).toHaveCount(0);
  await expect.poll(() => done.n).toBe(1);
});

test('an installed admin does not get the setup guide', async ({ page }) => {
  await signIn(page);
  await page.waitForTimeout(500);
  await expect(page.locator('.modal-overlay')).toHaveCount(0);
});

test('setup guide can build Caddy when none is found and blocks Next until it is ready', async ({ page }) => {
  const errors = watchErrors(page);
  await setInstalled(page, false);
  const done = await watchSetupComplete(page);
  let caddy = false;
  let build = { state: 'idle', output: '', error: '', name: '', activated: false, caddy_available: false };
  let polls = 0;
  let starts = 0;
  let finish = false; // builds stay running until the test lets them end
  // Pretend there is no Caddy and no hosts; the build endpoint is scripted.
  await page.route('**/api/status', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    await route.fulfill({ response: res, json: { ...body, caddy_available: caddy } });
  });
  await page.route('**/api/hosts', (route) => (route.request().method() === 'GET' ? route.fulfill({ json: [] }) : route.continue()));
  await page.route('**/api/setup/caddy-build', (route) => {
    if (route.request().method() === 'POST') {
      starts++;
      build = { ...build, state: 'running', output: 'Preparing the Go toolchain\n', error: '' };
      polls = 0;
      return route.fulfill({ status: 202, json: build });
    }
    polls++;
    if (build.state === 'running' && finish && polls >= 2) {
      if (starts === 1) build = { ...build, state: 'failed', error: 'Build failed: network down', output: `${build.output}go: download failed\n` };
      else { caddy = true; build = { ...build, state: 'done', name: 'caddy_std', activated: true, caddy_available: true, output: `${build.output}Built\n` }; }
    }
    return route.fulfill({ json: build });
  });

  await page.goto('/');
  await page.fill('#login-username', ADMIN.user);
  await page.fill('#login-password', ADMIN.pass);
  await page.locator('#login-form button[type=submit]').click();
  const overlay = page.locator('.modal-overlay');
  await expect(overlay.locator('.wz-title')).toHaveText('Installing Caddy');
  // Nothing starts by itself: build, upload or download is the user's choice.
  await expect(page.locator('#wz-cb-choose')).toBeVisible();
  expect(starts).toBe(0);
  await page.click('#wz-cb-build');
  await expect(page.locator('#wz-cb-choose')).toBeHidden();
  await expect(page.locator('#wz-cb-out')).toContainText('Preparing the Go toolchain');
  await expect(page.locator('#wz-next')).toBeDisabled();
  // Can't be closed while building: no close button, Escape does nothing.
  await expect(overlay.locator('.modal-x')).toBeHidden();
  await expect(page.locator('#wz-skip')).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(overlay).toHaveCount(1);
  finish = true;

  // A failure shows the error and a retry; Next stays disabled and it still can't be closed.
  await expect(page.locator('#wz-cb-state')).toContainText('network down');
  await expect(page.locator('#wz-next')).toBeDisabled();
  await expect(overlay.locator('.modal-x')).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(overlay).toHaveCount(1);
  await page.click('#wz-cb-retry');
  await expect(page.locator('#wz-cb-state')).toContainText('Caddy is ready');
  expect(starts).toBe(2);
  await expect(page.locator('#wz-next')).toBeEnabled();
  await expect(overlay.locator('.modal-x')).toBeVisible();
  await page.click('#wz-next');
  await expect(overlay.locator('.wz-title')).toHaveText('How will people reach your sites?');
  await page.click('#wz-back');
  await expect(page.locator('#wz-next')).toBeEnabled();
  expect(starts).toBe(2);
  // Nothing was marked as set up while Caddy was missing; leaving now does.
  expect(done.n).toBe(0);
  await overlay.locator('.modal-x').click();
  await expect(overlay).toHaveCount(0);
  await expect.poll(() => done.n).toBe(1);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('wrong password shows an error and no session', async ({ page }) => {
  await page.goto('/');
  await page.fill('#login-username', ADMIN.user);
  await page.fill('#login-password', 'definitely-wrong');
  await page.locator('#login-form button[type=submit]').click();
  await expect(page.locator('#login-error')).toBeVisible();
  await expect(page.locator('#login-error')).not.toBeEmpty();
  await expect(page.locator('#app-shell')).toBeHidden();
  const cookies = await page.context().cookies();
  expect(cookies.find((c) => c.name === 'cmddy_session' && c.value)).toBeFalsy();
});

test('session cookie is HttpOnly and SameSite=Strict', async ({ page }) => {
  await signIn(page);
  const ck = (await page.context().cookies()).find((c) => c.name === 'cmddy_session');
  expect(ck).toBeTruthy();
  expect(ck.httpOnly).toBe(true);
  expect(ck.sameSite).toBe('Strict');
  // Not readable from page scripts.
  expect(await page.evaluate(() => document.cookie)).not.toContain('cmddy_session');
});

test('every page renders without script errors', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (const r of ROUTES) {
    await page.goto(`/#/${r}`);
    await expect(page.locator('#page-title')).not.toBeEmpty();
    await expect(page.locator('#main-content')).not.toBeEmpty();
    await page.waitForTimeout(400); // the dashboard keeps a live connection open, so never "network idle"
  }
  expect(errors, errors.join('\n')).toEqual([]);
});

test('create a host through the UI', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/sites');
  await page.click('#btn-add-site');
  await page.fill('#h-name', 'UI Test Host');
  // New reverse proxy hosts start with upstream TLS verification skipped.
  expect(await page.locator('#h-ph-tls_insecure_skip_verify').isChecked()).toBe(true);
  await page.fill('#h-hostnames', 'ui-test.example.com');
  if (await page.locator('#h-upstreams .ep-host').count() === 0) await page.click('#h-up-add');
  await page.locator('#h-upstreams .ep-host').first().fill('127.0.0.1');
  await page.locator('#h-upstreams .ep-pt').first().fill('9000');
  await page.getByRole('button', { name: 'Create host' }).click();
  await expect(page.locator('.site-card', { hasText: 'UI Test Host' })).toBeVisible();

  const hosts = await api(page, 'GET', '/api/hosts');
  const h = hosts.data.find((x) => x.name === 'UI Test Host');
  expect(h).toBeTruthy();
  expect(h.hostnames).toContain('ui-test.example.com');
  expect(h.pending).toBe(true);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('stored XSS in host fields does not run', async ({ page }) => {
  await signIn(page);
  const payload = '<img src=x onerror="window.__xss=1">';
  const res = await api(page, 'POST', '/api/hosts', {
    name: `xss ${payload}`, hostnames: 'xss.example.com', type: 'reverse_proxy', enabled: true, port_80: true,
    dest_scheme: 'http', dest_host: '127.0.0.1', dest_port: '9001', notes: payload,
  });
  expect(res.status).toBe(201);
  await page.goto('/#/sites');
  await expect(page.locator('.site-card', { hasText: 'xss' })).toBeVisible();
  await page.goto('/#/dashboard');
  await page.goto('/#/sites');
  await page.waitForTimeout(500);
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  expect(await page.locator('.site-card img[src="x"]').count()).toBe(0);
});

test('content security policy blocks inline scripts', async ({ page }) => {
  const resp = await page.goto('/');
  const csp = resp.headers()['content-security-policy'] || '';
  expect(csp).toContain("script-src");
  expect(csp).not.toContain("'unsafe-inline' 'unsafe-eval'");
  const ran = await page.evaluate(() => {
    const s = document.createElement('script');
    s.textContent = 'window.__inline = 1';
    document.body.appendChild(s);
    return window.__inline === 1;
  });
  expect(ran).toBe(false);
});

test('viewers see no edit controls and are refused by the API', async ({ page, browser }) => {
  await signIn(page);
  const u = await api(page, 'POST', '/api/users', { username: 'ui-viewer', password: 'viewer-pass-123', role: 'viewer' });
  expect([201, 409]).toContain(u.status);

  const ctx = await browser.newContext();
  const vp = await ctx.newPage();
  await signIn(vp, 'ui-viewer', 'viewer-pass-123');
  await vp.goto('/#/sites');
  await expect(vp.locator('#main-content')).not.toBeEmpty();
  await expect(vp.locator('#btn-add-site')).toHaveCount(0);
  const r = await api(vp, 'POST', '/api/users', { username: 'evil', password: 'x'.repeat(12), role: 'admin' });
  expect(r.status).toBe(403);
  await ctx.close();
});

test('logout returns to the sign-in page and ends the session', async ({ page }) => {
  await signIn(page);
  await expect(page.locator('#btn-logout')).toHaveCount(0); // no sign-out button in the title bar
  await page.click('#btn-logout-side');
  // A confirmation comes first; cancelling keeps the session.
  await page.locator('.modal-overlay [data-act="no"]').click();
  await expect(page.locator('#app-shell')).toBeVisible();
  await page.click('#btn-logout-side');
  await page.locator('.modal-overlay [data-act="yes"]').click();
  await expect(page.locator('#login-form')).toBeVisible();
  const me = await api(page, 'GET', '/api/me');
  expect(me.status).toBe(401);
});

test('named colour themes are picked in My account and saved per user', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await signIn(page);
  const html = page.locator('html');
  await expect(page.locator('#theme-select')).toHaveCount(0); // no longer in the top bar
  await expect(html).toHaveAttribute('data-palette', 'granite'); // the default theme
  await page.click('#btn-account');
  const sel = page.locator('#acc-theme');
  await expect(sel).toBeVisible(); // the pane renders after /api/me/2fa answers
  expect(await sel.locator('option').count()).toBeGreaterThanOrEqual(17);
  await sel.selectOption('seafoam');
  await expect(html).toHaveAttribute('data-theme', 'light');
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(245, 248, 250)');
  await sel.selectOption('amoled');
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await expect(html).toHaveAttribute('data-palette', 'amoled');
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(0, 0, 0)');
  await expect.poll(async () => (await api(page, 'GET', '/api/me')).data.theme).toBe('amoled');
  // Saved on the server: a browser with nothing stored picks it up after sign-in.
  await page.evaluate(() => localStorage.removeItem('cmddy_theme'));
  await page.reload();
  await expect(html).toHaveAttribute('data-palette', 'amoled');
  await page.click('#btn-account');
  await expect(page.locator('#acc-theme')).toHaveValue('amoled');
  await page.locator('#acc-theme').selectOption('system');
  await expect(html).toHaveAttribute('data-palette', 'granite'); // System's dark half
  await page.emulateMedia({ colorScheme: 'light' });
  await expect(html).toHaveAttribute('data-palette', 'seafoam');
});

test('CMDdy Settings > Updates is the first tab and saves the update check', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/cmddy/updates');
  await expect(page.locator('#cat-tabs .tab-btn').nth(0)).toHaveAttribute('data-tab', 'updates');
  await expect(page.locator('#upd-status-card')).toBeVisible();
  // Nothing newer is known before a check, so Update now stays off.
  await expect(page.locator('#btn-upd-install')).toBeDisabled();
  await page.selectOption('#upd-mode', 'off');
  await page.selectOption('#upd-channel', 'prerelease');
  await page.fill('#upd-interval', '12');
  await page.locator('#upd-form button[type=submit]').click();
  await expect.poll(async () => (await api(page, 'GET', '/api/updates')).data.settings)
    .toEqual({ mode: 'off', channel: 'prerelease', interval_hours: 12 });
  await api(page, 'PUT', '/api/updates/settings', { mode: 'notify', channel: 'stable', interval_hours: 24 });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Build Center groups plugins by category, searches them, and keeps quick picks by Build', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/build');
  const wrap = page.locator('#supported-plugins');
  await expect(wrap.locator('tr.sp-cat').first()).toBeVisible();
  for (const c of ['access', 'threats', 'traffic', 'layer4']) await expect(wrap.locator(`tr.sp-cat[data-cat="${c}"]`)).toHaveCount(1);
  // Each category header comes before its rows.
  const cats = await wrap.locator('tbody tr').evaluateAll((trs) => trs.map((tr) => [tr.className, tr.dataset.cat]));
  const seen = new Set();
  for (const [cls, cat] of cats) {
    if (cls.includes('sp-cat')) seen.add(cat);
    else expect(seen.has(cat)).toBe(true);
  }

  await page.fill('#sp-search', 'fail2ban');
  await expect(wrap.locator('tr.sp-row:visible')).toHaveCount(1);
  await expect(wrap.locator('tr.sp-cat:visible')).toHaveCount(1);
  await expect(wrap.locator('tr.sp-cat[data-cat="threats"]')).toBeVisible();
  await page.fill('#sp-search', 'no-such-plugin-xyz');
  await expect(wrap.locator('tr.sp-row:visible')).toHaveCount(0);
  await expect(page.locator('#sp-empty')).toBeVisible();
  await page.fill('#sp-search', '');
  await expect(page.locator('#sp-empty')).toBeHidden();

  // Quick picks share the Build button's row and style; Build keeps the primary colour.
  const row = page.locator('.sp-quick');
  await expect(row.locator('#btn-build-caddy')).toHaveClass(/btn-primary/);
  for (const id of ['#sp-all-features', '#sp-all', '#sp-none']) {
    await expect(row.locator(id)).toHaveClass(/btn-secondary/);
    await expect(row.locator(id)).toHaveClass(/btn-sm/);
  }
  await expect(row.locator('#sp-none')).toHaveText('Clear selection');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Build Center locks its controls and shows progress while a build runs', async ({ page }) => {
  const errors = watchErrors(page);
  let build = { state: 'idle', output: '', steps: 6 };
  let posts = 0;
  await page.route('**/api/plugins/build', (route) => {
    if (route.request().method() === 'POST') {
      posts++;
      if (build.state === 'running') return route.fulfill({ status: 409, json: { ...build, error: 'a Caddy build is already running' } });
      build = { state: 'running', source: 'build_center', output: 'Workdir: /x\ngo: downloading a\n', step: 4, steps: 6, stage: 'Downloading Caddy and plugin modules (1 so far)', elapsed: 65 };
      return route.fulfill({ status: 202, json: build });
    }
    return route.fulfill({ json: build });
  });
  await signIn(page);
  await page.goto('/#/build');
  const lock = page.locator('#bc-lock');
  await expect(page.locator('#btn-build-caddy')).toBeEnabled();
  await expect(page.locator('#build-sticky')).toBeHidden();

  await page.click('#btn-build-caddy');
  await page.click('.modal-footer [data-act="build"]');
  const bar = page.locator('#build-sticky');
  await expect(bar.locator('.bs-stage')).toHaveText('Downloading Caddy and plugin modules (1 so far)');
  await expect(bar.locator('.bs-meta')).toContainText('Step 4 of 6');
  await expect(bar.locator('.bs-meta')).toContainText('1:05');
  await expect(lock).toHaveJSProperty('disabled', true); // toBeDisabled() ignores fieldsets
  for (const id of ['#btn-build-caddy', '#sp-all', '#sp-none', '#btn-refresh-caps', '#chk-build-cleanup']) await expect(page.locator(id)).toBeDisabled();
  expect(posts).toBe(1);

  // Coming back to the page while it still runs keeps it locked.
  await page.goto('/#/dashboard');
  await page.goto('/#/build');
  await expect(page.locator('#bc-lock')).toHaveJSProperty('disabled', true);
  await expect(page.locator('#build-sticky')).toBeVisible();

  build = { state: 'failed', source: 'build_center', error: 'Build failed: boom', output: 'boom\n', steps: 6 };
  await expect(page.locator('#bc-lock')).toHaveJSProperty('disabled', false);
  await expect(page.locator('#build-sticky')).toBeHidden();
  await expect(page.locator('#btn-build-caddy')).toHaveText('Build Caddy');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('starting a build asks whether to apply it and warns about features a less capable build disables', async ({ page }) => {
  const errors = watchErrors(page);
  const posted = [];
  let build = { state: 'idle', output: '', steps: 6 };
  await page.route('**/api/plugins/build/check', (route) => route.fulfill({ json: {
    running: true,
    missing: [{ feature: 'waf', name: 'Web application firewall (Coraza)', module: 'github.com/corazawaf/coraza-caddy/v2', used_by: ['Shop'] }],
  } }));
  await page.route('**/api/plugins/build', (route) => {
    if (route.request().method() === 'POST') {
      posted.push(route.request().postDataJSON());
      build = { state: 'done', source: 'build_center', name: 'caddy_custom_1', activated: true, auto_apply: true,
        disabled: [{ feature: 'waf', name: 'Web application firewall (Coraza)' }], output: '', steps: 6 };
      return route.fulfill({ status: 202, json: { ...build, state: 'running' } });
    }
    return route.fulfill({ json: build });
  });
  await signIn(page);
  await page.goto('/#/build');

  // Cancel starts nothing.
  await page.click('#btn-build-caddy');
  const dlg = page.locator('.modal-card', { hasText: 'Start Caddy Build' });
  await expect(dlg).toBeVisible();
  await dlg.locator('[data-act="no"]').click();
  await expect(dlg).toHaveCount(0);
  expect(posted).toEqual([]);

  // The warning names what the new build disables; applying anyway allows that.
  await page.click('#btn-build-caddy');
  await expect(dlg.locator('#ba-warn')).toContainText('disabled automatically');
  await expect(dlg.locator('#ba-warn')).toContainText('Web application firewall (Coraza)');
  await expect(dlg.locator('.info-btn')).toHaveCount(1);
  const apply = dlg.locator('[data-act="apply"]');
  await expect(apply).toHaveText('Build and Apply Anyway');
  await expect(apply).toHaveClass(/btn-warning/);
  await apply.click();
  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0]).toMatchObject({ auto_apply: true, allow_missing: true });
  await expect(page.locator('.toast').filter({ hasText: 'caddy_custom_1' })).toContainText('1 feature is now left out');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('sites: insert selected hosts before another host', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const made = [];
  for (const n of ['ord-a', 'ord-b', 'ord-c']) {
    const r = await api(page, 'POST', '/api/hosts', { name: n, hostnames: `${n}-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
    made.push(r.data.id);
  }
  await page.goto('/#/sites');
  const card = (id) => page.locator(`.site-card[data-id="${id}"]`);
  await card(made[2]).locator('.bulk-sel').check();
  await expect(card(made[2])).toHaveClass(/\bselected\b/);
  await expect(card(made[0])).not.toHaveClass(/\bselected\b/);
  // A pending host is marked by a thicker border only, not its background.
  await expect(card(made[0])).toHaveClass(/\bpending\b/);
  const bg = await card(made[0]).evaluate((el) => getComputedStyle(el).backgroundColor);
  const cardBg = await page.evaluate(() => {
    const d = document.createElement('div');
    d.style.background = 'var(--card)';
    document.body.appendChild(d);
    const c = getComputedStyle(d).backgroundColor;
    d.remove();
    return c;
  });
  expect(bg).toBe(cardBg);
  expect(await card(made[0]).evaluate((el) => getComputedStyle(el).boxShadow)).toContain('inset');
  await expect(card(made[2]).locator('.btn-insert-before')).toBeHidden();
  await expect(card(made[0]).locator('.btn-insert-before')).toBeVisible();
  await card(made[0]).locator('.btn-insert-before').click();
  await expect.poll(async () => {
    const hosts = (await api(page, 'GET', '/api/hosts')).data.map((h) => h.id).filter((id) => made.includes(id));
    return hosts.join(',');
  }).toBe([made[2], made[0], made[1]].join(','));
  for (const id of made) await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors).toEqual([]);
});

test('sites: Layer 4 hosts are listed in their own group above HTTP(S) hosts', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const web = (await api(page, 'POST', '/api/hosts', { name: 'grp-web', hostnames: `grp-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  const l4 = (await api(page, 'POST', '/api/hosts', { name: 'grp-ssh', type: 'l4', l4_matcher: 'ssh', dest_host: '10.0.0.10', dest_port: '22', port_80: false, port_443: false, custom_ports: '23456' })).data.id;
  await page.goto('/#/sites');
  const card = (id) => page.locator(`.site-card[data-id="${id}"]`);
  await expect(card(l4)).toBeVisible();
  const order = () => page.evaluate(([a, b]) => {
    const ids = [...document.querySelectorAll('#sites-list .site-card')].map((c) => Number(c.dataset.id));
    return ids.indexOf(a) < ids.indexOf(b);
  }, [l4, web]);
  expect(await order()).toBe(true);
  await expect(page.locator('.site-group-head[data-group="l4"]')).toHaveCount(1);
  await expect(page.locator('.site-group-head[data-group="http"]')).toHaveCount(1);
  // Insert before is only offered within the selection's own group.
  await card(web).locator('.bulk-sel').check();
  await expect(card(l4).locator('.btn-insert-before')).toBeHidden();
  await card(web).locator('.bulk-sel').uncheck();
  await card(l4).locator('.bulk-sel').check();
  await expect(card(web).locator('.btn-insert-before')).toBeHidden();
  // A selection spanning both groups can't be moved together: no Insert before anywhere.
  await card(web).locator('.bulk-sel').check();
  await expect(page.locator('#sites-list .btn-insert-before:visible')).toHaveCount(0);
  expect(await order()).toBe(true);
  await api(page, 'DELETE', `/api/hosts/${l4}`);
  await api(page, 'DELETE', `/api/hosts/${web}`);
  expect(errors).toEqual([]);
});

test('sites: Layer 4 hosts say they cannot start when Caddy lacks caddy-l4', async ({ page }) => {
  const errors = watchErrors(page);
  await page.route('**/api/plugins/capabilities', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), l4: false } });
  });
  await signIn(page);
  const l4 = (await api(page, 'POST', '/api/hosts', { name: 'nol4-ssh', type: 'l4', l4_matcher: 'ssh', dest_host: '10.0.0.10', dest_port: '22', port_80: false, port_443: false, custom_ports: '23457' })).data.id;
  await page.goto('/#/sites');
  await expect(page.locator(`.site-card[data-id="${l4}"] .l4-cant-start`)).toBeVisible();
  await api(page, 'DELETE', `/api/hosts/${l4}`);
  expect(errors).toEqual([]);
});

test('sidebar shows the tunnel status only while the tunnel is on', async ({ page }) => {
  let tunnel = null;
  await page.route('**/api/status', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    await route.fulfill({ response: res, json: { ...body, tunnel } });
  });
  await signIn(page);
  const box = page.locator('#sidebar-tunnel');
  await expect(box).toBeHidden();
  tunnel = { state: 'connected', uptime_sec: 3700, reconnects: 2 };
  await page.reload();
  await expect(box).toBeVisible();
  await expect(page.locator('#st-title')).toHaveText('Tunnel connected');
  await expect(page.locator('#st-sub')).toContainText('2 reconnects');
});

test('every Access Control tab links to an existing help article heading', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (const k of ['forward', 'basic', 'ip', 'security', 'ratelimit']) {
    await page.goto(`/?p=${k}#/access/${k}`);
    const help = page.locator('#acc-help');
    await expect(help).toHaveAttribute('href', /^#\/help\/docs\/access-control\.md#[\w-]+$/);
    const anchor = (await help.getAttribute('href')).split('#')[2];
    await help.click();
    await expect(page.locator('#help-doc h1')).toBeVisible();
    await expect(page.locator(`#help-doc [id="${anchor}"]`), k).toHaveCount(1);
  }
  expect(errors).toEqual([]);
});

test('every global settings tab links to an existing help article heading', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  for (const cat of ['settings', 'monitoring', 'threats', 'certs']) {
    // A full load (new query) so the tab list can't be the previous page's; a hash change
    // plus reload could reload the old URL before the hash change was committed.
    await page.goto(`/?p=${cat}#/${cat}`);
    await page.locator('#cat-tabs .tab-btn').first().waitFor();
    const keys = await page.locator('#cat-tabs .tab-btn').evaluateAll((bs) => bs.map((b) => b.dataset.tab));
    for (const k of keys) {
      await page.locator(`#cat-tabs .tab-btn[data-tab="${k}"]`).click();
      const help = page.locator('#cat-help');
      await expect(help).toBeVisible();
      const href = await help.getAttribute('href');
      expect(href).toMatch(/^#\/help\/docs\/[\w-]+\.md/);
      const anchor = href.split('#')[2];
      await help.click();
      await expect(page.locator('#help-doc h1')).toBeVisible();
      if (anchor) await expect(page.locator(`#help-doc [id="${anchor}"]`), `${cat}/${k} → ${href}`).toHaveCount(1);
      await page.goto(`/#/${cat}`);
    }
  }
  expect(errors).toEqual([]);
});

test('username badge opens the account as a dialog', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/dashboard');
  const badge = page.locator('#btn-account');
  await expect(badge).toContainText(ADMIN.user);
  await expect(page.locator('#current-user-role')).toHaveCount(0);
  await badge.click();
  const dlg = page.locator('.modal-card.account-modal');
  await expect(dlg).toBeVisible();
  await expect(dlg.locator('.account-tabs .tab-btn')).toHaveCount(3);
  await dlg.locator('.tab-btn[data-tab="tokens"]').click();
  await expect(dlg.locator('#account-pane')).not.toContainText('Loading...');
  expect(page.url()).toContain('#/dashboard');
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('sidebar brand is centred and its frame lines up with the title bar', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await signIn(page);
  const head = await page.locator('.sidebar-header').boundingBox();
  const bar = await page.locator('.topbar').boundingBox();
  expect(Math.abs((head.y + head.height) - (bar.y + bar.height))).toBeLessThanOrEqual(1);
  const logo = await page.locator('.sidebar-header .brand-logo').boundingBox();
  const title = await page.locator('.sidebar-header .brand-title').boundingBox();
  const mid = (logo.x + title.x + title.width) / 2;
  expect(Math.abs(mid - (head.x + head.width / 2))).toBeLessThanOrEqual(4);
  const ratio = title.height / logo.height;
  expect(ratio).toBeGreaterThan(0.75);
  expect(ratio).toBeLessThan(0.95);
});

test('API reference is one table grouped by section headers, with filtering', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/account/api');
  const table = page.locator('table.api-table');
  await expect(table).toHaveCount(1);
  await expect(table.locator('thead th')).toHaveText(['Method', 'Path', 'Description']);
  await expect(table.locator('tr.api-cat').first()).toBeVisible();
  // Each section header comes before its rows.
  const rows = await table.locator('tbody tr').evaluateAll((trs) => trs.map((tr) => [tr.className, tr.dataset.cat]));
  const seen = new Set();
  for (const [cls, cat] of rows) {
    if (cls.includes('api-cat')) seen.add(cat);
    else expect(seen.has(cat)).toBe(true);
  }
  await expect(table.locator('tr.api-row td.api-path', { hasText: /^\/api\/stats$/ })).toHaveCount(1);
  await page.fill('#api-filter', 'stats metrics');
  await expect(table.locator('tr.api-row:visible')).toHaveCount(1);
  await expect(table.locator('tr.api-cat:visible')).toHaveCount(1);
  await page.fill('#api-filter', 'no-such-endpoint-xyz');
  await expect(page.locator('#api-empty')).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('sites: Bulk Actions dropdown appears with a selection and deletes after confirming', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'bulk-menu', hostnames: `bulk-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  await page.goto('/#/sites');
  await expect(page.locator('#bulk-menu-btn')).toBeHidden();
  await page.locator(`.site-card[data-id="${id}"] .bulk-sel`).check();
  await expect(page.locator('#bulk-menu-btn')).toHaveText(/Bulk Actions/);
  await page.locator('#bulk-menu-btn').click();
  const menu = page.locator('#bulk-menu');
  await expect(menu).toBeVisible();
  await expect(menu.locator('[data-bulk]')).toHaveText(['Enable', 'Disable', 'Maintenance on', 'Maintenance off', 'Add tag...', 'Remove tag...',
    'Export (as one file)', 'Export (as zip)', 'Colour...', 'Delete']);
  const del = menu.locator('[data-bulk="delete"]');
  await expect(del).toHaveClass(/menu-danger/);
  await del.click();
  const dlg = page.locator('.modal-card', { hasText: 'Delete 1 host(s)' });
  await expect(dlg.locator('[data-act="yes"]')).toHaveClass(/btn-danger/);
  await dlg.locator('[data-act="no"]').click();
  expect((await api(page, 'GET', `/api/hosts/${id}`)).status).toBe(200);
  await page.locator('#bulk-menu-btn').click();
  await menu.locator('[data-bulk="delete"]').click();
  await page.locator('.modal-card [data-act="yes"]').click();
  await expect.poll(async () => (await api(page, 'GET', `/api/hosts/${id}`)).status).toBe(404);
  await expect(page.locator('#bulk-menu-btn')).toBeHidden();
  expect(errors).toEqual([]);
});

test('route editor has load balancing, upstreams, headers and its own health check', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'route-editor', hostnames: `routes-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
  await page.locator('.tab-btn[data-tab="routes"]').click();
  await page.click('#btn-add-route');
  const dlg = page.locator('#route-form');
  await expect(dlg.locator('legend', { hasText: 'Load balancer' })).toBeVisible();
  await expect(dlg.locator('legend', { hasText: 'Upstream request headers' })).toHaveCount(1); // not nested in a second section
  await expect(dlg.locator('legend', { hasText: 'Upstream request headers' })).toBeVisible();
  await expect(page.locator('#rh-mode')).toBeHidden(); // health check lives on the Monitoring tab
  await page.fill('#r-path', '/api/*');
  await dlg.locator('#r-upstreams .ep-host').first().fill('10.0.0.20');
  await dlg.locator('#r-upstreams .ep-pt').first().fill('9000');
  await page.click('#r-up-add');
  await dlg.locator('#r-upstreams .ep-host').nth(1).fill('10.0.0.21');
  await page.selectOption('#rl-lb-policy', 'round_robin');
  await page.locator('.tab-btn[data-tab="health"]').last().click();
  await expect(page.locator('#rh-target')).toBeHidden();
  await page.selectOption('#rh-mode', 'http');
  await expect(page.locator('#rh-status')).toBeVisible();
  await page.fill('#rh-target', '/api/health');
  await page.getByRole('button', { name: 'Add route', exact: true }).click();
  await page.locator('#host-form button[type=submit], .modal-footer-fixed button[type=submit]').last().click();
  await expect.poll(async () => ((await api(page, 'GET', `/api/hosts/${id}/routes`)).data || []).length).toBe(1);
  const route = (await api(page, 'GET', `/api/hosts/${id}/routes`)).data[0];
  expect(route.upstreams.map((u) => u.host)).toEqual(['10.0.0.20', '10.0.0.21']);
  expect(route.load_balance.policy).toBe('round_robin');
  expect(route.health).toMatchObject({ mode: 'http', target: '/api/health' });
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('health badges show a partial outage and a sign-in outage', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'badge-host', hostnames: `badge-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  let overall = 'partial';
  await page.route('**/api/health', (route) => route.fulfill({ json: { [id]: {
    host_id: id, mode: 'http', target: 'http://127.0.0.1:80/', state: 'up', checked_by: 'caddy', overall, auth_name: 'Authelia', auth_state: overall === 'auth_down' ? 'down' : 'up',
    routes: [{ route_id: 9, path: '/api/*', state: overall === 'partial' ? 'down' : 'up', target: 'http://10.0.0.20:9000/health' }],
  } } }));
  await page.goto('/#/sites');
  const badge = page.locator(`.site-card[data-id="${id}"] .health-badge`);
  await expect(badge).toHaveText(/Partial outage/);
  await expect(badge).toHaveAttribute('title', /\/api\/\*/);
  overall = 'auth_down';
  await page.reload();
  await expect(badge).toHaveText(/Sign-in down/);
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('health settings page groups checks by type and offers the four reload modes', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/monitoring/health');
  await expect(page.locator('#hs-mode')).toHaveValue('tcp');
  expect(await page.locator('#hs-mode option').evaluateAll((os) => os.map((o) => o.value))).toEqual(['tcp', 'http_passive', 'ping', 'off']);
  for (const legend of ['HTTP Active', 'HTTP Passive', 'TCP Connect', 'Ping']) {
    await expect(page.locator('legend', { hasText: legend }).first()).toBeVisible();
  }
  await expect(page.locator('#hs-path')).toHaveCount(0);
  expect(await page.locator('#hs-autoapply option').evaluateAll((os) => os.map((o) => o.value))).toEqual(['temp_caddyfile', 'clean_only', 'apply_all', 'disabled']);
  await expect(page.locator('#hs-autoapply')).toHaveValue('temp_caddyfile');
  await page.selectOption('#hs-autoapply', 'apply_all');
  await expect(page.locator('#hs-autoapply-help')).toHaveClass(/text-danger/);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('layer 4 UDP hosts only offer off and L4 passive', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'udp-health', type: 'l4', l4_protocol: 'udp', l4_matcher: 'any', dest_host: '127.0.0.1', dest_port: '53', port_80: false, port_443: false, custom_ports: 'udp:23458' });
  const id = r.data.id;
  expect(r.data.health.mode || '').toBe('');
  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
  await page.locator('.tab-btn[data-tab="health"]').first().click();
  const visible = await page.locator('#hh-mode option').evaluateAll((os) => os.filter((o) => !o.hidden).map((o) => o.value));
  expect(visible.sort()).toEqual(['', 'l4_passive', 'off']);
  await expect(page.locator('#hh-mode option[value=""]')).toHaveText(/Off/);
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('a row menu on Sites & Routes stays open across background refreshes', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await setRefresh(page, 2000);
  const r = await api(page, 'POST', '/api/hosts', { name: 'menu-host', hostnames: `menu-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  let polls = 0;
  await page.route('**/api/health', (route) => {
    polls += 1;
    const overall = polls % 2 ? 'up' : 'partial';
    route.fulfill({ json: { [id]: { host_id: id, mode: 'tcp', state: 'up', checked_by: 'cmddy', overall,
      routes: overall === 'partial' ? [{ route_id: 9, path: '/api/*', state: 'down' }] : [] } } });
  });
  await page.goto('/#/sites');
  const card = page.locator(`.site-card[data-id="${id}"]`);
  await card.locator('.menu-btn').click();
  const menu = page.locator(`#host-menu-${id}`);
  await expect(menu).toBeVisible();
  const start = polls;
  await expect.poll(() => polls - start, { timeout: 15000 }).toBeGreaterThanOrEqual(3);
  await expect(card.locator('.health-badge')).toBeVisible(); // updated in place
  await expect(menu).toBeVisible();
  await expect(card.locator('.menu-btn')).toHaveAttribute('aria-expanded', 'true');
  await api(page, 'DELETE', `/api/hosts/${id}`);
  await setRefresh(page, 5000);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('logs page has Audit, Caddy and Tunnel tabs; #/audit opens the audit tab', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/audit');
  await expect(page).toHaveURL(/#\/logs\/audit$/);
  const tabs = page.locator('#logs-tabs .tab-btn');
  await expect(tabs).toHaveText(['Audit Log', 'Caddy Logs', 'Tunnel Logs']);
  await expect(page.locator('#audit-body')).toBeVisible();
  await page.click('#logs-tabs .tab-btn[data-tab=tunnel]');
  await expect(page.locator('#logs-pane h3')).toHaveText('Tunnel Logs');
  await expect(page.locator('#lg-count')).not.toBeEmpty();
  await page.click('#logs-tabs .tab-btn[data-tab=caddy]');
  await expect(page.locator('#logs-pane h3')).toHaveText('Caddy Logs');
  await expect(page.locator('a.nav-link[data-route=audit]')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('title bar has no Caddy process badge', async ({ page }) => {
  await signIn(page);
  await expect(page.locator('.topbar')).toBeVisible();
  await expect(page.locator('#topbar-status, .topbar .status-pill')).toHaveCount(0);
});

test('setup guide: the SSH tunnel path sets the tunnel up without leaving the guide', async ({ page }) => {
  const errors = watchErrors(page);
  await setInstalled(page, false);
  await watchSetupComplete(page);
  let saved = null;
  await page.route('**/api/settings/tunnel', (r) => {
    if (r.request().method() !== 'PUT') return r.continue();
    saved = r.request().postDataJSON();
    return r.fulfill({ json: { settings: { ...saved, password: '••••••••' }, status: { state: 'connecting' } } });
  });
  await page.goto('/');
  await page.fill('#login-username', ADMIN.user);
  await page.fill('#login-password', ADMIN.pass);
  await page.locator('#login-form button[type=submit]').click();
  const overlay = page.locator('.modal-overlay');
  await expect(overlay.locator('.wz-title')).toHaveText('How will people reach your sites?');
  await overlay.locator('input[name="wz-reach"][value="tunnel"]').check();
  await page.click('#wz-next');
  await expect(overlay.locator('.wz-title')).toHaveText('The SSH tunnel');
  // Password sign-in is the default for a tunnel that was never set up.
  await expect(overlay.locator('#wz-tn-password')).toBeVisible();
  await expect(overlay.locator('#wz-tn-key')).toBeHidden();
  await overlay.locator('#wz-tn-host').fill('vps.example.com');
  await overlay.locator('#wz-tn-user').fill('tun');
  await overlay.locator('#wz-tn-password').fill('secret-pw');
  await page.click('#wz-next');
  await expect(overlay.locator('.wz-title')).toHaveText('Certificates');
  expect(saved).toMatchObject({ enabled: true, host: 'vps.example.com', port: 22, user: 'tun', auth: 'password', password: 'secret-pw' });
  expect(saved.forwards.map((f) => f.remote_port)).toEqual([80, 443]);
  for (const label of ['ACME Email', 'Certificate Authority']) await expect(overlay.locator('label', { hasText: label })).toBeVisible();
  expect(errors, errors.join('\n')).toEqual([]);
});

test('host and route editors have a Redirect type with a target and status code', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const stamp = Date.now();
  const id = (await api(page, 'POST', '/api/hosts', { name: `redir-${stamp}`, hostnames: `redir-${stamp}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' })).data.id;
  // The API refuses a redirect without a target or with a non-redirect code.
  expect((await api(page, 'POST', '/api/hosts', { name: `redir-bad-${stamp}`, hostnames: `rb-${stamp}.example.com`, type: 'redirect', redirect_to: '' })).status).toBe(400);
  expect((await api(page, 'POST', '/api/hosts', { name: `redir-bad-${stamp}`, hostnames: `rb-${stamp}.example.com`, type: 'redirect', redirect_to: '/x', redirect_code: 200 })).status).toBe(400);

  await page.goto('/#/sites');
  await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
  await expect(page.locator('#h-redirect-to')).toBeHidden();
  await page.selectOption('#h-type', 'redirect');
  await expect(page.locator('#h-redirect-to')).toBeVisible();
  await page.fill('#h-redirect-to', 'https://new.example.com{uri}');
  await page.selectOption('#h-redirect-code', '301');

  await page.locator('.tab-btn[data-tab="routes"]').click();
  await page.click('#btn-add-route');
  const dlg = page.locator('#route-form');
  await page.fill('#r-path', '/old/*');
  await page.selectOption('#r-type', 'redirect');
  await expect(dlg.locator('#r-redirect-to')).toBeVisible();
  await expect(dlg.locator('#r-upstreams')).toBeHidden();
  await page.fill('#r-redirect-to', '/new{uri}');
  await page.selectOption('#r-redirect-code', '308');
  await page.getByRole('button', { name: 'Add route', exact: true }).click();
  await expect(page.locator('#routes-wrap tbody tr')).toContainText('Redirect 308');
  await page.locator('.modal-footer-fixed button[type=submit]').last().click();

  await expect.poll(async () => (await api(page, 'GET', `/api/hosts/${id}`)).data.type).toBe('redirect');
  const host = (await api(page, 'GET', `/api/hosts/${id}`)).data;
  expect(host).toMatchObject({ redirect_to: 'https://new.example.com{uri}', redirect_code: 301 });
  await expect.poll(async () => ((await api(page, 'GET', `/api/hosts/${id}/routes`)).data || []).length).toBe(1);
  const route = (await api(page, 'GET', `/api/hosts/${id}/routes`)).data[0];
  expect(route).toMatchObject({ type: 'redirect', redirect_to: '/new{uri}', redirect_code: 308 });
  const preview = (await api(page, 'GET', `/api/hosts/${id}/preview`)).data.preview;
  expect(preview).toContain('redir `https://new.example.com{uri}` 301');
  expect(preview).toContain('redir `/new{uri}` 308');
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
