const { test, expect } = require('@playwright/test');
const { signIn, watchErrors, api } = require('./helpers');

// Monitoring & Alerts > Notifications: channel table, provider dialog, bulk When to Notify, history retention.

test('notification channels: table, provider dialog tabs and provider-specific fields', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const made = await api(page, 'POST', '/api/notify/channels', { name: 'UI hook', provider: 'webhook', enabled: true,
    config: { url: 'https://example.com/hook', authorization: 'Bearer s3cret' }, colour: 'info', notes: 'Team inbox',
    when: { events: ['backend_down', 'cert_expiry'], cert_days: 10, repeat_seconds: 600, ban_digest_seconds: 300, spike_errors: 20, spike_percent: 10 } });
  expect(made.status).toBe(200);
  expect(made.data.config.authorization).not.toBe('Bearer s3cret'); // masked
  const got = await api(page, 'GET', '/api/notify');
  expect(got.data.providers.length).toBeGreaterThan(25);
  expect(got.data.providers.map((p) => p.key)).toEqual(expect.arrayContaining(['raw', 'slack', 'telegram', 'email', 'msteams']));
  expect(got.data.history_days).toBeGreaterThan(0);

  await page.goto('/#/monitoring/notify');
  const pane = page.locator('#notify-pane');
  const row = pane.locator('.nc-table tbody tr', { hasText: 'UI hook' });
  await expect(row).toBeVisible();
  await expect(row.locator('.nc-dot.nc-info')).toHaveCount(1);
  await expect(row.locator('.nc-sel')).toHaveCount(1);
  // Max 2 inline buttons, the rest in the row menu.
  await expect(row.locator('.row-actions > .btn')).toHaveCount(2);
  await expect(row.locator('.menu-pop .nc-del')).toHaveCount(1);
  // The global "When to Notify" card is gone; history retention has its own card.
  await expect(pane.locator('.card-header h3', { hasText: /^When to Notify$/ })).toHaveCount(0);
  await expect(pane.locator('#nh-days')).toHaveValue(String(got.data.history_days));

  await pane.locator('#nc-add').click();
  const dlg = page.locator('.modal-overlay').last();
  expect(await dlg.locator('#nc-tabs .tab-btn').allTextContents()).toEqual(['Connection', 'When to Notify', 'Notes & Colour']);
  await dlg.locator('#nc-provider').selectOption('email');
  await expect(dlg.locator('#ncf-host')).toBeVisible();
  await expect(dlg.locator('#ncf-url')).toHaveCount(0);
  await dlg.locator('#nc-provider').selectOption('raw');
  await expect(dlg.locator('#ncf-body')).toBeVisible();
  await expect(dlg.locator('#ncf-host')).toHaveCount(0);
  // Labels in the dialog follow Proper Case.
  const bad = await dlg.evaluate((d) => [...d.querySelectorAll('.form-group > label, fieldset.fieldset > legend, .tab-btn')]
    .map((el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim())
    .filter((x) => x && window.cmddyProperCase(x) !== x));
  expect(bad).toEqual([]);
  await dlg.locator('.modal-x').click();

  // Editing shows the History tab.
  await row.locator('.nc-edit').click();
  const edit = page.locator('.modal-overlay').last();
  await expect(edit.locator('#nc-tabs .tab-btn[data-tab="hist"]')).toBeVisible();
  await expect(edit.locator('#nc-notes')).toHaveValue('Team inbox');
  await edit.locator('#nc-tabs .tab-btn[data-tab="when"]').click();
  await expect(edit.locator('.nw-ev[value="cert_expiry"]')).toBeChecked();
  await expect(edit.locator('.nw-ev[value="backend_up"]')).not.toBeChecked();
  // Events are grouped with their thresholds in titled sections.
  const groups = edit.locator('fieldset.nw-group');
  expect((await groups.locator('> legend').allTextContents()).map((t) => t.replace('\u24D8', '').trim())).toEqual(
    ['Hosts and Backends', 'Certificates', 'Bans', 'Caddy and Configuration', 'Network and SSH Tunnel', 'Server Resources', 'Delivery']);
  const group = (title) => groups.filter({ has: page.locator('> legend', { hasText: title }) });
  await expect(group('Hosts and Backends').locator('#nw-spike-n, .nw-ev[value="error_spike"]')).toHaveCount(2);
  await expect(group('Certificates').locator('#nw-certdays, .nw-ev[value="cert_expiry"]')).toHaveCount(2);
  await expect(group('Bans').locator('#nw-digest, .nw-ev[value="new_ban"]')).toHaveCount(2);
  await expect(group('Network and SSH Tunnel').locator('.nw-ev[value="tunnel"]')).toHaveCount(1);
  await expect(group('Server Resources').locator('#nw-cpu, #nw-mem, #nw-sustain, #nw-disk, .nw-ev[value="system_disk"]')).toHaveCount(5);
  await expect(group('Delivery').locator('#nw-repeat')).toHaveCount(1);
  await edit.locator('.modal-x').click();

  await api(page, 'DELETE', `/api/notify/channels/${made.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('bulk When to Notify changes only the settings that are set', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const mk = (name, days) => api(page, 'POST', '/api/notify/channels', { name, provider: 'ntfy', enabled: true, config: { url: 'https://ntfy.sh/x' },
    when: { events: ['backend_down'], cert_days: days, repeat_seconds: 900, ban_digest_seconds: 300, spike_errors: 20, spike_percent: 10 } });
  const a = (await mk('Bulk A', 5)).data;
  const b = (await mk('Bulk B', 9)).data;
  await page.goto('/#/monitoring/notify');
  const pane = page.locator('#notify-pane');
  for (const n of ['Bulk A', 'Bulk B']) await pane.locator('.nc-table tbody tr', { hasText: n }).locator('.nc-sel').check();
  await pane.locator('#nc-bulk-actions .menu-btn').click();
  await pane.locator('[data-nbulk="when"]').click();
  const dlg = page.locator('.modal-overlay').last();
  await expect(dlg.locator('#nw-ev-new_ban option')).toHaveText(['No Change', 'Enabled', 'Disabled']);
  await dlg.locator('#nw-ev-new_ban').selectOption('1');
  await dlg.locator('#nw-spike-n').fill('50');
  await dlg.locator('button[type=submit]').click();
  await expect(dlg).toBeHidden();
  const list = (await api(page, 'GET', '/api/notify')).data.channels;
  for (const [id, days] of [[a.id, 5], [b.id, 9]]) {
    const c = list.find((x) => x.id === id);
    expect(c.when.events).toEqual(['backend_down', 'new_ban']);
    expect(c.when.spike_errors).toBe(50);
    expect(c.when.cert_days).toBe(days); // left at No Change
  }
  for (const c of [a, b]) await api(page, 'DELETE', `/api/notify/channels/${c.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('notification history retention defaults to 30 days and validates', async ({ page }) => {
  await signIn(page);
  expect((await api(page, 'PUT', '/api/notify/retention', { days: 0 })).status).toBe(400);
  expect((await api(page, 'PUT', '/api/notify/retention', { days: 45 })).data.days).toBe(45);
  expect((await api(page, 'GET', '/api/notify')).data.history_days).toBe(45);
  await api(page, 'PUT', '/api/notify/retention', { days: 30 });
  const h = await api(page, 'GET', '/api/notify/history?page=1');
  expect(h.status).toBe(200);
  expect(Array.isArray(h.data.items)).toBe(true);
});

test('notification channels: system condition events and their thresholds', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const made = await api(page, 'POST', '/api/notify/channels', { name: 'Sys hook', provider: 'webhook', enabled: true,
    config: { url: 'https://example.com/hook' },
    when: { events: ['system_cpu', 'system_disk'], cert_days: 14, repeat_seconds: 900, ban_digest_seconds: 300, spike_errors: 20, spike_percent: 10,
      cpu_percent: 85, mem_percent: 0, disk_percent: 95, sustain_seconds: 600 } });
  expect(made.status).toBe(200);
  expect(made.data.when).toMatchObject({ events: ['system_cpu', 'system_disk'], cpu_percent: 85, mem_percent: 90, disk_percent: 95, sustain_seconds: 600 });
  await page.goto('/#/monitoring/notify');
  await page.locator('#notify-pane .nc-table tbody tr', { hasText: 'Sys hook' }).locator('.nc-edit').click();
  const edit = page.locator('.modal-overlay').last();
  await edit.locator('#nc-tabs .tab-btn[data-tab="when"]').click();
  await expect(edit.locator('.nw-ev[value="system_cpu"]')).toBeChecked();
  await expect(edit.locator('.nw-ev[value="system_memory"]')).not.toBeChecked();
  await expect(edit.locator('#nw-cpu')).toHaveValue('85');
  await expect(edit.locator('#nw-disk')).toHaveValue('95');
  await expect(edit.locator('#nw-sustain')).toHaveValue('10m');
  await edit.locator('.modal-x').click();
  // Bulk edit changes a threshold on the selected channels only.
  const bulk = await api(page, 'POST', '/api/notify/channels/when', { ids: [made.data.id], mem_percent: 70 });
  expect(bulk.status).toBe(200);
  expect((await api(page, 'GET', '/api/notify')).data.channels.find((c) => c.id === made.data.id).when.mem_percent).toBe(70);
  await api(page, 'DELETE', `/api/notify/channels/${made.data.id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
