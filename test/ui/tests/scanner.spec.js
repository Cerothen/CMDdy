// fail2ban scanner detection: settings card and API validation.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('fail2ban tab has Banning, Failed Requests and Scanner Detection cards with titled sections in Proper Case', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/threats/fail2ban');
  const card = page.locator('#gs-scan-card');
  for (const [id, title, sections] of [
    ['gs-threat-card', 'Banning', [/^Enforcement/, /^Repeat Offenders/, /^Exceptions and Extra Bans/]],
    ['gs-fail-card', 'Failed Requests', [/^What Counts as a Failure/, /^When to Ban/]],
    ['gs-scan-card', 'Scanner Detection', [/^When to Ban/, /^Known Scanners/, /^Probe Requests/, /^Sweeps/]],
  ]) {
    await expect(page.locator(`#${id} h3`)).toContainText(title);
    await expect(page.locator(`#${id} fieldset.fieldset > legend`)).toHaveText(sections);
  }
  await expect(card.locator('#ts-scan-group option')).toHaveCount(26); // Off, /8 to /32
  await expect(card.locator('#ts-scan-group')).toHaveValue('24');
  await expect(card.locator('#ts-scan-agents')).toHaveValue(/ModatScanner/);
  await expect(card.locator('#ts-scan-paths')).toHaveValue(/\.env/);
  for (const id of ['ts-scan-probes', 'ts-scan-404', 'ts-scan-unknown']) {
    await expect(card.locator(`#${id}`)).toHaveAttribute('min', '0');
    await expect(card.locator(`#${id}`)).toHaveAttribute('max', '10000');
    await expect(card.locator(`#${id}`)).toHaveAttribute('step', '1');
  }
  const bad = await page.evaluate(() => {
    const own = (el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim();
    return [...document.querySelectorAll(':is(#gs-threat-card, #gs-fail-card, #gs-scan-card) :is(h3, legend, .form-group > label:not(.toggle-label))')]
      .map(own).filter((x) => x && window.cmddyProperCase(x) !== x);
  });
  expect(bad, bad.join('\n')).toEqual([]);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('scanner settings save, and a scanner with every check off is refused', async ({ page }) => {
  await signIn(page);
  const cur = (await api(page, 'GET', '/api/threat/settings')).data;
  expect(cur.scanner.enabled).toBe(true);
  expect(cur.scanner.probe_hits).toBeGreaterThan(0);
  expect(cur.scanner).toMatchObject({ missing_php: true, spare_active: false, ban_agents: true, group_prefix: 24 });
  expect(cur.scanner.agents).toContain('ModatScanner');
  const off = { ...cur.scanner, probe_hits: 0, not_found: 0, unknown_hosts: 0, ban_agents: false };
  expect((await api(page, 'PUT', '/api/threat/settings', { scanner: off })).status).toBe(400);
  const r = await api(page, 'PUT', '/api/threat/settings', { scanner: { ...cur.scanner, not_found: 12, probe_paths: '*/.env*\n\n*/.git/*' } });
  expect(r.status).toBe(200);
  expect(r.data.settings.scanner.not_found).toBe(12);
  // Grouping is off or /8 to /32, and an agent entry that matches normal browsers is refused.
  for (const bad of [{ group_prefix: 7 }, { group_prefix: 33 }, { agents: 'zgrab\nmozilla' }]) {
    expect((await api(page, 'PUT', '/api/threat/settings', { scanner: { ...cur.scanner, ...bad } })).status).toBe(400);
  }
  expect((await api(page, 'PUT', '/api/threat/settings', { scanner: { ...cur.scanner, group_prefix: 0 } })).status).toBe(200);
  expect(r.data.settings.scanner.probe_paths).toBe('*/.env*\n*/.git/*');
  await api(page, 'PUT', '/api/threat/settings', { scanner: cur.scanner });
});

test('the new scanner options save from the page', async ({ page }) => {
  await signIn(page);
  const cur = (await api(page, 'GET', '/api/threat/settings')).data;
  await page.goto('/#/threats/fail2ban');
  await page.locator('#ts-scan-group').selectOption('0');
  await page.locator('#ts-scan-spare').check();
  await page.locator('#ts-scan-php').uncheck();
  await page.locator('#ts-scan-agents').fill('ModatScanner\nMyScanner, v2');
  const saved = page.waitForResponse((r) => r.url().endsWith('/api/threat/settings') && r.request().method() === 'PUT');
  await page.locator('#settings-form button[type="submit"]').first().click();
  expect((await saved).status()).toBe(200);
  const sc = (await api(page, 'GET', '/api/threat/settings')).data.scanner;
  expect(sc).toMatchObject({ group_prefix: 0, spare_active: true, missing_php: false, ban_agents: true, agents: 'ModatScanner\nMyScanner, v2' });
  await api(page, 'PUT', '/api/threat/settings', { scanner: cur.scanner });
});
