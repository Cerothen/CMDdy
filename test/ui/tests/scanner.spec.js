// fail2ban scanner detection: settings card and API validation.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('fail2ban tab has a Scanner Detection card with titled sections in Proper Case', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await page.goto('/#/threats/fail2ban');
  const card = page.locator('#gs-scan-card');
  await expect(card.locator('h3')).toContainText('Scanner Detection');
  await expect(card.locator('fieldset.fieldset > legend')).toHaveText([/^Detection/, /^Probe Paths/, /^Path Sweeps/, /^Hostname and Port Sweeps/]);
  await expect(card.locator('#ts-scan-paths')).toHaveValue(/\.env/);
  for (const id of ['ts-scan-probes', 'ts-scan-404', 'ts-scan-unknown']) {
    await expect(card.locator(`#${id}`)).toHaveAttribute('min', '0');
    await expect(card.locator(`#${id}`)).toHaveAttribute('max', '10000');
    await expect(card.locator(`#${id}`)).toHaveAttribute('step', '1');
  }
  const bad = await page.evaluate(() => {
    const own = (el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join(' ').replace(/\s+/g, ' ').trim();
    return [...document.querySelectorAll('#gs-scan-card h3, #gs-scan-card legend, #gs-scan-card .form-group > label:not(.toggle-label)')]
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
