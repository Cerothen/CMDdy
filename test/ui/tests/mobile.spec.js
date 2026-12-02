const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Phone-sized checks. Desktop layout is covered by the other specs.
const PHONE = { width: 390, height: 640 };

test('phone: the open menu scrolls with the page so browser bars can fold away', async ({ page }) => {
  const errors = watchErrors(page);
  await page.setViewportSize(PHONE);
  await signIn(page);
  await page.locator('#sidebar-toggle').click();
  const sb = page.locator('#sidebar');
  await expect(sb).toHaveClass(/\bopen\b/);
  const css = await sb.evaluate((el) => { const c = getComputedStyle(el); return { pos: c.position, ov: c.overflowY }; });
  expect(css.pos).toBe('absolute');
  expect(css.ov).toBe('visible');
  // The whole menu, footer included, is reachable by scrolling the document
  // (the page itself may be taller than the menu, so scroll to the footer, not the end).
  const y = await page.locator('.sidebar-footer').evaluate((el) => {
    window.scrollTo(0, el.getBoundingClientRect().bottom + window.scrollY - window.innerHeight);
    return window.scrollY;
  });
  expect(y).toBeGreaterThan(0);
  await expect(page.locator('.sidebar-footer')).toBeInViewport();
  await page.locator('#sidebar-backdrop').click({ position: { x: PHONE.width - 10, y: 100 } });
  await expect(sb).not.toHaveClass(/\bopen\b/);
  expect(errors).toEqual([]);
});

test('phone: main pages do not scroll sideways', async ({ page }) => {
  const errors = watchErrors(page);
  await page.setViewportSize(PHONE);
  await signIn(page);
  for (const r of ['dashboard', 'sites', 'access', 'threats', 'certs', 'logs', 'requests', 'settings']) {
    await page.goto(`/#/${r}`);
    await expect(page.locator('#main-content')).not.toBeEmpty();
    await page.waitForTimeout(400);
    const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(over, `#/${r} is ${over}px too wide`).toBeLessThanOrEqual(1);
  }
  expect(errors, errors.join('\n')).toEqual([]);
});

test('phone: host editor upstream rows fit the screen', async ({ page }) => {
  await page.setViewportSize(PHONE);
  await signIn(page);
  await page.goto('/#/sites');
  await page.click('#btn-add-site');
  if (await page.locator('#h-upstreams .ep-host').count() === 0) await page.click('#h-up-add');
  const row = page.locator('#h-upstreams tr').filter({ has: page.locator('.ep-host') }).first();
  const box = await row.boundingBox();
  expect(box.x + box.width).toBeLessThanOrEqual(PHONE.width);
  await expect(row.locator('.ep-del')).toBeInViewport();
});

test('phone: tab bars scroll away with the page instead of covering content', async ({ page }) => {
  await page.setViewportSize(PHONE);
  await signIn(page);
  for (const r of ['settings/caddy', 'certs', 'access']) {
    await page.goto(`/#/${r}`);
    const tabs = page.locator('.settings-tabs').first();
    await expect(tabs).toBeVisible();
    expect(await tabs.evaluate((el) => getComputedStyle(el).position)).toBe('static');
  }
});
