const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Phone-sized checks. Desktop layout is covered by the other specs.
const PHONE = { width: 390, height: 640 };

test('phone: the open menu is pinned and locks the page until it closes', async ({ page }) => {
  const errors = watchErrors(page);
  await page.setViewportSize(PHONE);
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.locator('#main-content')).not.toBeEmpty();
  // Closed: the document scrolls normally (browser bars can fold away).
  await page.evaluate(() => window.scrollTo(0, 120));
  const before = await page.evaluate(() => window.scrollY);
  expect(await page.evaluate(() => document.body.classList.contains('nav-locked'))).toBe(false);
  await page.locator('#sidebar-toggle').click();
  const sb = page.locator('#sidebar');
  await expect(sb).toHaveClass(/\bopen\b/);
  const css = await sb.evaluate((el) => { const c = getComputedStyle(el); return { pos: c.position, ov: c.overflowY, osb: c.overscrollBehaviorY }; });
  expect(css.pos).toBe('fixed');
  expect(css.ov).toBe('auto');
  expect(css.osb).toBe('contain');
  expect(await page.evaluate(() => document.body.classList.contains('nav-locked'))).toBe(true);
  // Scrolling the page can't move the menu out of view; its footer is reached inside the menu.
  await page.mouse.wheel(0, 2000);
  await expect(sb).toBeInViewport();
  await page.locator('.sidebar-footer').scrollIntoViewIfNeeded();
  await expect(page.locator('.sidebar-footer')).toBeInViewport();
  await page.locator('#sidebar-backdrop').click({ position: { x: PHONE.width - 10, y: 100 } });
  await expect(sb).not.toHaveClass(/\bopen\b/);
  // Closing restores the page and its scroll position at once.
  expect(await page.evaluate(() => document.body.classList.contains('nav-locked'))).toBe(false);
  expect(await page.evaluate(() => window.scrollY)).toBe(before);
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

test('phone: stacked card headers take only the height of their text', async ({ page }) => {
  const errors = watchErrors(page);
  await page.setViewportSize(PHONE);
  await signIn(page);
  await page.goto('/#/templates');
  const head = page.locator('#main-content .card-header > div:first-child:not(:only-child)').first();
  await expect(head).toBeVisible();
  const gap = await head.evaluate((el) => {
    const r = el.getBoundingClientRect();
    const kids = [...el.children].map((c) => c.getBoundingClientRect());
    return r.bottom - Math.max(...kids.map((k) => k.bottom));
  });
  expect(gap).toBeLessThan(4);
  expect(errors).toEqual([]);
});
