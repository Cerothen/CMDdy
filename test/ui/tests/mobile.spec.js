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
  // The whole menu, footer included, is reachable by scrolling the document.
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
  await expect(page.locator('.sidebar-footer')).toBeInViewport();
  await page.locator('#sidebar-backdrop').click({ position: { x: PHONE.width - 10, y: 100 } });
  await expect(sb).not.toHaveClass(/\bopen\b/);
  expect(errors).toEqual([]);
});
