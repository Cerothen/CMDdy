// UI checks for the second December 2026 cleanup list.
const { test, expect } = require('@playwright/test');
const { signIn, api, watchErrors } = require('./helpers');

test('Build Center lists built binaries right under the current binary', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/build');
  const titles = await page.locator('#bc-lock > .card h3').allTextContents();
  expect(titles[0]).toBe('Current Caddy binary');
  expect(titles[1]).toBe('Built Caddy binaries');
});

test('host dialog: route changes enable Save and are only stored with the host', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const r = await api(page, 'POST', '/api/hosts', { name: 'route-draft', hostnames: `draft-${Date.now()}.example.com`, type: 'reverse_proxy', dest_host: '127.0.0.1', dest_port: '80' });
  const id = r.data.id;
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/a/*', type: 'reverse_proxy', dest_host: '10.0.0.1', dest_port: '81' });
  await api(page, 'POST', `/api/hosts/${id}/routes`, { path_matcher: '/b/*', type: 'reverse_proxy', dest_host: '10.0.0.2', dest_port: '82' });
  const routes = async () => ((await api(page, 'GET', `/api/hosts/${id}/routes`)).data || []).map((x) => x.path_matcher);
  const open = async () => {
    await page.goto('/#/sites');
    await page.locator(`.site-card[data-id="${id}"] .btn-edit-host`).click();
    await page.locator('.tab-btn[data-tab="routes"]').click();
    await expect(page.locator('#routes-wrap tbody tr')).toHaveCount((await routes()).length);
  };
  const save = page.locator('.modal-footer-fixed button[type=submit]').last();

  // Reordering only: Save lights up, nothing is stored until Save; moving back disables it again.
  await open();
  await expect(save).toBeDisabled();
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeEnabled();
  expect(await routes()).toEqual(['/a/*', '/b/*']);
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeDisabled();

  // Add, delete and disable, then cancel: nothing changes on the server.
  await page.locator('#routes-wrap tr[data-i="0"] .r-toggle').click();
  await expect(save).toBeEnabled();
  await page.click('#h-cancel');
  await expect.poll(routes).toEqual(['/a/*', '/b/*']);

  // Add a route, delete one, reorder, then save the host: all of it is stored.
  await open();
  await page.click('#btn-add-route');
  await page.fill('#r-path', '/c/*');
  await page.locator('#route-form #r-upstreams .ep-host').first().fill('10.0.0.3');
  await page.locator('#route-form #r-upstreams .ep-pt').first().fill('83');
  await page.getByRole('button', { name: 'Add route' }).click();
  await expect(page.locator('#routes-wrap tbody tr')).toHaveCount(3);
  expect(await routes()).toEqual(['/a/*', '/b/*']);
  await page.locator('#routes-wrap tr[data-i="0"] .r-del').click();
  await page.locator('[data-act="yes"]').click();
  await expect(page.locator('#routes-wrap tbody tr')).toHaveCount(2);
  await page.locator('#routes-wrap tr[data-i="1"] .r-up').click();
  await expect(save).toBeEnabled();
  await save.click();
  await expect.poll(routes).toEqual(['/c/*', '/b/*']);
  await api(page, 'DELETE', `/api/hosts/${id}`);
  expect(errors, errors.join('\n')).toEqual([]);
});
