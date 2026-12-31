const { test, expect } = require('@playwright/test');
const { signIn, watchErrors } = require('./helpers');

// Proxy Settings > Tunnels: tunnel types, the WireGuard interface, agents and the Ports to Forward table.

const settings = {
  enabled: false, host: 'vps.example.com', port: 22, user: 'tun', auth: 'key', key_file: '/data/tunnel/id_tunnel', client: 'builtin', wg_port: 51820,
  forwards: [
    { protocol: 'tcp', remote_bind: '0.0.0.0', remote_port: 443, local_port: 443, dest_host: '', note: 'HTTPS', agents: [] },
    { protocol: 'udp', remote_bind: '0.0.0.0', remote_port: 443, local_port: 443, dest_host: '', note: 'HTTP/3', agents: [7] },
  ],
};
const wg = {
  interface: { public_key: 'cHVibGljLWtleS1vZi1jbWRkeS1pbnRlcmZhY2UxMjM0NQ==', subnet: '172.27.232.0/24', address: '172.27.232.1', created_at: new Date().toISOString() },
  agents: [{ id: 7, name: 'VPS', host: 'vps.example.com', os_arch: 'linux-amd64', udp_port: 8443, tunnel_ip: '172.27.232.2', enabled: true, public_key: 'agentkey', server_key: 'other', has_build: true, out_of_sync: true }],
  os_arch: ['linux-amd64', 'linux-arm64', 'windows-amd64'], default_udp_port: 8443, version: 'test',
};

async function mock(page, saved) {
  await page.route('**/api/settings/tunnel', (r) => {
    if (r.request().method() === 'PUT') { saved.body = r.request().postDataJSON(); }
    return r.fulfill({ json: { settings, status: { state: 'off' }, key_dir: '/data/tunnel', admin_port: 2019, clients: { openssh: true, plink: false } } });
  });
  await page.route('**/api/settings/tunnel/wg', (r) => r.fulfill({ json: wg }));
}

test('Tunnels: tab name, tunnel types and the fields each type shows', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  await page.goto('/#/settings/tunnel');
  await expect(page.locator('#cat-tabs .tab-btn[data-tab="tunnel"]')).toContainText('Tunnels');
  await expect(page.locator('#tn-card h3')).toHaveText('Tunnels');
  const type = page.locator('#tn-client');
  await expect(type.locator('option')).toHaveCount(5);
  await expect(type.locator('option[value="plink"]')).toBeDisabled();
  await expect(type.locator('option[value="openssh"]')).toBeEnabled();
  // Native SSH: a UDP forward is marked as not supported.
  await expect(page.locator('.tn-fwd').nth(1)).toHaveClass(/row-error/);
  await expect(page.locator('legend', { hasText: 'WireGuard Interface' })).toBeHidden();
  // CMDdy Agent: no SSH login fields, the interface and the agents appear.
  await expect(type.locator('option[value="wg_agent"]')).toContainText('CMDdy Agent');
  await type.selectOption('wg_agent');
  await expect(page.locator('#tn-host')).toBeHidden();
  await expect(page.locator('legend', { hasText: 'WireGuard Interface' })).toBeVisible();
  await expect(page.locator('.tn-fwd').nth(1)).not.toHaveClass(/row-error/);
  await expect(page.locator('#tn-agents tr[data-id="7"]')).toContainText('Out of sync');
  await expect(page.locator('.tn-fwds th', { hasText: 'Agents' })).toBeVisible();
  // SSH controlled: the WireGuard port shows.
  await type.selectOption('wg_ssh');
  await expect(page.locator('#tn-wg-port')).toBeVisible();
  await expect(page.locator('#tn-host')).toBeVisible();
  // Section titles follow Proper Case.
  const bad = await page.locator('#tn-card legend:visible').evaluateAll((ls) => ls.map((l) => l.textContent.trim()).filter((x) => window.cmddyProperCase(x) !== x));
  expect(bad).toEqual([]);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: ports are added in a dialog and saved with the settings', async ({ page }) => {
  const errors = watchErrors(page);
  const saved = {};
  await signIn(page);
  await mock(page, saved);
  await page.goto('/#/settings/tunnel');
  await page.click('#tn-add');
  const dlg = page.locator('.modal-card', { hasText: 'Add Port to Forward' });
  // Native SSH carries TCP only.
  await expect(dlg.locator('#tf-proto')).toBeDisabled();
  await dlg.locator('#tf-rport').fill('8080');
  // A searchable select: the native element keeps the value.
  await dlg.locator('#tf-dest').evaluate((el) => { el.value = 'custom'; el.dispatchEvent(new Event('change', { bubbles: true })); });
  await dlg.locator('#tf-dhost').fill('192.168.1.20');
  await dlg.locator('#tf-dport').fill('80');
  await dlg.locator('button[type="submit"]').click();
  await expect(dlg).toHaveCount(0);
  await expect(page.locator('.tn-fwd')).toHaveCount(3);
  await expect(page.locator('.tn-fwd').nth(2)).toContainText('192.168.1.20:80');
  await page.click('#tn-save');
  await expect.poll(() => saved.body && saved.body.forwards.length).toBe(3);
  expect(saved.body.forwards[2]).toMatchObject({ protocol: 'tcp', remote_port: 8080, dest_host: '192.168.1.20', local_port: 80 });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: the switch keeps port changes that are not saved yet', async ({ page }) => {
  const errors = watchErrors(page);
  const saved = {};
  await signIn(page);
  await mock(page, saved);
  await page.route('**/api/settings/tunnel/enabled', (r) => r.fulfill({ json: {} }));
  await page.goto('/#/settings/tunnel');
  await page.locator('.tn-fwd-edit').first().click();
  await page.locator('#tf-rport').fill('8443');
  await page.locator('.modal-card', { hasText: 'Edit Port to Forward' }).locator('button[type="submit"]').click();
  await expect(page.locator('.tn-fwd').first()).toContainText('0.0.0.0:8443');
  // Turning the tunnel on saves the changed ports with it.
  await page.locator('#tn-enabled').evaluate((el) => el.click());
  await expect.poll(() => saved.body && saved.body.enabled).toBe(true);
  expect(saved.body.forwards[0].remote_port).toBe(8443);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: regenerating the interface needs the word REGENERATE and warns about agents', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  let posted = null;
  await page.route('**/api/settings/tunnel/wg/regenerate', (r) => { posted = r.request().postDataJSON(); r.fulfill({ json: wg }); });
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  await page.click('#tn-wg-regen');
  const dlg = page.locator('.modal-card', { hasText: 'Regenerate WireGuard Interface' });
  await expect(dlg).toContainText('invalidates all 1 agent');
  await expect(dlg.locator('button[type="submit"]')).toBeDisabled(); // nothing changed yet
  await dlg.locator('#wg-regen-confirm').fill('regen');
  await dlg.locator('button[type="submit"]').click();
  expect(posted).toBeNull();
  await dlg.locator('#wg-regen-confirm').fill('REGENERATE');
  await dlg.locator('button[type="submit"]').click();
  await expect.poll(() => posted && posted.confirm).toBe('REGENERATE');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: a shared agent offers its config and the generic program', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  const shared = { id: 8, name: 'Shared VPS', kind: 'shared', catch_all: true, host: 'vps.example.com', os_arch: '', udp_port: 51820, tunnel_ip: '172.27.232.3', enabled: true, public_key: 'k', server_key: '', has_build: false, out_of_sync: false };
  let posted = null;
  let built = null;
  await page.route('**/api/settings/tunnel/agents', (r) => { posted = r.request().postDataJSON(); return r.fulfill({ json: { ...wg, agents: [...wg.agents, shared] } }); });
  await page.route('**/api/settings/tunnel/agents/8/config', (r) => r.fulfill({ json: { version: 1 }, headers: { 'Content-Disposition': 'attachment; filename="tunnel.json"' } }));
  await page.route('**/api/settings/tunnel/shared-agent/*/build', (r) => { built = r.request().url(); return r.fulfill({ json: { running: false, log: '', error: '', step: 1, label: '' } }); });
  await page.route('**/api/settings/tunnel/shared-agent/*/download', (r) => r.fulfill({ body: 'agent', contentType: 'application/octet-stream', headers: { 'Content-Disposition': 'attachment; filename="cmddy-port-agent"' } }));
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  await page.click('#tn-agent-add');
  const add = page.locator('.modal-card', { hasText: 'Add Agent' });
  await expect(add.locator('.ag-shared')).toBeHidden();
  await add.locator('#ag-kind').selectOption('shared');
  await expect(add.locator('.ag-dedicated')).toBeHidden();
  await add.locator('#ag-host').fill('vps.example.com');
  await add.locator('#ag-port').fill('51820');
  await add.locator('#ag-catchall').check();
  await add.locator('#ag-save').click();
  await expect.poll(() => posted && posted.kind).toBe('shared');
  expect(posted).toMatchObject({ kind: 'shared', os_arch: '', host: 'vps.example.com', udp_port: 51820, catch_all: true });
  // The new agent opens with its downloads and the commands to run.
  const dlg = page.locator('.modal-card', { hasText: 'Agent: Shared VPS' });
  await expect(dlg).toContainText('--install --import tunnel.json');
  let dl = page.waitForEvent('download');
  await dlg.locator('#ag-config').click();
  expect((await dl).suggestedFilename()).toBe('tunnel.json');
  await dlg.locator('#ag-shared-dl').click();
  const prog = page.locator('.modal-card', { hasText: 'Download Shared Agent' });
  dl = page.waitForEvent('download');
  await prog.locator('#sa-go').click();
  expect((await dl).suggestedFilename()).toBe('cmddy-port-agent');
  expect(built).toContain('/shared-agent/linux-amd64/');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: agent refreshes keep unsaved tunnel settings', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  let list = wg.agents;
  let loads = 0;
  const added = { ...wg.agents[0], id: 9, name: 'New VPS', tunnel_ip: '172.27.232.3', has_build: false, out_of_sync: false, building: true };
  await page.route('**/api/settings/tunnel/wg', (r) => { loads++; return r.fulfill({ json: { ...wg, agents: list } }); });
  await page.route('**/api/settings/tunnel/agents', (r) => { list = [...wg.agents, added]; return r.fulfill({ json: { ...wg, agents: list } }); });
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  await page.locator('#tn-ka').fill('42');
  await page.click('#tn-agent-add');
  const add = page.locator('.modal-card', { hasText: 'Add Agent' });
  await add.locator('#ag-host').fill('vps.example.com');
  await add.locator('#ag-save').click();
  const row = page.locator('#tn-agents tr[data-id="9"]');
  await expect(row).toContainText('Building');
  await expect(page.locator('#tn-client')).toHaveValue('wg_agent');
  // The build finishes: only the table changes.
  const before = loads;
  list = [...wg.agents, { ...added, building: false, has_build: true, enabled: false }];
  await expect(row).toContainText('Disabled', { timeout: 10000 });
  expect(loads).toBeGreaterThan(before);
  await expect(page.locator('#tn-client')).toHaveValue('wg_agent');
  await expect(page.locator('#tn-ka')).toHaveValue('42');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: an agent can be connected with a WebSocket', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  let posted = null;
  await page.route('**/api/settings/tunnel/agents', (r) => { posted = r.request().postDataJSON(); return r.fulfill({ json: wg }); });
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  await page.click('#tn-agent-add');
  const add = page.locator('.modal-card', { hasText: 'Add Agent' });
  const type = add.locator('#ag-transport');
  await expect(type.locator('option')).toHaveText(['WireGuard [TCP/UDP]', 'WebSocket [TCP]']);
  await expect(add.locator('#ag-path')).toBeHidden();
  await expect(add.locator('#ag-port')).toHaveValue('8443');
  await type.selectOption('websocket');
  await expect(add.locator('#ag-port')).toHaveValue('443');
  await type.selectOption('wireguard');
  await expect(add.locator('#ag-port')).toHaveValue('8443');
  // A port that was entered stays.
  await add.locator('#ag-port').fill('9443');
  await type.selectOption('websocket');
  await expect(add.locator('#ag-port')).toHaveValue('9443');
  const bad = await add.locator('label:visible').evaluateAll((ls) => ls.map((l) => l.childNodes[0].textContent.trim()).filter((x) => x && window.cmddyProperCase(x) !== x));
  expect(bad).toEqual([]);
  await add.locator('#ag-host').fill('vps.example.com');
  await add.locator('#ag-path').fill('no slash');
  await add.locator('#ag-save').click();
  expect(posted).toBeNull();
  await add.locator('#ag-path').fill('/tunnel');
  await add.locator('#ag-save').click();
  await expect.poll(() => posted && posted.transport).toBe('websocket');
  expect(posted).toMatchObject({ transport: 'websocket', ws_path: '/tunnel', udp_port: 9443, kind: 'dedicated', os_arch: 'linux-amd64' });
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: Manage shows where each port leads and what is wrong with it', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  const base = { host: 'vps.example.com', os_arch: 'linux-amd64', udp_port: 443, tunnel_ip: '172.27.232.4', enabled: true, public_key: 'k', server_key: '', has_build: true, out_of_sync: false, built_at: new Date().toISOString() };
  const agents = [
    { ...base, id: 7, name: 'Socket', transport: 'websocket', status: { state: 'error', error: 'port forward failed', endpoint: 'wss://vps.example.com:443/', forwards: [{ id: 0, ok: false, error: 'bind: address already in use' }, { id: 1, ok: true, skipped: true }] } },
    { ...base, id: 8, name: 'Guard', transport: 'wireguard', status: { state: 'connected', forwards: [{ id: 0, ok: true, conflicts: ['a.test'] }] } },
  ];
  await page.route('**/api/settings/tunnel/wg', (r) => r.fulfill({ json: { ...wg, agents } }));
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  await expect(page.locator('#tn-agents tr[data-id="7"]')).toContainText('WebSocket');
  // The UDP port only goes to the WebSocket agent, which can't carry it.
  await expect(page.locator('.tn-fwd').nth(1)).toHaveClass(/row-error/);
  await expect(page.locator('#tn-agents tr[data-id="7"] .tn-ag-edit')).toHaveText('Manage');
  await page.locator('#tn-agents tr[data-id="7"] .tn-ag-edit').click();
  let dlg = page.locator('.modal-card', { hasText: 'Agent: Socket' });
  await expect(dlg.locator('[data-fwd="0"]')).toContainText('Failed TCP REMOTE 0.0.0.0:443 > ');
  await expect(dlg.locator('[data-fwd="0"] .form-error')).toHaveText('bind: address already in use');
  await expect(dlg.locator('[data-fwd="1"]')).toContainText('Not opened');
  await expect(dlg).toContainText('wss://vps.example.com:443/');
  await expect(dlg).not.toContainText('Tunnel IP');
  await page.keyboard.press('Escape');
  await expect(dlg).toHaveCount(0);
  await page.locator('#tn-agents tr[data-id="8"] .tn-ag-edit').click();
  dlg = page.locator('.modal-card', { hasText: 'Agent: Guard' });
  await expect(dlg.locator('[data-fwd="0"]')).toContainText('Open');
  await expect(dlg.locator('[data-fwd="0"] .form-error')).toHaveText('Another CMDdy already serves a.test');
  await expect(dlg.locator('[data-fwd="1"]')).toHaveCount(0);
  expect(errors, errors.join('\n')).toEqual([]);
});

test('Tunnels: Reconnect asks for one agent and its status updates by itself', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  const base = { ...wg.agents[0], out_of_sync: false };
  const off = { ...base, id: 8, name: 'Off', enabled: false };
  let status = { state: 'error', error: 'no answer through the tunnel', forwards: [] };
  const list = () => ({ ...wg, agents: [{ ...base, status }, off] });
  let asked = 0;
  await page.route('**/api/settings/tunnel/wg', (r) => r.fulfill({ json: list() }));
  await page.route('**/api/settings/tunnel/agents/7/reconnect', (r) => {
    asked++;
    status = { state: 'connecting', forwards: [] };
    return r.fulfill({ json: list() });
  });
  await page.goto('/#/settings/tunnel');
  await page.locator('#tn-client').selectOption('wg_agent');
  const row = page.locator('#tn-agents tr[data-id="7"]');
  await expect(row).toContainText('Error');
  await expect(page.locator('#tn-agents tr[data-id="8"] .tn-ag-reconnect')).toBeDisabled();
  await row.locator('.tn-ag-reconnect').click();
  await expect(row).toContainText('Connecting');
  expect(asked).toBe(1);
  // The open popup and the table follow the agent without a reload.
  await row.locator('.tn-ag-edit').click();
  const dlg = page.locator('.modal-card', { hasText: 'Agent: VPS' });
  await expect(dlg.locator('#ag-status')).toContainText('Connecting');
  await dlg.locator('#ag-name').fill('Unsaved');
  status = { state: 'connected', forwards: [{ id: 0, ok: true }] };
  await expect(dlg.locator('#ag-status')).toContainText('Connected', { timeout: 4000 });
  await expect(dlg.locator('[data-fwd="0"]')).toContainText('Open');
  await expect(dlg.locator('#ag-name')).toHaveValue('Unsaved');
  await expect(row).toContainText('Connected');
  // Some ports failed: yellow, with the reason.
  status = { state: 'partial', error: 'port forward failed: tcp 0.0.0.0:443: in use', forwards: [{ id: 0, ok: false, error: 'in use' }, { id: 1, ok: true }] };
  await expect(row.locator('.badge-warning')).toHaveText('Partial', { timeout: 4000 });
  await expect(dlg.locator('#ag-status .badge-warning')).toHaveText('Partial');
  await expect(dlg.locator('#ag-status')).toContainText('in use');
  expect(errors, errors.join('\n')).toEqual([]);
});

test("Tunnels: the status shows ports the server's firewall blocks and the command to allow them", async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await mock(page, {});
  const status = {
    state: 'error', last_error: 'no WireGuard handshake with 192.0.2.1:51820', hint: "The server's firewall blocks UDP port 51820. Run on the server: `sudo ufw allow 51820/udp`",
    firewall: { state: 'blocked', items: [{ port: 51820, proto: 'udp', wireguard: true, rule: 'iptables: -P INPUT DROP' }], fixes: ['`sudo ufw allow 51820/udp`'], note: '' },
  };
  await page.route('**/api/settings/tunnel', (r) => r.fulfill({ json: { settings: { ...settings, enabled: true, client: 'wg_ssh' }, status, key_dir: '/data/tunnel', admin_port: 2019, clients: {} } }));
  await page.route('**/api/settings/tunnel/status', (r) => r.fulfill({ json: status }));
  await page.goto('/#/settings/tunnel');
  await page.click('#tn-stats-btn');
  const box = page.locator('.modal-card .tn-firewall');
  await expect(box).toContainText('51820/udp (WireGuard)');
  await expect(box.locator('.tn-fixes code')).toHaveText('sudo ufw allow 51820/udp');
  expect(errors, errors.join('\n')).toEqual([]);
});
