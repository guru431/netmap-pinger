'use strict';

// Exercise the embedded UI against Rust without loading a real map or running probes.
const assert = require('node:assert/strict');
const {execFileSync, spawn} = require('node:child_process');
const {once} = require('node:events');
const {mkdtemp, readFile, rm, writeFile} = require('node:fs/promises');
const {tmpdir} = require('node:os');
const {createInterface} = require('node:readline');
const path = require('node:path');
const {chromium} = require(process.argv[2] || 'playwright');

const name = process.platform === 'win32' ? 'netmap-pinger.exe' : 'netmap-pinger';
const binary = process.env.NETMAP_RUST_BIN || path.resolve(__dirname, '../target/debug', name);
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('NETMAP_')));

async function accounts(page) {
  const login = async (username, password) => {
    await page.locator('#login-username').fill(username);
    await page.locator('#login-password').fill(password);
    await page.locator('#login-form [type=submit]').click();
    await page.locator('#maps-button').waitFor();
    assert.equal(await page.locator('#account-username').textContent(), username.toLowerCase());
  };
  const logout = async () => {
    await page.locator('#settings-button').click();
    await page.locator('#settings-account-tab').click();
    await page.locator('#logout-button').click();
    await page.locator('#login-dialog').waitFor();
    assert.equal(await page.evaluate(async () => (await fetch('api/state')).status), 401);
  };
  const open = async id => {
    await page.locator('#maps-button').click();
    await page.locator('#available-maps button').filter({hasText: '№ ' + id + ' ·'}).click();
    await page.waitForURL('**/?map=' + id);
    await page.locator('#maps-button').waitFor();
  };

  await login('ADMIN', 'synthetic-user');
  await page.locator('#settings-button').click();
  await page.locator('#settings-users-tab').click();
  await page.locator('#new-user-name').fill('reader');
  await page.locator('#new-user-password').fill('synthetic-reader');
  await page.locator('#create-user-form [type=submit]').click();
  await page.locator('#account-list').getByText('reader').waitFor();
  await page.locator('#settings-dialog [data-close]').first().click();
  await page.locator('#maps-button').click();
  await page.locator('#access-button').click();
  await page.locator('#grant-principal').selectOption('user:2');
  await page.locator('#grant-level').selectOption('view');
  await page.locator('#grant-form [type=submit]').click();
  await page.locator('#grant-list').getByText(/reader · Просмотр/).waitFor();
  await page.locator('#access-dialog [data-close]').click();
  await logout();

  await login('reader', 'synthetic-reader');
  assert.equal(await page.evaluate(() => state.access), 'view');
  assert.equal(await page.evaluate(async () => (await fetch('api/map?map_id=1', {
    method: 'PUT', headers: {'X-Netmap-Request': '1', 'Content-Type': 'application/json'}, body: '{',
  })).status), 403);
  await page.locator('#maps-button').click();
  await page.locator('#new-map-name').fill('Личная карта');
  await page.locator('#create-map-form [type=submit]').click();
  await page.waitForURL('**/?map=2');
  await page.locator('#empty-add').click();
  assert.ok(await page.evaluate(() => state.personal && state.probe_blocked));
  await page.locator('#node-name').fill('Личный узел');
  await page.locator('.address-input').first().fill('192.0.2.9');
  await page.locator('#node-dialog [type=submit]').click();
  await page.locator('.map-node').first().waitFor();
  await open(1);
  assert.deepEqual(await page.evaluate(() => [state.access, graph.nodes.length]), ['view', 0]);
  await open(2);
  assert.deepEqual(await page.evaluate(() => [state.access, graph.nodes[0].name]), ['edit', 'Личный узел']);
  await logout();
  await login('admin', 'synthetic-user');
  assert.equal(await page.evaluate(async () => (await fetch('api/export?map_id=2')).status), 404);
  await logout();
  console.log('Rust accounts, view-only grant, personal map, map switching and logout OK');
}

async function check(db) {
  const child = spawn(binary, ['--db', db, '--port', '0', '--no-monitor'],
    {env, stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true});
  const exit = once(child, 'exit');
  const lines = createInterface({input: child.stdout});
  const deadline = setTimeout(() => child.kill(), 45000);
  let browser;
  try {
    const [url] = await Promise.race([once(lines, 'line'), exit.then(() => {throw Error('Rust server stopped');})]);
    assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/$/);
    browser = await chromium.launch();
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(url);
    if (db !== ':memory:') {
      await accounts(page);
      assert.deepEqual(errors, []);
      return;
    }
    await page.waitForFunction(() => typeof graph !== 'undefined' && graph?.revision === 0);
    await page.locator('#empty-add').click();
    await page.locator('#node-name').fill('Лаборатория');
    await page.locator('.address-input').first().fill('ПРИМЕР.РФ.');
    await page.locator('#node-tcp-ports').fill('80, 443, 80');
    const saved = page.waitForResponse(r => r.url().endsWith('/api/map') && r.request().method() === 'PUT');
    await page.locator('#node-dialog button[type="submit"]').click();
    const response = await saved;
    assert.equal(response.status(), 200);
    const {nodes, revision} = await response.json();
    assert.equal(revision, 1);
    assert.deepEqual(nodes[0].addresses, ['xn--e1afmkfd.xn--p1ai']);
    assert.deepEqual(nodes[0].tcp_ports, [80, 443]);
    await page.reload();
    await page.locator('.map-node').first().waitFor();
    assert.equal(await page.evaluate(() => graph.nodes[0].name), 'Лаборатория');
    await page.locator('#export-button').click();
    const download = page.waitForEvent('download');
    await page.locator('#export-friendly').click();
    const data = await readFile(await (await download).path());
    assert.match(new TextDecoder('windows-1251').decode(data), /Item0=Лаборатория/);
    assert.deepEqual(errors, []);
    console.log('Rust embedded UI, node creation, IDNA, reload and Friendly Pinger download OK');
  } finally {
    lines.close();
    if (child.exitCode === null) child.kill();
    await exit;
    clearTimeout(deadline);
    await browser?.close();
  }
}

async function run() {
  await check(':memory:');
  const dir = await mkdtemp(path.join(tmpdir(), 'netmap-rust-'));
  try {
    const db = path.join(dir, 'accounts.sqlite');
    const htpasswd = path.join(dir, 'fixture.htpasswd');
    await writeFile(htpasswd, 'admin:$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86\n');
    execFileSync(binary, ['--db', db, '--create-admin', '--from-htpasswd', htpasswd],
      {env, timeout: 10000, windowsHide: true});
    await check(db);
  } finally {
    await rm(dir, {recursive: true, force: true, maxRetries: 3});
  }
}
run().catch(error => {console.error(error); process.exitCode = 1;});
