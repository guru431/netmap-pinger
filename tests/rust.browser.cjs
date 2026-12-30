'use strict';

// Exercise the embedded UI against Rust without loading a real map or running probes.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {readFile} = require('node:fs/promises');
const {createInterface} = require('node:readline');
const path = require('node:path');
const {chromium} = require(process.argv[2] || 'playwright');

async function check() {
  const name = process.platform === 'win32' ? 'netmap-pinger.exe' : 'netmap-pinger';
  const binary = process.env.NETMAP_RUST_BIN || path.resolve(__dirname, '../target/debug', name);
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('NETMAP_')));
  const child = spawn(binary, ['--db', ':memory:', '--port', '0', '--no-monitor'],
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
check().catch(error => {console.error(error); process.exitCode = 1;});
