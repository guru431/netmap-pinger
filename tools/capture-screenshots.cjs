'use strict';

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { mkdir } = require('node:fs/promises');
const path = require('node:path');
const { createInterface } = require('node:readline');
const { parseArgs } = require('node:util');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..');
const wan = '203.0.113.14';

async function withGalleryServer(language, capture) {
  const executable = process.platform === 'win32' ? 'netmap-pinger.exe' : 'netmap-pinger';
  const binary = process.env.NETMAP_RUST_BIN || path.join(root, 'target', 'debug', executable);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.toUpperCase().startsWith('NETMAP_')));
  const child = spawn(binary, ['fixture', language], {
    cwd: root, env, stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true,
  });
  const done = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  let closed;
  const startup = setTimeout(() => child.kill(), 10000);
  try {
    const [line] = await Promise.race([
      once(lines, 'line'),
      done.then(() => { throw new Error('Gallery server exited before announcing a port'); }),
    ]);
    clearTimeout(startup);
    const { port } = JSON.parse(line);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid gallery server port');
    await capture(`http://127.0.0.1:${port}/`);
  } finally {
    clearTimeout(startup);
    lines.close();
    const shutdown = setTimeout(() => child.kill(), 10000);
    if (child.exitCode === null && !child.killed) child.stdin.end();
    try { closed = await done; } finally { clearTimeout(shutdown); }
  }
  if (closed[0] !== 0) throw new Error(`Gallery server exited with ${closed[1] || closed[0]}`);
}

async function capture(browser, origin, output, language, mobile) {
  const russian = language === 'ru';
  const page = await browser.newPage({
    viewport: mobile ? { width: 390, height: 844 } : { width: 1440, height: 1000 },
    hasTouch: mobile, serviceWorkers: 'block', locale: russian ? 'ru-RU' : 'en-GB',
  });
  const errors = [];
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => errors.push(String(error)));

  async function shot(name) {
    await page.mouse.move(0, 0);
    await page.evaluate(() => document.fonts.ready);
    await page.locator(`html[lang="${language}"][data-theme="dark"]`).waitFor();
    if (errors.length || await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) {
      throw new Error(`${name} has browser errors or horizontal overflow: ${errors.join(', ')}`);
    }
    const suffix = russian ? '.ru' : '';
    await page.screenshot({ path: path.join(output, `${name}${suffix}.png`), animations: 'disabled' });
    console.log(language, name);
  }

  try {
    await page.route('**/*', async route => {
      const request = route.request();
      const url = request.url();
      if (request.method() !== 'GET' || !url.startsWith(origin)) {
        errors.push(url);
        return route.abort();
      }
      const response = await route.fetch({ maxRedirects: 0 });
      if (response.status() !== 200 && url !== `${origin}watch/navigation.json`) {
        errors.push(`${response.status()} ${url}`);
      }
      await route.fulfill({ response });
    });
    await page.addInitScript(locale => {
      localStorage.setItem('netmap-language', locale);
      localStorage.setItem('netmap-theme', 'dark');
      localStorage.setItem('netmap-map-view', 'diagram');
    }, language);
    await page.goto(origin);
    await page.locator('#node-layer [data-id="north"]').waitFor();
    const north = page.locator('#node-list [data-id="north"]');
    if (mobile) {
      const sites = page.locator('#diagram-site');
      await sites.selectOption({ label: russian ? 'Дата-центр' : 'Harbour DC' });
      await shot('diagram-mobile');
      await sites.selectOption({ label: russian ? 'Офис' : 'Office' });
      await page.locator('#toggle-list').tap();
      await north.tap();
      await shot('node-mobile');
      return;
    }

    await north.click();
    await shot('diagram');
    await page.locator('#close-details').click();
    await page.locator('#view-classic').click();
    await shot('map');
    await page.locator('#settings-button').click();
    await page.locator('#settings-appearance-tab').click();
    await shot('appearance');
    await page.keyboard.press('Escape');
    await north.click();
    await page.locator('#collapse-list').click();
    await page.locator('#edit-node').click();
    await shot('editor');
    await page.keyboard.press('Escape');
    await page.locator('.address-history').first().click();
    await page.locator('#history-timeline rect').first().waitFor();
    await shot('history');
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: `${russian ? 'График ' : 'Chart for '}${wan}` }).click();
    await page.locator('.statistics-plot').first().waitFor();
    await shot('statistics');
    await page.locator('#statistics-target').selectOption('');
    const choices = page.locator('.statistics-select input');
    await choices.nth(2).waitFor();
    for (const choice of await choices.all()) await choice.check();
    await page.locator('#statistics-compare').click();
    await page.locator('#statistics-comparison canvas').waitFor();
    await shot('comparison');
  } finally {
    await page.close();
  }
}

async function main() {
  const { values } = parseArgs({ options: {
    channel: { type: 'string' },
    output: { type: 'string', default: path.join(root, 'docs', 'screenshots') },
    help: { type: 'boolean', short: 'h' },
  } });
  if (values.help) {
    console.log('Usage: node tools/capture-screenshots.cjs [--channel msedge|chrome] [--output directory]');
    return;
  }
  await mkdir(values.output, { recursive: true });
  const browser = await chromium.launch({ channel: values.channel });
  try {
    for (const language of ['en', 'ru']) {
      await withGalleryServer(language, async origin => {
        await capture(browser, origin, values.output, language, false);
        await capture(browser, origin, values.output, language, true);
      });
    }
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
