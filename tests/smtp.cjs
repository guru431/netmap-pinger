'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const net = require('node:net');
const path = require('node:path');
const { createInterface } = require('node:readline');
const { test } = require('node:test');

const executable = process.platform === 'win32' ? 'netmap-pinger.exe' : 'netmap-pinger';
const binary = process.env.NETMAP_RUST_BIN || path.resolve(__dirname, '../target/debug', executable);
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('NETMAP_')));

test('SMTP worker acknowledges only the accepted prefix of a batch', { timeout: 20000 }, async () => {
  const messages = [];
  const server = net.createServer(client => {
    client.on('error', () => client.destroy());
    client.setTimeout(5000, () => client.destroy());
    client.write('220 fixture.invalid ESMTP\r\n');
    const lines = createInterface({ input: client, crlfDelay: Infinity });
    let data;
    lines.on('line', line => {
      if (data) {
        if (line === '.') {
          messages.push(data.join('\r\n'));
          data = undefined;
          if (messages.length === 2) client.write('554 fixture response omitted from the worker log\r\n');
          else client.write('250 OK\r\n');
        } else {
          data.push(line);
        }
        return;
      }
      switch (line.split(' ')[0].toUpperCase()) {
        case 'DATA':
          data = [];
          client.write('354 Ready\r\n');
          break;
        case 'QUIT':
          client.end('221 Bye\r\n');
          break;
        default:
          client.write('250 OK\r\n');
      }
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const child = spawn(binary, ['smtp-send'], { env, windowsHide: true });
    const done = once(child, 'close');
    const stdout = [];
    const stderr = [];
    child.stdout.on('data', chunk => stdout.push(chunk));
    child.stderr.on('data', chunk => stderr.push(chunk));
    child.stdin.on('error', () => {});
    const deadline = setTimeout(() => child.kill(), 10000);
    try {
      child.stdin.end(JSON.stringify({
        local: true, host: '127.0.0.1', port: server.address().port,
        sender: 'sender@example.invalid', recipient: 'recipient@example.invalid', password: 'synthetic',
        messages: [1, 2, 3].map(n => [`<${n}@netmap.invalid>`, 'Test', 'Sample']),
      }));
      const [code] = await done;
      assert.equal(code, 1);
      assert.equal(Buffer.concat(stdout).toString().trim(), '{"sent":true}');
      assert.deepEqual(JSON.parse(Buffer.concat(stderr).toString()), { code: 554, error: 'SMTPError' });
      assert.equal(messages.length, 2);
      for (const [index, raw] of messages.entries()) {
        assert.match(raw, /To: recipient@example\.invalid/);
        assert.match(raw, /MIME-Version: 1\.0/i);
        assert.ok(raw.includes(`<${index + 1}@netmap.invalid>`));
      }
    } finally {
      clearTimeout(deadline);
    }
  } finally {
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
