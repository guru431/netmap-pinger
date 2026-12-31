'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const { mkdtemp, rm, stat, unlink, writeFile } = require('node:fs/promises');
const http = require('node:http');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { setTimeout: sleep } = require('node:timers/promises');

const binary = process.env.NETMAP_RUST_BIN || path.resolve(__dirname, '../target/debug/netmap-pinger');
const host = 'netmap.example.invalid';
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('NETMAP_')));
const httpsProxy = {
  'X-Forwarded-Proto': 'https',
  'X-Forwarded-For': '192.0.2.2',
  'X-Forwarded-Prefix': '/forged',
  'X-Netmap-Request': '1',
  'Content-Type': 'application/json',
  Origin: `https://${host}`,
};

function throughSocket(socketPath, route, expected, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const requestHeaders = { Host: host, ...headers };
    if (body) requestHeaders['Content-Length'] = Buffer.byteLength(body);
    const rejectRequest = error => reject(new Error(`${route}: ${error.message}`, { cause: error }));
    const request = http.request({
      socketPath, path: route, method: body ? 'POST' : 'GET', agent: false,
      headers: requestHeaders, timeout: 5000,
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('error', rejectRequest);
      response.on('end', () => {
        if (response.statusCode !== expected) {
          reject(new Error(`${route} returned ${response.statusCode}, expected ${expected}`));
        } else {
          resolve({ headers: response.headers, body: Buffer.concat(chunks).toString('utf8') });
        }
      });
    });
    request.on('error', rejectRequest);
    request.on('timeout', () => request.destroy(new Error(`Timed out requesting ${route}`)));
    request.end(body);
  });
}

test('systemd listener enforces the deployment guard, origin and secure cookie scope', {
  skip: process.platform !== 'linux', timeout: 30000,
}, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'netmap-socket-'));
  const db = path.join(dir, 'fixture.sqlite');
  const guard = `${db}.deploying`;
  const socketPath = path.join(dir, 'site.sock');
  let child;
  let done;
  let verified = false;
  try {
    const htpasswd = path.join(dir, 'fixture.htpasswd');
    await writeFile(htpasswd, 'admin:$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86\n');
    execFileSync(binary, ['--db', db, '--create-admin', '--from-htpasswd', htpasswd], { env, timeout: 5000 });
    await writeFile(guard, '');
    child = spawn('systemd-socket-activate', ['--listen', socketPath,
      `--setenv=NETMAP_HOSTS=${host}`, '--setenv=NETMAP_ACCOUNTS=1', '--setenv=NETMAP_METRICS=1', '--', binary,
      '--db', db, '--fd', '3', '--root-path', '/netmap', '--no-monitor'], {
      env,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    done = once(child, 'close');
    await Promise.race([done.then(() => { throw new Error('Socket listener stopped before startup'); }), (async () => {
      for (let attempt = 0; attempt < 50; attempt++) {
        try {
          if ((await stat(socketPath)).isSocket()) return;
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
        await sleep(100);
      }
      throw new Error('Socket listener did not start');
    })()]);

    await throughSocket(socketPath, '/api/health', 503);
    await throughSocket(socketPath, '/api/state', 403);
    await throughSocket(socketPath, '/api/metrics', 403, httpsProxy);
    const login = JSON.stringify({ username: 'admin', password: 'synthetic-user' });
    await throughSocket(socketPath, '/api/login', 503, httpsProxy, login);
    await unlink(guard);
    await throughSocket(socketPath, '/api/login', 403, { ...httpsProxy, Origin: `http://${host}` }, login);
    const signedIn = await throughSocket(socketPath, '/api/login', 200, httpsProxy, login);
    const [cookie, ...attributes] = signedIn.headers['set-cookie'][0].split('; ');
    assert.match(cookie, /^__Secure-netmap_session=\S+$/);
    for (const attribute of ['Secure', 'HttpOnly', 'Path=/netmap/']) assert.ok(attributes.includes(attribute));
    const state = await throughSocket(socketPath, '/api/state', 200, { ...httpsProxy, Cookie: cookie });
    assert.equal(JSON.parse(state.body).account.admin, true);
    verified = true;
  } finally {
    try {
      if (child) {
        child.kill();
        const deadline = setTimeout(() => child.kill('SIGKILL'), 5000);
        try {
          const [code] = await done;
          if (verified) assert.equal(code, 0);
        } finally {
          clearTimeout(deadline);
        }
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
});
