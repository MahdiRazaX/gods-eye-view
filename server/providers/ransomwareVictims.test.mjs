import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  ransomwareEndpoints,
  ransomwareVictimsProxy,
} from './ransomwareVictims.js';

const NOW = Date.parse('2026-12-14T12:00:00Z');
const SECRET = 'super-secret-rw-key';
const LEAK = 'SECRET LEAK TEXT about the clinic';
const ONION = 'http://au7cl4uhmcu4m4ewl.onion/c/1';

function row(extra = {}) {
  return {
    victim: 'Northwind Clinic',
    group: 'LockBit',
    discovered: '2026-12-13T21:26:35.717Z',
    country: 'US',
    activity: 'Healthcare',
    description: LEAK,
    claim_url: ONION,
    url: 'https://www.ransomware.live/id/abc',
    domain: 'northwind.example',
    screenshot: 'https://images.ransomware.live/victims/abc.png',
    infostealer: { email: 'boss@example.com' },
    ...extra,
  };
}

function fakeFetch() {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url: String(url), headers: options?.headers || {} });
    const href = String(url);
    if (href.endsWith('/recent') || href.endsWith('/recentvictims'))
      return Response.json([
        row(),
        row({ country: 'Atlantis', victim: 'Nowhere' }),
      ]);
    if (href.includes('/victims/2026/12'))
      return Response.json({
        victims: [
          row(),
          row({
            victim: 'Older Co',
            discovered: '2026-11-01T00:00:00Z',
            country: 'FR',
          }),
        ],
      });
    return new Response('', { status: 404 });
  };
  return { fetchImpl, calls };
}

function handlerOf(plugin) {
  let handler;
  plugin.configureServer({
    middlewares: { use: (_path, fn) => (handler = fn) },
  });
  return handler;
}

function request(handler, { method = 'GET', url = '/' } = {}) {
  return new Promise((resolve) => {
    const res = {
      destroyed: false,
      writeHead(status, headers) {
        this.status = status;
        this.headers = headers;
      },
      end(body) {
        resolve({
          status: this.status,
          headers: this.headers,
          body: JSON.parse(body),
        });
      },
    };
    handler(
      { method, url, headers: {}, socket: { remoteAddress: '127.0.0.1' } },
      res,
    );
  });
}

test('a Pro key is sent as a header, and leak text never leaves the proxy', async () => {
  const { fetchImpl, calls } = fakeFetch();
  const cachePath = path.join(
    await mkdtemp(path.join(tmpdir(), 'gev-ransom-')),
    'cache.json',
  );
  const proxy = ransomwareVictimsProxy({
    fetchImpl,
    now: () => NOW,
    cachePath,
    readKey: () => SECRET,
  });
  const handler = handlerOf(proxy);
  const first = await request(handler);
  assert.equal(first.status, 200);
  assert.equal(first.body.claims.length, 1);
  assert.equal(first.body.claims[0].victim, 'Northwind Clinic');
  assert.equal(first.body.claims[0].country, 'US');
  assert.equal(first.body.claims[0].domain, 'northwind.example');
  assert.equal(first.body.unplaced, 1);
  assert.equal(first.body.stale, false);
  const packed = JSON.stringify(first.body);
  for (const secret of [
    LEAK,
    '.onion',
    SECRET,
    'boss@example.com',
  ])
    assert.equal(packed.includes(secret), false, secret);
  const disk = await readFile(cachePath, 'utf8');
  assert.equal(disk.includes(LEAK), false);
  assert.equal(disk.includes(SECRET), false);
  assert.ok(calls.length >= 1);
  assert.ok(
    calls.every((call) =>
      call.url.startsWith('https://api-pro.ransomware.live/'),
    ),
  );
  assert.ok(calls.every((call) => call.headers['X-API-KEY'] === SECRET));
  assert.ok(calls.every((call) => !call.url.includes(SECRET)));

  const again = await request(handler);
  assert.equal(again.body.claims.length, 1);
  assert.equal(calls.length, 2, 'a fresh cache does not call the feed again');
  await rm(path.dirname(cachePath), { recursive: true, force: true });
});

test('a failed refresh serves the saved list, then an empty state', async () => {
  let clock = NOW;
  let fail = false;
  const cachePath = path.join(
    await mkdtemp(path.join(tmpdir(), 'gev-ransom-stale-')),
    'cache.json',
  );
  const { fetchImpl } = fakeFetch();
  const proxy = ransomwareVictimsProxy({
    fetchImpl: async (url, options) => {
      if (fail) return new Response('', { status: 503 });
      return fetchImpl(url, options);
    },
    now: () => clock,
    cachePath,
    readKey: () => '',
  });
  const handler = handlerOf(proxy);
  const first = await request(handler);
  assert.equal(first.body.claims.length, 1);
  assert.ok(
    ransomwareEndpoints(clock, '').every((endpoint) =>
      endpoint.url.startsWith('https://api.ransomware.live/'),
    ),
  );

  fail = true;
  clock = NOW + 16 * 60 * 1000;
  const stale = await request(handler);
  assert.equal(stale.body.stale, true);
  assert.equal(stale.body.claims.length, 1);
  assert.equal(stale.headers['X-Data-Stale'], 'true');

  clock = NOW + 25 * 60 * 60 * 1000;
  const gone = await request(handler);
  assert.equal(gone.body.unavailable, true);
  assert.deepEqual(gone.body.claims, []);
  await rm(path.dirname(cachePath), { recursive: true, force: true });
});

test('the route only answers GET', async () => {
  const proxy = ransomwareVictimsProxy({
    fetchImpl: async () => Response.json([]),
    now: () => NOW,
    cachePath: path.join(tmpdir(), 'gev-ransom-unused.json'),
    readKey: () => '',
  });
  const handler = handlerOf(proxy);
  const denied = await request(handler, { method: 'POST' });
  assert.equal(denied.status, 405);
});
