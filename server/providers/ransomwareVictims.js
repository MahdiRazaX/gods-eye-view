import https from 'node:https';
import path from 'node:path';
import { promises as fsp } from 'node:fs';
import { Readable } from 'node:stream';

import {
  claimsWithin,
  parseRansomVictims,
  ransomMonths,
} from '../../src/layers/ransomware/records.js';
import { readResponseJsonCapped, writeJsonAtomic } from './common/http.js';
import { clientKey, makeRateLimiter } from './common/rate-limit.js';

const V2 = 'https://api.ransomware.live/v2';
const PRO = 'https://api-pro.ransomware.live';
/** Fresh enough to answer without calling the feed again. */
const REFRESH_MS = 15 * 60 * 1000;
/** Never call the same upstream more often than its free-tier limit. */
const MIN_GAP_MS = 60 * 1000;
/** Last good claims keep being served this long, marked stale. */
const STALE_MAX_MS = 24 * 60 * 60 * 1000;
const MAX_BYTES = 8 * 1024 * 1024;
const USER_AGENT =
  "God's Eye View ransomware victims (personal use; https://www.ransomware.live/)";

/**
 * GET over IPv4. The public API does not answer on IPv6.
 * @param {string} url
 * @param {{headers?: object, signal?: AbortSignal}} [options]
 */
export function fetchRansomwareIpv4(url, { headers, signal } = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: 'GET',
        family: 4,
        autoSelectFamily: false,
        headers,
        signal,
      },
      (response) => {
        try {
          const status = response.statusCode || 500;
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(response.headers)) {
            if (Array.isArray(value))
              value.forEach((item) => responseHeaders.append(name, item));
            else if (value !== undefined)
              responseHeaders.set(name, String(value));
          }
          resolve(
            new Response(Readable.toWeb(response), {
              status,
              headers: responseHeaders,
            }),
          );
        } catch (error) {
          response.destroy();
          reject(error);
        }
      },
    );
    request.on('error', reject);
    request.end();
  });
}

/** The optional Pro key, read when a refresh runs. Never logged. */
export function ransomwareApiKey(env = process.env) {
  return String(env.RANSOMWARE_LIVE_API_KEY || '').trim();
}

/**
 * Feeds that cover the keep window. A Pro key uses the Pro host and falls
 * back to the free host for that same list. The key travels only as a header.
 * @param {number} now
 * @param {string} key
 */
export function ransomwareEndpoints(now, key) {
  const months = ransomMonths(now).map((month) => ({
    year: month.year,
    month: month.month,
  }));
  if (key) {
    return [
      {
        url: `${PRO}/victims/recent`,
        fallback: `${V2}/recentvictims`,
        pro: true,
      },
      ...months.map((month) => ({
        url: `${PRO}/victims/${month.year}/${month.month}`,
        fallback: `${V2}/victims/${month.year}/${month.month}`,
        pro: true,
      })),
    ];
  }
  return [
    { url: `${V2}/recentvictims`, pro: false },
    ...months.map((month) => ({
      url: `${V2}/victims/${month.year}/${month.month}`,
      pro: false,
    })),
  ];
}

function dedupe(claims) {
  const seen = new Set();
  const out = [];
  for (const claim of claims) {
    if (seen.has(claim.id)) continue;
    seen.add(claim.id);
    out.push(claim);
  }
  return out;
}

/**
 * Cached ransomware.live victim claims for dev and preview.
 * Upstream is about one request a minute on the free tier, so this serves
 * the last good list and only refreshes every 15 minutes.
 */
export function ransomwareVictimsProxy({
  fetchImpl = fetchRansomwareIpv4,
  now = () => Date.now(),
  cachePath = path.join(process.cwd(), '.gev-cache', 'ransomware-victims.json'),
  readKey = () => ransomwareApiKey(),
} = {}) {
  /** @type {?{at: number, claims: object[], unplaced: number, partial: boolean}} */
  let mem = null;
  let diskChecked = false;
  let attemptedAt = 0;
  /** @type {?Promise<object>} */
  let inflight = null;
  const allow = makeRateLimiter({ windowMs: 60_000, max: 30, globalMax: 600 });

  async function readDisk() {
    if (diskChecked) return;
    diskChecked = true;
    try {
      const parsed = JSON.parse(await fsp.readFile(cachePath, 'utf8'));
      const feed = parseRansomVictims(parsed);
      if (!feed || !Number.isFinite(parsed?.at)) return;
      if (now() - parsed.at > STALE_MAX_MS) return;
      mem = {
        at: parsed.at,
        claims: feed.claims,
        unplaced: feed.unplaced,
        partial: parsed.partial === true,
      };
    } catch {
      /* no cache yet */
    }
  }

  async function fetchJson(url, pro) {
    const headers = {
      Accept: 'application/json',
      'User-Agent': USER_AGENT,
    };
    const key = pro ? readKey() : '';
    if (key) headers['X-API-KEY'] = key;
    const signal = AbortSignal.timeout(30_000);
    const response = await fetchImpl(url, { headers, signal });
    if (!response.ok) {
      await response.body?.cancel?.();
      const error = new Error('upstream_unavailable');
      error.status = response.status;
      throw error;
    }
    return readResponseJsonCapped(response, MAX_BYTES, signal);
  }

  async function loadEndpoint(endpoint) {
    try {
      return await fetchJson(endpoint.url, endpoint.pro);
    } catch (error) {
      if (!endpoint.fallback) throw error;
      return fetchJson(endpoint.fallback, false);
    }
  }

  async function refresh() {
    const at = now();
    const endpoints = ransomwareEndpoints(at, readKey());
    const batches = [];
    let failed = 0;
    for (const endpoint of endpoints) {
      try {
        const payload = await loadEndpoint(endpoint);
        const feed = parseRansomVictims(payload);
        if (!feed) throw new Error('invalid_feed');
        batches.push(feed);
      } catch {
        failed += 1;
      }
    }
    if (!batches.length) throw new Error('ransomware_unavailable');
    const next = {
      at,
      claims: claimsWithin(
        dedupe(batches.flatMap((batch) => batch.claims)),
        at,
      ),
      unplaced: batches.reduce((sum, batch) => sum + batch.unplaced, 0),
      partial: failed > 0,
    };
    mem = next;
    try {
      await fsp.mkdir(path.dirname(cachePath), { recursive: true });
      await writeJsonAtomic(cachePath, next);
    } catch (error) {
      console.warn('[ransomware-victims] cache write failed');
    }
    return next;
  }

  function answer(value, { stale = false, unavailable = false } = {}) {
    return {
      fetchedAt: value?.at ?? null,
      stale,
      partial: value?.partial === true,
      unavailable,
      unplaced: value?.unplaced || 0,
      claims: value?.claims || [],
    };
  }

  async function acquire() {
    await readDisk();
    const at = now();
    if (mem && at - mem.at < REFRESH_MS) return answer(mem);
    if (inflight) return inflight;
    if (at - attemptedAt < MIN_GAP_MS) {
      if (mem && at - mem.at <= STALE_MAX_MS)
        return answer(mem, { stale: true });
      return answer(null, { unavailable: true });
    }
    attemptedAt = at;
    inflight = refresh()
      .then((value) => answer(value))
      .catch(() => {
        if (mem && now() - mem.at <= STALE_MAX_MS)
          return answer(mem, { stale: true });
        return answer(null, { unavailable: true });
      })
      .finally(() => {
        inflight = null;
      });
    return inflight;
  }

  async function handler(req, res) {
    const json = (status, value) => {
      if (res.destroyed) return;
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...(status === 405 ? { Allow: 'GET' } : {}),
        ...(status === 429 ? { 'Retry-After': '60' } : {}),
        ...(value?.stale ? { 'X-Data-Stale': 'true' } : {}),
      });
      res.end(JSON.stringify(value));
    };
    if (req.method !== 'GET') return json(405, { error: 'method_not_allowed' });
    const route = (req.url || '/').split('?')[0];
    if (route !== '/' && route !== '')
      return json(404, { error: 'unknown_route' });
    if (!allow(clientKey(req))) return json(429, { error: 'rate_limited' });
    try {
      json(200, await acquire());
    } catch {
      json(200, answer(null, { unavailable: true }));
    }
  }

  return {
    name: 'ransomware-victims',
    configureServer({ middlewares }) {
      middlewares.use('/api/ransomware-victims', handler);
    },
    configurePreviewServer({ middlewares }) {
      middlewares.use('/api/ransomware-victims', handler);
    },
    // Tests read a refresh without standing up a server.
    api: { acquire, endpoints: (at) => ransomwareEndpoints(at, readKey()) },
  };
}
