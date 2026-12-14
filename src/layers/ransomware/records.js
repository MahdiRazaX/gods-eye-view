import { COUNTRY_CENTRES } from '../../data/homeCountries.js';

/** How far back each window reaches. The row defaults to the last 72 hours. */
export const RANSOM_WINDOWS = Object.freeze({
  '24h': 24 * 60 * 60 * 1000,
  '72h': 72 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
});

export const DEFAULT_RANSOM_WINDOW = '72h';

/** Claims older than this are dropped before they leave the proxy. */
export const RANSOM_KEEP_MS = 8 * 24 * 60 * 60 * 1000;

/**
 * UTC year/month pairs the keep-window can touch, oldest first.
 * @param {number} now
 * @param {number} [keepMs]
 * @returns {{year: number, month: string}[]}
 */
export function ransomMonths(now, keepMs = RANSOM_KEEP_MS) {
  const start = new Date(now - keepMs);
  const end = new Date(now);
  const cursor = new Date(
    Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), 1),
  );
  const last = Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), 1);
  const months = [];
  while (cursor.getTime() <= last && months.length < 3) {
    months.push({
      year: cursor.getUTCFullYear(),
      month: String(cursor.getUTCMonth() + 1).padStart(2, '0'),
    });
    cursor.setUTCMonth(cursor.getUTCMonth() + 1);
  }
  return months;
}

/** Names the feed uses that are not ISO 3166 alpha-2. */
const COUNTRY_ALIASES = Object.freeze({
  UK: 'GB',
  EL: 'GR',
});

const URL_TEXT = /https?:\/\/\S+|\S*\.onion\S*/gi;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * A share-link sector: `all`, or a short slug of the sector name.
 * @param {unknown} value
 * @returns {string|null}
 */
export function normalizeRansomSector(value) {
  const text = String(value ?? '')
    .trim()
    .toLowerCase();
  if (text === '' || text === 'all') return 'all';
  return /^[a-z0-9](?:[a-z0-9-]{0,31})$/.test(text) ? text : null;
}

/** The sector's share-link slug. `all` stays `all`. */
export function ransomSectorSlug(sector) {
  if (sector === 'all') return 'all';
  const slug = String(sector || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return slug || 'unknown';
}

/**
 * Visible words only: no web address, onion address, or bare email.
 * @param {unknown} value
 * @param {number} max
 * @returns {string}
 */
export function cleanRansomLabel(value, max) {
  const text = String(value ?? '')
    .replace(URL_TEXT, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!text || EMAIL.test(text)) return '';
  return text.slice(0, max);
}

/** ISO alpha-2 we can place, or ''. */
export function normalizeRansomCountry(value) {
  const raw = String(value ?? '')
    .trim()
    .toUpperCase();
  if (!/^[A-Z]{2}$/.test(raw)) return '';
  const code = COUNTRY_ALIASES[raw] || raw;
  return COUNTRY_CENTRES[code] ? code : '';
}

/** [lat, lon] of a country centre, or null. */
export function ransomCountryCentre(code) {
  const pair = COUNTRY_CENTRES[code];
  return pair ? { lat: pair[0], lon: pair[1] } : null;
}

function hashId(text) {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

/**
 * One upstream victim row as the fields the globe is allowed to keep.
 * Descriptions, leak pages, onion addresses, downloads and contact details
 * are never copied. Returns null when the row has no post time or country.
 * @param {object} raw
 * @returns {object|null}
 */
export function parseRansomVictim(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const postedAt = Date.parse(raw.discovered || raw.attackdate || '');
  if (!Number.isFinite(postedAt)) return null;
  const country = normalizeRansomCountry(raw.country);
  if (!country) return null;
  const victim = cleanRansomLabel(raw.victim, 120);
  const group = cleanRansomLabel(raw.group, 40) || 'Unknown group';
  const sector = cleanRansomLabel(raw.activity, 40) || 'Unknown';
  return {
    id: hashId(`${postedAt}\u001f${country}\u001f${group}\u001f${victim}`),
    postedAt,
    country,
    sector,
    group,
    victim,
    domain: publishedDomain(raw.domain || raw.website),
  };
}

/**
 * A public website hostname the feed published. Onion addresses, leak pages
 * and the directory's own pages are dropped. Nothing is guessed from the name.
 * @param {unknown} value
 * @returns {string}
 */
export function publishedDomain(value) {
  const text = String(value ?? '').trim();
  if (!text || EMAIL.test(text)) return '';
  let host = text;
  try {
    host = new URL(text.includes('://') ? text : `https://${text}`).hostname;
  } catch {
    return '';
  }
  host = host.replace(/^www\./, '').toLowerCase();
  if (
    !host ||
    host.endsWith('.onion') ||
    host === 'ransomware.live' ||
    host.endsWith('.ransomware.live') ||
    !/^[a-z0-9.-]+\.[a-z]{2,24}$/.test(host)
  )
    return '';
  return host.slice(0, 80);
}

/**
 * A point near the country centre, different for each claim. The feed does
 * not publish a city, so this is still only the country.
 * @param {string} country
 * @param {string} id
 */
export function claimPoint(country, id) {
  const centre = ransomCountryCentre(country);
  if (!centre) return null;
  let hash = 2166136261;
  const text = String(id || '');
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const n = hash >>> 0;
  const angle = ((n % 360) * Math.PI) / 180;
  const radius = 0.28 + ((n >>> 9) % 70) / 100;
  const lat = Math.max(
    -85,
    Math.min(85, centre.lat + Math.cos(angle) * radius * 0.6),
  );
  let lon = centre.lon + Math.sin(angle) * radius;
  if (lon > 180) lon -= 360;
  if (lon < -180) lon += 360;
  return { lat, lon, countryLevel: true };
}

function victimRows(payload) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.claims)) return payload.claims;
  if (Array.isArray(payload?.victims)) return payload.victims;
  return null;
}

/**
 * Parse a feed body (an array, `{claims}`, or `{victims}`).
 * Null when the body is not a list. `unplaced` counts rows that had a post
 * time but no country this globe can put a dot on. Leak text is not kept.
 * @param {unknown} payload
 * @returns {{claims: object[], unplaced: number}|null}
 */
export function parseRansomVictims(payload) {
  const rows = victimRows(payload);
  if (!rows) return null;
  const claims = [];
  const seen = new Set();
  let unplaced = Number.isFinite(payload?.unplaced) ? payload.unplaced : 0;
  for (const row of rows) {
    const already =
      row &&
      typeof row.postedAt === 'number' &&
      typeof row.id === 'string' &&
      typeof row.country === 'string';
    const postedAt = already
      ? row.postedAt
      : Date.parse(row?.discovered || row?.attackdate || '');
    const claim = already
      ? parseRansomVictim({
          discovered: new Date(row.postedAt).toISOString(),
          country: row.country,
          activity: row.sector,
          group: row.group,
          victim: row.victim,
          domain: row.domain,
        })
      : parseRansomVictim(row);
    if (!claim) {
      if (!already && Number.isFinite(postedAt)) unplaced += 1;
      continue;
    }
    if (seen.has(claim.id)) continue;
    seen.add(claim.id);
    claims.push(claim);
  }
  claims.sort((a, b) => b.postedAt - a.postedAt || a.id.localeCompare(b.id));
  return { claims, unplaced };
}

/**
 * Keep claims posted inside `keepMs` of `now`.
 * @param {object[]} claims
 * @param {number} now
 * @param {number} [keepMs]
 */
export function claimsWithin(claims, now, keepMs = RANSOM_KEEP_MS) {
  const oldest = now - keepMs;
  return claims.filter(
    (claim) =>
      claim.postedAt <= now + 24 * 60 * 60 * 1000 && claim.postedAt >= oldest,
  );
}

/**
 * Claims in the selected window and sector, plus the sector counts (before
 * the sector filter) and how many were dropped for lack of a country.
 * Country filtering for the side list is separate: dots use every country.
 * @param {object[]} claims
 * @param {{windowId?: string, sector?: string, now?: number}} [options]
 */
export function summarizeRansomClaims(claims, { windowId, sector, now } = {}) {
  const windowMs =
    RANSOM_WINDOWS[windowId] || RANSOM_WINDOWS[DEFAULT_RANSOM_WINDOW];
  const at = Number.isFinite(now) ? now : Date.now();
  const chosen = normalizeRansomSector(sector) || 'all';
  const oldest = at - windowMs;
  const inWindow = [];
  for (const claim of claims) {
    if (claim.postedAt < oldest || claim.postedAt > at + 60 * 60 * 1000)
      continue;
    inWindow.push(claim);
  }
  const sectors = new Map();
  for (const claim of inWindow) {
    const slug = ransomSectorSlug(claim.sector);
    const row = sectors.get(slug) || { slug, label: claim.sector, count: 0 };
    row.count += 1;
    sectors.set(slug, row);
  }
  const shown =
    chosen === 'all'
      ? inWindow
      : inWindow.filter((claim) => ransomSectorSlug(claim.sector) === chosen);
  const byCountry = new Map();
  for (const claim of shown) {
    const row = byCountry.get(claim.country) || {
      country: claim.country,
      count: 0,
      ...ransomCountryCentre(claim.country),
    };
    row.count += 1;
    byCountry.set(claim.country, row);
  }
  return {
    window: RANSOM_WINDOWS[windowId] ? windowId : DEFAULT_RANSOM_WINDOW,
    sector: chosen,
    claims: shown,
    countries: [...byCountry.values()].sort(
      (a, b) => b.count - a.count || a.country.localeCompare(b.country),
    ),
    sectors: [...sectors.values()].sort(
      (a, b) => b.count - a.count || a.label.localeCompare(b.label),
    ),
  };
}

/** Marker diameter in CSS pixels. One claim stays small; many grow, then stop. */
export function ransomMarkerPixelSize(count) {
  const n = Number.isFinite(count) && count > 0 ? count : 1;
  return Math.round(14 + Math.min(26, Math.log2(n) * 7));
}
