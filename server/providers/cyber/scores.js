const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const EPSS_URL = 'https://api.first.org/data/v1/epss';
const CACHE_MS = 24 * 60 * 60 * 1000;
const MAX_CVES = 40;
const MAX_NVD_PER_CALL = 4;

function failure(code, status = 400) {
  return Object.assign(new Error(code), { code, status });
}

function cveId(value) {
  const text = String(value || '')
    .trim()
    .toUpperCase();
  return /^CVE-\d{4}-\d{4,}$/.test(text) ? text : null;
}

function metricScore(metrics) {
  const groups = [
    metrics?.cvssMetricV31,
    metrics?.cvssMetricV30,
    metrics?.cvssMetricV40,
    metrics?.cvssMetricV2,
  ];
  for (const group of groups) {
    const data = group?.[0]?.cvssData;
    const base = Number(data?.baseScore);
    if (!Number.isFinite(base)) continue;
    const severity = String(
      data.baseSeverity || group[0].baseSeverity || '',
    ).toUpperCase();
    return {
      cvss: base,
      severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(severity)
        ? severity
        : null,
    };
  }
  return null;
}

/**
 * CVSS from NVD and exploit probability from FIRST, cached for a day.
 * Without NVD_API_KEY only a few NVD calls are made per request, on the
 * public spacing. EPSS is one free call for the whole list.
 */
export function createKevScoreProvider({
  fetchImpl = fetch,
  now = () => Date.now(),
  env = process.env,
} = {}) {
  const cache = new Map();
  let nextNvdAt = 0;

  function read(id) {
    const hit = cache.get(id);
    if (!hit || now() - hit.at > CACHE_MS) return null;
    return hit;
  }

  function write(id, patch) {
    const previous = cache.get(id) || {};
    cache.set(id, { ...previous, ...patch, at: now() });
  }

  async function readJson(url, headers) {
    const response = await fetchImpl(url, { headers });
    if (response.status === 429) throw failure('rate_limited', 429);
    if (!response.ok) throw failure('upstream_unavailable', 503);
    return response.json();
  }

  async function fetchEpss(ids) {
    const missing = ids.filter((id) => read(id)?.epss == null);
    if (!missing.length) return;
    const url = `${EPSS_URL}?cve=${missing.join(',')}`;
    const payload = await readJson(url, { Accept: 'application/json' });
    const seen = new Set();
    for (const row of payload?.data || []) {
      const id = cveId(row?.cve);
      const epss = Number(row?.epss);
      if (!id || !Number.isFinite(epss)) continue;
      seen.add(id);
      write(id, { epss });
    }
    for (const id of missing) if (!seen.has(id)) write(id, { epss: null });
  }

  async function fetchNvd(id) {
    const gap = String(env.NVD_API_KEY || '').trim() ? 700 : 6_500;
    if (now() < nextNvdAt) return false;
    nextNvdAt = now() + gap;
    const headers = { Accept: 'application/json' };
    const key = String(env.NVD_API_KEY || '').trim();
    if (key) headers.apiKey = key;
    const payload = await readJson(
      `${NVD_URL}?cveId=${encodeURIComponent(id)}`,
      headers,
    );
    const metrics = payload?.vulnerabilities?.[0]?.cve?.metrics;
    const score = metricScore(metrics);
    write(id, score || { cvss: null, severity: null });
    return true;
  }

  return {
    async lookupScores(cves) {
      const ids = [];
      for (const value of Array.isArray(cves) ? cves : []) {
        const id = cveId(value);
        if (id && !ids.includes(id)) ids.push(id);
        if (ids.length >= MAX_CVES) break;
      }
      if (!ids.length) throw failure('invalid_request');
      try {
        await fetchEpss(ids);
      } catch {
        // EPSS is optional. CVSS already in the cache is still returned.
      }
      let fetched = 0;
      for (const id of ids) {
        if (fetched >= MAX_NVD_PER_CALL) break;
        if (read(id)?.cvss !== undefined) continue;
        try {
          const did = await fetchNvd(id);
          if (!did) break;
          fetched += 1;
        } catch {
          break;
        }
      }
      const scores = {};
      const pending = [];
      for (const id of ids) {
        const hit = read(id);
        if (hit && (hit.cvss !== undefined || hit.epss !== undefined)) {
          scores[id] = {
            cvss: Number.isFinite(hit.cvss) ? hit.cvss : null,
            severity: hit.severity || null,
            epss: Number.isFinite(hit.epss) ? hit.epss : null,
          };
        }
        if (hit?.cvss === undefined) pending.push(id);
      }
      return { scores, pending };
    },
  };
}
