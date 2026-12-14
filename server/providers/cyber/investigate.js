import { isIP } from 'node:net';
import path from 'node:path';
import { promises as fsp } from 'node:fs';
import { readResponseTextCapped } from '../common/http.js';
import { ransomCountryCentre } from '../../../src/layers/ransomware/records.js';

const TTL_MS = 10 * 60_000;
const MAX_CACHE = 40;
const MAX_PER_MINUTE = 20;
const TIMEOUT_MS = 8_000;
const BODY_LIMIT = 256 * 1024;
const USER_AGENT = "God's Eye View investigate";

const DOMAIN =
  /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i;

function failure(code, status = 400) {
  return Object.assign(new Error(code), { code, status });
}

function clean(value, max = 160) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const text = String(value).trim();
  return text && text.length <= max && !/[\u0000-\u001f<>]/.test(text)
    ? text
    : '';
}

function publicAddress(ip) {
  if (isIP(ip) === 6)
    return (
      !ip.startsWith('::1') &&
      !ip.startsWith('fc') &&
      !ip.startsWith('fd') &&
      !ip.startsWith('fe80')
    );
  if (isIP(ip) !== 4) return false;
  const [a, b] = ip.split('.').map(Number);
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    a >= 224
  );
}

/** What kind of thing a person typed, including a bare CVE number. */
export function classifyInvestigate(raw) {
  const text = String(raw ?? '')
    .trim()
    .replace(/\s+/g, ' ');
  const compact = text.replace(/\s+/g, '');
  if (!compact || compact.length > 200) return null;
  if (/^cve-\d{4}-\d{4,}$/i.test(compact))
    return { kind: 'cve', value: compact.toUpperCase() };
  if (/^\d{4}-\d{4,}$/.test(compact))
    return { kind: 'cve', value: `CVE-${compact}` };
  if (/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(compact))
    return { kind: 'hash', value: compact.toLowerCase() };
  if (isIP(compact)) return { kind: 'ip', value: compact };
  if (DOMAIN.test(compact))
    return { kind: 'domain', value: compact.toLowerCase() };
  if (text.length >= 2 && text.length <= 80 && !/[\u0000-\u001f<>]/.test(text))
    return { kind: 'organisation', value: text };
  return null;
}

function section(id, title, extra) {
  return {
    id,
    title,
    verdict: '',
    href: '',
    hrefLabel: 'Source',
    unavailable: '',
    pivots: [],
    ...extra,
  };
}

function unavailable(id, title, note, href = '', hrefLabel = 'Source') {
  return section(id, title, { unavailable: note, href, hrefLabel });
}

function friendlyFailure(error, missingNote) {
  const code = error?.code || '';
  if (code === 'missing_credentials') return missingNote;
  if (code === 'rate_limited')
    return 'That source asked us to slow down. Try again in a few minutes.';
  if (code === 'not_found') return 'That source has no record for this.';
  return 'That source did not answer.';
}

async function readJson(
  fetchImpl,
  url,
  { signal, headers, redirects = 'follow' } = {},
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  const abort = () => controller.abort(signal?.reason);
  signal?.addEventListener?.('abort', abort, { once: true });
  try {
    const response = await fetchImpl(url, {
      signal: controller.signal,
      redirect: redirects,
      headers: {
        Accept: 'application/json',
        'User-Agent': USER_AGENT,
        ...headers,
      },
    });
    if (!response.ok) {
      await response.body?.cancel?.();
      throw failure(
        response.status === 429 ? 'rate_limited' : 'upstream_unavailable',
        response.status,
      );
    }
    const text = await readResponseTextCapped(
      response,
      BODY_LIMIT,
      controller.signal,
    );
    return JSON.parse(text);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener?.('abort', abort);
  }
}

function rdapSection(query, payload) {
  const name =
    clean(payload?.name, 120) ||
    clean(payload?.handle, 80) ||
    'an unnamed registration';
  const country = clean(payload?.country, 8);
  const start = clean(payload?.startAddress, 80);
  const end = clean(payload?.endAddress, 80);
  const range = start && end ? ` The block runs from ${start} to ${end}.` : '';
  const href =
    query.kind === 'domain'
      ? `https://rdap.org/domain/${encodeURIComponent(query.value)}`
      : `https://rdap.org/ip/${encodeURIComponent(query.value)}`;
  const pivots = [];
  if (name && name !== 'an unnamed registration' && query.kind === 'ip')
    pivots.push({ kind: 'organisation', value: name, label: name });
  return section('registration', 'Registration', {
    verdict: country
      ? `Registered to ${name} (${country}).${range}`
      : `Registered to ${name}.${range}`,
    href,
    hrefLabel: 'RDAP record',
    pivots,
  });
}

function dnsSection(query, packets) {
  const pivots = [];
  const bits = [];
  for (const packet of packets) {
    for (const row of packet?.Answer || []) {
      const data = clean(row?.data, 253);
      if (!data) continue;
      if (row.type === 1 || row.type === 28) {
        bits.push(data);
        if (isIP(data)) pivots.push({ kind: 'ip', value: data, label: data });
      } else if (row.type === 15) {
        const host = data.split(/\s+/).pop();
        if (host) {
          bits.push(`mail ${host}`);
          const name = host.replace(/\.$/, '');
          if (DOMAIN.test(name))
            pivots.push({ kind: 'domain', value: name, label: name });
        }
      } else if (row.type === 2 || row.type === 12) {
        const name = data.replace(/\.$/, '');
        bits.push(name);
        if (DOMAIN.test(name))
          pivots.push({ kind: 'domain', value: name, label: name });
      }
    }
  }
  const unique = [];
  for (const pivot of pivots) {
    if (!unique.some((item) => item.value === pivot.value)) unique.push(pivot);
  }
  const shown = bits.slice(0, 6);
  return section('dns', 'DNS', {
    verdict: shown.length
      ? `Public DNS lists ${shown.join(', ')}.`
      : query.kind === 'ip'
        ? 'No public reverse name was published for this address.'
        : 'Public DNS returned no address for this name.',
    href: 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/',
    hrefLabel: 'Cloudflare DNS',
    pivots: unique.slice(0, 8),
  });
}

function certificateSection(domain, rows) {
  const names = new Set();
  for (const row of Array.isArray(rows) ? rows : []) {
    for (const part of String(row?.name_value || '').split(/\n+/)) {
      const name = part.trim().replace(/^\*\./, '').toLowerCase();
      if (DOMAIN.test(name) && name !== domain) names.add(name);
      if (names.size >= 8) break;
    }
    if (names.size >= 8) break;
  }
  const list = [...names];
  return section('certificates', 'Certificates', {
    verdict: list.length
      ? `Certificates also name ${list.slice(0, 4).join(', ')}.`
      : 'No related certificate names were published.',
    href: `https://crt.sh/?q=${encodeURIComponent(domain)}`,
    hrefLabel: 'crt.sh',
    pivots: list.map((name) => ({ kind: 'domain', value: name, label: name })),
  });
}

function placeFromIpwho(payload) {
  const latitude = Number(payload?.latitude);
  const longitude = Number(payload?.longitude);
  if (
    payload?.success !== true ||
    !Number.isFinite(latitude) ||
    latitude < -90 ||
    latitude > 90 ||
    !Number.isFinite(longitude) ||
    longitude < -180 ||
    longitude > 180
  )
    return null;
  const asn = payload?.connection?.asn;
  const org = clean(payload?.connection?.org, 120);
  return {
    latitude,
    longitude,
    label: [clean(payload.city, 80), clean(payload.country, 80)]
      .filter(Boolean)
      .join(', '),
    approximate: true,
    precision: 'ip-network',
    note: 'Approximate network location from a published IP lookup, not a device or a person.',
    asn: asn ? `AS${String(asn).replace(/^AS/i, '')}` : '',
    org,
    country: clean(payload.country, 80),
  };
}

/**
 * One investigation across free public sources. A source that is down or
 * missing a key becomes a note on its own row. The rest of the card still
 * shows.
 */
export function createInvestigateProvider({
  fetchImpl = fetch,
  now = () => Date.now(),
  enrichment = null,
  otx = null,
  scores = null,
  findKev = () => null,
  readClaims = null,
  cachePath = path.join(process.cwd(), '.gev-cache', 'ransomware-victims.json'),
} = {}) {
  const cache = new Map();
  let windowStart = 0;
  let windowCount = 0;

  function remember(key, value) {
    cache.set(key, { at: now(), value });
    while (cache.size > MAX_CACHE) cache.delete(cache.keys().next().value);
  }

  async function claims() {
    if (readClaims) return readClaims();
    try {
      const parsed = JSON.parse(await fsp.readFile(cachePath, 'utf8'));
      return Array.isArray(parsed?.claims) ? parsed.claims : [];
    } catch {
      return [];
    }
  }

  async function safe(title, id, href, hrefLabel, run) {
    try {
      return await run();
    } catch (error) {
      return unavailable(
        id,
        title,
        friendlyFailure(error, 'That source did not answer.'),
        href,
        hrefLabel,
      );
    }
  }

  async function registration(query, signal) {
    if (query.kind !== 'ip' && query.kind !== 'domain') return null;
    if (query.kind === 'ip' && !publicAddress(query.value))
      return unavailable(
        'registration',
        'Registration',
        'Private or reserved addresses are not in the public registration record.',
        'https://rdap.org/',
        'RDAP',
      );
    const url =
      query.kind === 'domain'
        ? `https://rdap.org/domain/${encodeURIComponent(query.value)}`
        : `https://rdap.org/ip/${encodeURIComponent(query.value)}`;
    return safe('Registration', 'registration', url, 'RDAP record', async () =>
      rdapSection(query, await readJson(fetchImpl, url, { signal })),
    );
  }

  async function dns(query, signal) {
    if (query.kind !== 'ip' && query.kind !== 'domain') return null;
    const name =
      query.kind === 'ip' && isIP(query.value) === 4
        ? `${query.value.split('.').reverse().join('.')}.in-addr.arpa`
        : query.value;
    const types = query.kind === 'ip' ? ['PTR'] : ['A', 'AAAA', 'MX', 'NS'];
    return safe(
      'DNS',
      'dns',
      'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/',
      'Cloudflare DNS',
      async () => {
        const packets = [];
        for (const type of types) {
          const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
          packets.push(
            await readJson(fetchImpl, url, {
              signal,
              headers: { Accept: 'application/dns-json' },
              redirects: 'error',
            }),
          );
        }
        return dnsSection(query, packets);
      },
    );
  }

  async function certificates(query, signal) {
    if (query.kind !== 'domain') return null;
    const href = `https://crt.sh/?q=${encodeURIComponent(query.value)}`;
    return safe('Certificates', 'certificates', href, 'crt.sh', async () => {
      const rows = await readJson(fetchImpl, `${href}&output=json`, {
        signal,
        redirects: 'error',
      });
      return certificateSection(query.value, rows);
    });
  }

  async function network(query, signal) {
    if (query.kind !== 'ip' || !publicAddress(query.value)) return null;
    const href = `https://ipwho.is/${encodeURIComponent(query.value)}`;
    return safe(
      'Network',
      'network',
      'https://ipwhois.io/',
      'ipwho.is',
      async () => {
        const payload = await readJson(fetchImpl, href, {
          signal,
          redirects: 'error',
        });
        const place = placeFromIpwho(payload);
        if (!place)
          return unavailable(
            'network',
            'Network',
            'No public network location was published for this address.',
            'https://ipwhois.io/',
            'ipwho.is',
          );
        const pivots = [];
        if (place.org)
          pivots.push({
            kind: 'organisation',
            value: place.org,
            label: place.org,
          });
        if (place.asn)
          pivots.push({
            kind: 'organisation',
            value: place.asn,
            label: place.asn,
          });
        return section('network', 'Network', {
          verdict: `${place.org || 'An unnamed network'}${place.asn ? ` (${place.asn})` : ''} · ${place.label || 'location unpublished'}. This is an approximate network location, not a device.`,
          href: 'https://ipwhois.io/',
          hrefLabel: 'ipwho.is',
          pivots,
          location: place,
        });
      },
    );
  }

  async function shodan(query, signal) {
    if (query.kind !== 'ip' || isIP(query.value) !== 4) return null;
    if (!publicAddress(query.value))
      return unavailable(
        'shodan',
        'Exposed services',
        'Shodan is not asked about private addresses.',
        'https://www.shodan.io/',
        'Shodan',
      );
    return safe(
      'Exposed services',
      'shodan',
      `https://www.shodan.io/host/${encodeURIComponent(query.value)}`,
      'Shodan',
      async () => {
        try {
          const host = await enrichment?.lookupShodanHost?.(query.value, {
            signal,
          });
          if (!host)
            return unavailable(
              'shodan',
              'Exposed services',
              'Add a Shodan key in Provider Settings to check exposed services. A host lookup can use one query credit.',
              'https://www.shodan.io/',
              'Shodan',
            );
          const ports = (host.ports || []).slice(0, 8);
          const cves = [
            ...new Set(
              (host.services || []).flatMap(
                (service) => service.vulnerabilities || [],
              ),
            ),
          ].slice(0, 6);
          const pivots = [
            ...(host.hostnames || []).slice(0, 4).map((name) => ({
              kind: 'domain',
              value: name,
              label: name,
            })),
            ...cves.map((id) => ({ kind: 'cve', value: id, label: id })),
          ];
          if (host.organization)
            pivots.push({
              kind: 'organisation',
              value: host.organization,
              label: host.organization,
            });
          return section('shodan', 'Exposed services', {
            verdict: ports.length
              ? `Shodan lists ${ports.length} exposed service${ports.length === 1 ? '' : 's'} (${ports.join(', ')}). A host lookup can use one query credit.`
              : 'Shodan has no exposed services for this address. A host lookup can use one query credit.',
            href: `https://www.shodan.io/host/${encodeURIComponent(query.value)}`,
            hrefLabel: 'Shodan',
            pivots,
            location:
              Number.isFinite(host.latitude) && Number.isFinite(host.longitude)
                ? {
                    latitude: host.latitude,
                    longitude: host.longitude,
                    label: [host.city, host.country].filter(Boolean).join(', '),
                    approximate: true,
                    precision: 'ip-network',
                    note: 'Approximate network location from Shodan, not a device or a person.',
                  }
                : null,
          });
        } catch (error) {
          return unavailable(
            'shodan',
            'Exposed services',
            friendlyFailure(
              error,
              'Add a Shodan key in Provider Settings to check exposed services.',
            ),
            'https://www.shodan.io/',
            'Shodan',
          );
        }
      },
    );
  }

  async function greynoise(query, signal) {
    if (query.kind !== 'ip' || !publicAddress(query.value)) return null;
    return safe(
      'Scanner noise',
      'greynoise',
      'https://www.greynoise.io/',
      'GreyNoise',
      async () => {
        try {
          const row = await enrichment?.lookupGreyNoise?.(query.value, {
            signal,
          });
          if (!row)
            return unavailable(
              'greynoise',
              'Scanner noise',
              'Add a GreyNoise key in Provider Settings to check whether this address is known scanning noise.',
              'https://www.greynoise.io/',
              'GreyNoise',
            );
          const noise =
            row.noise === true
              ? 'GreyNoise has seen this address scanning the Internet.'
              : row.noise === false
                ? 'GreyNoise has not marked this address as scanning noise.'
                : 'GreyNoise returned no scanner label.';
          const pivots = row.organization
            ? [
                {
                  kind: 'organisation',
                  value: row.organization,
                  label: row.organization,
                },
              ]
            : [];
          return section('greynoise', 'Scanner noise', {
            verdict: `${noise}${row.classification ? ` Classification: ${row.classification}.` : ''}`,
            href: `https://viz.greynoise.io/ip/${encodeURIComponent(query.value)}`,
            hrefLabel: 'GreyNoise',
            pivots,
          });
        } catch (error) {
          return unavailable(
            'greynoise',
            'Scanner noise',
            friendlyFailure(
              error,
              'Add a GreyNoise key in Provider Settings to check whether this address is known scanning noise.',
            ),
            'https://www.greynoise.io/',
            'GreyNoise',
          );
        }
      },
    );
  }

  async function pulses(query, signal) {
    const type =
      query.kind === 'ip'
        ? isIP(query.value) === 6
          ? 'ipv6'
          : 'ipv4'
        : query.kind === 'hash'
          ? 'file'
          : query.kind === 'cve'
            ? 'cve'
            : query.kind === 'domain'
              ? 'domain'
              : '';
    if (!type) return null;
    return safe(
      'Threat pulses',
      'otx',
      'https://otx.alienvault.com/',
      'AlienVault OTX',
      async () => {
        try {
          const result = await otx?.lookupIndicator?.(query.value, type, {
            signal,
          });
          if (!result)
            return unavailable(
              'otx',
              'Threat pulses',
              'Add an AlienVault OTX key in Provider Settings to see threat pulses. A pulse is context, not proof.',
              'https://otx.alienvault.com/',
              'AlienVault OTX',
            );
          return section('otx', 'Threat pulses', {
            verdict:
              result.pulseCount > 0
                ? `${result.pulseCount} public pulse${result.pulseCount === 1 ? '' : 's'} mention this. That is context, not proof it was compromised.`
                : 'No public pulses mention this. That is not proof it is safe.',
            href: result.link || 'https://otx.alienvault.com/',
            hrefLabel: 'AlienVault OTX',
          });
        } catch (error) {
          return unavailable(
            'otx',
            'Threat pulses',
            friendlyFailure(
              error,
              'Add an AlienVault OTX key in Provider Settings to see threat pulses.',
            ),
            'https://otx.alienvault.com/',
            'AlienVault OTX',
          );
        }
      },
    );
  }

  async function vulnerability(query) {
    if (query.kind !== 'cve') return null;
    const item = findKev(query.value);
    const kev = item
      ? section('kev', 'Known exploited', {
          verdict: `CISA lists this as known exploited${item.product ? ` in ${item.product}` : ''}. Due ${item.dueDate || 'date unpublished'}. Ransomware use: ${item.ransomware || 'Unknown'}.`,
          href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(query.value)}`,
          hrefLabel: 'NVD',
        })
      : unavailable(
          'kev',
          'Known exploited',
          'This is not in the loaded CISA known-exploited list, or that list has not arrived yet.',
          `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(query.value)}`,
          'NVD',
        );
    let score = null;
    try {
      const payload = await scores?.lookupScores?.([query.value]);
      score = payload?.scores?.[query.value] || null;
    } catch {
      score = null;
    }
    const scoreSection = score
      ? section('scores', 'Severity', {
          verdict: `Severity ${score.severity || 'unpublished'}${score.cvss != null ? `, score ${score.cvss}` : ''}.${score.epss != null ? ` Exploit probability ${Math.round(score.epss * 1000) / 10}%.` : ''}`,
          href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(query.value)}`,
          hrefLabel: 'NVD',
        })
      : unavailable(
          'scores',
          'Severity',
          'The severity score did not arrive. The known-exploited note above still stands.',
          'https://nvd.nist.gov/',
          'NVD',
        );
    return [kev, scoreSection];
  }

  async function ransomware(query) {
    if (query.kind !== 'domain' && query.kind !== 'organisation') return null;
    const rows = await claims();
    if (!rows.length)
      return unavailable(
        'ransomware',
        'Ransomware claims',
        'No saved ransomware claims to search yet. Turn on Ransomware Victims once so the list can load.',
        'https://www.ransomware.live/',
        'ransomware.live',
      );
    const needle = query.value.toLowerCase();
    const hits = rows
      .filter((claim) => {
        if (query.kind === 'domain')
          return String(claim.domain || '').toLowerCase() === needle;
        return (
          needle.length >= 3 &&
          String(claim.victim || '')
            .toLowerCase()
            .includes(needle)
        );
      })
      .slice(0, 5);
    if (!hits.length)
      return section('ransomware', 'Ransomware claims', {
        verdict:
          'No matching claim in the saved list. A missing claim is not proof nothing happened.',
        href: 'https://www.ransomware.live/',
        hrefLabel: 'ransomware.live',
      });
    const first = hits[0];
    const centre = ransomCountryCentre(first.country);
    const pivots = [];
    if (first.domain)
      pivots.push({ kind: 'domain', value: first.domain, label: first.domain });
    if (first.group)
      pivots.push({
        kind: 'organisation',
        value: first.group,
        label: first.group,
      });
    return section('ransomware', 'Ransomware claims', {
      verdict: `${hits.length} saved claim${hits.length === 1 ? '' : 's'} name ${first.victim || query.value}. These are unverified posts, and the place is only the country.`,
      href: 'https://www.ransomware.live/',
      hrefLabel: 'ransomware.live',
      pivots,
      location: centre
        ? {
            latitude: centre.lat,
            longitude: centre.lon,
            label: first.country,
            approximate: true,
            precision: 'country',
            note: 'Country reference point from the claim. No city was published.',
          }
        : null,
    });
  }

  async function lookup(raw, { signal } = {}) {
    const query = classifyInvestigate(raw);
    if (!query) throw failure('invalid_indicator', 400);
    const key = `${query.kind}:${query.value.toLowerCase()}`;
    const hit = cache.get(key);
    if (hit && now() - hit.at < TTL_MS) return { ...hit.value, cached: true };
    if (now() - windowStart > 60_000) {
      windowStart = now();
      windowCount = 0;
    }
    if (windowCount >= MAX_PER_MINUTE) throw failure('rate_limited', 429);
    windowCount += 1;
    const parts = (
      await Promise.all([
        registration(query, signal),
        dns(query, signal),
        certificates(query, signal),
        network(query, signal),
        shodan(query, signal),
        greynoise(query, signal),
        pulses(query, signal),
        vulnerability(query),
        ransomware(query),
      ])
    )
      .flat()
      .filter(Boolean);
    const location =
      parts.find((part) => part.location?.precision === 'ip-network')
        ?.location ||
      parts.find((part) => part.location)?.location ||
      null;
    const value = {
      schemaVersion: 1,
      query: query.value,
      kind: query.kind,
      fetchedAt: new Date(now()).toISOString(),
      cached: false,
      location,
      sections: parts.map(({ location: _location, ...part }) => part),
    };
    remember(key, value);
    return value;
  }

  return Object.freeze({ lookup, classify: classifyInvestigate });
}
