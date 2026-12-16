import { createHash } from 'node:crypto';
import { readResponseTextCapped } from '../common/http.js';
import { placeForStory } from './newsPlace.js';

const NEWS_FEEDS = Object.freeze([
  { source: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
  { source: 'The Record', url: 'https://therecord.media/feed/' },
  { source: 'SecurityWeek', url: 'https://www.securityweek.com/feed/' },
  { source: 'DataBreaches.net', url: 'https://www.databreaches.net/feed/' },
  { source: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/' },
  {
    source: 'Canadian Centre for Cyber Security',
    url: 'https://www.cyber.gc.ca/en/alerts-advisories/rss.xml',
    alerts: true,
  },
]);

const GDELT_URL =
  'https://api.gdeltproject.org/api/v2/doc/doc?query=(cyber%20OR%20ransomware%20OR%20malware)%20sourcelang:english&mode=ArtList&maxrecords=15&format=json&timespan=7d';

const FEODO_URL =
  'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json';
const THREATFOX_URL = 'https://threatfox-api.abuse.ch/api/v1/';
const URLHAUS_URL = 'https://urlhaus-api.abuse.ch/v1/urls/recent/';
const PHISHTANK_URL = 'https://data.phishtank.com/data/';
const RADAR_HIJACKS =
  'https://api.cloudflare.com/client/v4/radar/bgp/hijacks/events?dateRange=7d&limit=15';

const TTL_MS = 15 * 60_000;

function storyId(url) {
  return createHash('sha256').update(String(url)).digest('hex').slice(0, 16);
}

function decode(value) {
  return String(value || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function tag(block, name) {
  const match = new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, 'i').exec(
    block,
  );
  return match ? match[1] : '';
}

/** Stories from one RSS or Atom document. Titles and links only. */
export function storiesFromFeed(xml, source) {
  const text = String(xml || '');
  const chunks = text.split(/<item[\s>]|<entry[\s>]/i).slice(1);
  const stories = [];
  for (const chunk of chunks) {
    const body = chunk.split(/<\/item>|<\/entry>/i)[0];
    const title = decode(tag(body, 'title')).slice(0, 180);
    const link =
      decode(tag(body, 'link')) ||
      decode((/href="(https:[^"]+)"/i.exec(body) || [])[1] || '');
    if (!title || !/^https:\/\//.test(link)) continue;
    const publishedAt =
      decode(tag(body, 'pubDate')) ||
      decode(tag(body, 'updated')) ||
      decode(tag(body, 'dc:date')) ||
      '';
    const summary = decode(
      tag(body, 'description') || tag(body, 'summary'),
    ).slice(0, 280);
    const place = placeForStory(`${title} ${summary}`);
    stories.push({
      id: storyId(link),
      title,
      url: link,
      source,
      publishedAt,
      place,
    });
    if (stories.length >= 8) break;
  }
  return stories;
}

export function storiesFromGdelt(payload) {
  const rows = payload?.articles || [];
  const stories = [];
  for (const row of rows) {
    const title = decode(row?.title).slice(0, 180);
    const url = decode(row?.url);
    if (!title || !/^https:\/\//.test(url)) continue;
    const place = placeForStory(title);
    stories.push({
      id: storyId(url),
      title,
      url,
      source: 'GDELT',
      publishedAt: decode(row?.seendate),
      place,
    });
    if (stories.length >= 8) break;
  }
  return stories;
}

function note(status, text) {
  return { status, note: text, hosts: [], alerts: [] };
}

function hostRows(rows, pick) {
  return rows
    .slice(0, 12)
    .map(pick)
    .filter((row) => row.ip || row.host);
}

/**
 * One bulletin payload from already-fetched texts. Network stays outside
 * so the shaping can be tested without calling the publishers.
 */
export function assembleBulletins({
  feeds = [],
  gdelt = null,
  feodo = null,
  threatfox = null,
  urlhaus = null,
  phish = null,
  hijacks = null,
} = {}) {
  const stories = [];
  const seen = new Set();
  const alerts = [];
  for (const feed of feeds) {
    for (const story of feed.stories || []) {
      if (seen.has(story.url)) continue;
      seen.add(story.url);
      stories.push(story);
      if (feed.alerts)
        alerts.push({
          id: story.id,
          title: story.title,
          url: story.url,
          publishedAt: story.publishedAt,
        });
    }
  }
  for (const story of storiesFromGdelt(gdelt)) {
    if (seen.has(story.url)) continue;
    seen.add(story.url);
    stories.push(story);
  }
  return {
    stories: stories.slice(0, 36),
    feeds: {
      feodo: feodo || note('unavailable', 'Feodo Tracker did not respond.'),
      threatfox: threatfox || note('unavailable', 'ThreatFox did not respond.'),
      urlhaus: urlhaus || note('unavailable', 'URLhaus did not respond.'),
      phishing:
        phish ||
        note(
          'skipped',
          'OpenPhish is not used: its terms forbid security-operations use and redistribution. PhishTank is used only when a server key is set.',
        ),
      hijacks:
        hijacks ||
        note(
          'missing-key',
          'Cloudflare Radar route hijacks need a token. They stay off without it.',
        ),
      gps: note(
        'skipped',
        'gpsjam.org does not grant a licence to reuse its map. Aircraft-reported GPS accuracy is already the GNSS Integrity layer.',
      ),
      cccs: {
        status: alerts.length ? 'ok' : 'unavailable',
        note: 'Canadian Centre for Cyber Security alerts.',
        hosts: [],
        alerts: alerts.slice(0, 8),
      },
    },
  };
}

function readText(response, limit = 400_000) {
  return readResponseTextCapped(response, limit);
}

/** Cached news stories and threat-feed notes. Keys never leave the server. */
export function createBulletinsProvider({
  fetchImpl = fetch,
  now = () => Date.now(),
  env = process.env,
} = {}) {
  let cached = null;
  let at = 0;
  async function load(url, options = {}) {
    const response = await fetchImpl(url, {
      ...options,
      headers: {
        Accept: 'application/json, application/rss+xml, text/xml, */*',
        'User-Agent': 'GodsEyeView/cyber-bulletins',
        ...(options.headers || {}),
      },
      signal: AbortSignal.timeout(12_000),
    });
    return response;
  }
  async function safe(label, task) {
    try {
      return await task();
    } catch {
      return null;
    }
  }
  async function abuseKey() {
    return String(env.ABUSECH_AUTH_KEY || '').trim();
  }
  return {
    async snapshot() {
      if (cached && now() - at < TTL_MS) return cached;
      const auth = await abuseKey();
      const authHeaders = auth ? { 'Auth-Key': auth } : {};
      const feeds = [];
      await Promise.all(
        NEWS_FEEDS.map(async (feed) => {
          const response = await safe(feed.source, () => load(feed.url));
          if (!response?.ok) return;
          const xml = await readText(response);
          feeds.push({
            alerts: feed.alerts === true,
            stories: storiesFromFeed(xml, feed.source),
          });
        }),
      );
      const gdeltResponse = await safe('gdelt', () => load(GDELT_URL));
      const gdelt = gdeltResponse?.ok
        ? await gdeltResponse.json().catch(() => null)
        : null;
      const feodoResponse = await safe('feodo', () =>
        load(FEODO_URL, { headers: authHeaders }),
      );
      let feodo = note(
        auth ? 'unavailable' : 'missing-key',
        auth
          ? 'Feodo Tracker did not respond.'
          : 'Feodo Tracker needs an abuse.ch auth key on the server. It stays off without one.',
      );
      if (feodoResponse?.ok) {
        const payload = await feodoResponse.json().catch(() => null);
        const rows = Array.isArray(payload) ? payload : payload?.data || [];
        feodo = {
          status: 'ok',
          note: 'abuse.ch Feodo Tracker. CC0. Not proof a host is still live.',
          hosts: hostRows(rows, (row) => ({
            ip: String(row.ip_address || row.ip || ''),
            host: '',
            malware: String(row.malware || 'botnet'),
          })),
          alerts: [],
        };
      } else if (
        feodoResponse &&
        (feodoResponse.status === 401 || feodoResponse.status === 403)
      ) {
        feodo = note(
          'missing-key',
          'Feodo Tracker asked for an abuse.ch auth key. It stays off until that key is set on the server.',
        );
      }
      let threatfox = note(
        'missing-key',
        'ThreatFox is free for not-for-profit use and needs an abuse.ch auth key. It stays off without one.',
      );
      if (auth) {
        const response = await safe('threatfox', () =>
          load(THREATFOX_URL, {
            method: 'POST',
            headers: { ...authHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: 'get_iocs', days: 1 }),
          }),
        );
        if (response?.ok) {
          const payload = await response.json().catch(() => null);
          const rows = Array.isArray(payload?.data) ? payload.data : [];
          threatfox = {
            status: 'ok',
            note: 'abuse.ch ThreatFox. Not-for-profit use. A match is not proof a host was attacked.',
            hosts: hostRows(rows, (row) => ({
              ip: String(row.ioc || '').includes('.') ? String(row.ioc) : '',
              host: String(row.ioc || ''),
              malware: String(row.malware_printable || row.malware || ''),
            })),
            alerts: [],
          };
        }
      }
      let urlhaus = note(
        'missing-key',
        'URLhaus is free for not-for-profit use and needs an abuse.ch auth key. It stays off without one.',
      );
      if (auth) {
        const response = await safe('urlhaus', () =>
          load(URLHAUS_URL, { method: 'POST', headers: authHeaders }),
        );
        if (response?.ok) {
          const payload = await response.json().catch(() => null);
          const rows = Array.isArray(payload?.urls) ? payload.urls : [];
          urlhaus = {
            status: 'ok',
            note: 'abuse.ch URLhaus. Not-for-profit use. A listed URL is a reported malware host, not proof of a breach.',
            hosts: hostRows(rows, (row) => ({
              ip: '',
              host: String(row.url || row.host || ''),
              malware: String(row.threat || 'malware'),
            })),
            alerts: [],
          };
        }
      }
      const phishKey = String(env.PHISHTANK_API_KEY || '').trim();
      let phish = note(
        'missing-key',
        'OpenPhish is not used: its terms forbid security-operations use and redistribution. PhishTank stays off until a server key is set.',
      );
      if (phishKey) {
        const response = await safe('phishtank', () =>
          load(
            `${PHISHTANK_URL}${encodeURIComponent(phishKey)}/online-valid.csv`,
          ),
        );
        if (response?.ok) {
          const text = await readText(response, 180_000);
          const hosts = text
            .split('\n')
            .slice(1, 13)
            .map((line) => {
              const url = (line.split(',')[1] || '').replace(/"/g, '');
              return url.startsWith('http')
                ? { ip: '', host: url.slice(0, 180), malware: 'phishing' }
                : null;
            })
            .filter(Boolean);
          phish = {
            status: 'ok',
            note: 'PhishTank community data. A listed page is a reported phishing site, not proof of a compromise.',
            hosts,
            alerts: [],
          };
        }
      }
      const radarToken = String(env.CLOUDFLARE_RADAR_API_TOKEN || '').trim();
      let hijacks = note(
        'missing-key',
        'Cloudflare Radar route hijacks need a token. They stay off without it. Radar use is non-commercial.',
      );
      if (radarToken) {
        const response = await safe('hijacks', () =>
          load(RADAR_HIJACKS, {
            headers: { Authorization: `Bearer ${radarToken}` },
          }),
        );
        if (response?.ok) {
          const payload = await response.json().catch(() => null);
          const rows =
            payload?.result?.events || payload?.result?.hijacks || [];
          hijacks = {
            status: 'ok',
            note: 'Cloudflare Radar BGP hijack events. NonCommercial. An event is a reported route change, not a confirmed outage at a building.',
            hosts: hostRows(Array.isArray(rows) ? rows : [], (row) => ({
              ip: '',
              host: String(
                row.hijacker_asn_name ||
                  row.victim_asn_name ||
                  row.asn ||
                  'route event',
              ),
              malware: 'route hijack',
            })),
            alerts: [],
          };
        } else if (response) {
          hijacks = note(
            'unavailable',
            'Cloudflare Radar did not return route hijacks. The rest of Cyber Activity still runs.',
          );
        }
      }
      cached = assembleBulletins({
        feeds,
        gdelt,
        feodo,
        threatfox,
        urlhaus,
        phish,
        hijacks,
      });
      at = now();
      return cached;
    },
  };
}
