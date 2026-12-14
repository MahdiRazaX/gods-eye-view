import { parseCsvRows } from '../../src/library/formats.js';
import { capSites, inBox, otSite } from '../../src/layers/ot/records.js';

const WRI_URL =
  'https://raw.githubusercontent.com/wri/global-power-plant-database/master/output_database/global_power_plant_database.csv';
const EIA_URL =
  'https://services2.arcgis.com/FiaPA4ga0iQKduv3/arcgis/rest/services/Power_Plants_in_the_US/FeatureServer/0';
const NRCAN =
  'https://geoappext.nrcan.gc.ca/arcgis/rest/services/NACEI/energy_infrastructure_of_north_america_en/MapServer';
const WSER_URL =
  'https://data-donnees.az.ec.gc.ca/api/file?path=%2Fsubstances%2Fplaninfrastruture%2Fwastewater-systems-effluent-regulations-reported-data%2FResaeu-Wser-identification.csv';
const EPA_URL =
  'https://geodata.epa.gov/arcgis/rest/services/OEI/FRS_Wastewater/MapServer/1';
const OVERPASS_URL = 'https://overpass-api.de/api/interpreter';
const ICS_URL =
  'https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml';
const NATIONAL_TTL_MS = 12 * 60 * 60 * 1000;
const TEXT_CAP = 40 * 1024 * 1024;

function serveJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(payload));
}

function boxFrom(params) {
  const west = Number(params.get('west'));
  const south = Number(params.get('south'));
  const east = Number(params.get('east'));
  const north = Number(params.get('north'));
  if (![west, south, east, north].every(Number.isFinite)) return null;
  if (south < -90 || north > 90 || south > north) return null;
  if (west < -180 || east > 180) return null;
  return { west, south, east, north };
}

function span(box) {
  const width =
    box.east >= box.west ? box.east - box.west : 360 - (box.west - box.east);
  return { width, height: box.north - box.south };
}

function decodeXml(value) {
  return String(value || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Recent ICS advisory titles. These name products, not places. */
export function advisoriesFromXml(xml) {
  const items = [];
  for (const block of String(xml || '')
    .split(/<item\b/i)
    .slice(1)) {
    const title = decodeXml(
      block.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1],
    );
    const url = decodeXml(block.match(/<link[^>]*>([\s\S]*?)<\/link>/i)?.[1]);
    const date = decodeXml(
      block.match(/<pubDate[^>]*>([\s\S]*?)<\/pubDate>/i)?.[1],
    );
    if (!title) continue;
    items.push({
      title: title.slice(0, 240),
      url: url.slice(0, 300),
      date: date.slice(0, 60),
    });
    if (items.length >= 12) break;
  }
  return items;
}

export function mapEia(row) {
  return otSite({
    id: `eia:${row?.Plant_Code || row?.Plant_Name || ''}`,
    name: row?.Plant_Name,
    kind: 'power',
    source: 'eia',
    country: 'US',
    latitude: row?.Latitude,
    longitude: row?.Longitude,
    street: row?.Street_Add,
    city: row?.City,
    region: row?.State,
    postal: row?.Zip,
    capacityMw: row?.Total_MW,
    operator: row?.Utility_Na,
    detail: row?.PrimSource,
  });
}

export function mapNrcan(row, source) {
  return otSite({
    id: `nrcan:${source}:${row?.Facility || ''}:${row?.Latitude}`,
    name: row?.Facility,
    kind: 'power',
    source,
    country: 'CA',
    latitude: row?.Latitude,
    longitude: row?.Longitude,
    street: row?.Address,
    city: row?.City,
    region: row?.StateProv,
    postal: row?.ZipCode,
    capacityMw: row?.Total_MW,
    operator: row?.Operator || row?.Owner,
    detail: row?.PrimSource || row?.PrimRenew,
  });
}

export function mapWri(row) {
  return otSite({
    id: `wri:${row?.country || ''}:${row?.name || ''}:${row?.latitude}`,
    name: row?.name,
    kind: 'power',
    source: 'wri',
    country: row?.country,
    latitude: row?.latitude,
    longitude: row?.longitude,
    capacityMw: row?.capacity_mw,
    operator: row?.owner,
    detail: row?.primary_fuel,
  });
}

export function mapEpa(row) {
  return otSite({
    id: `epa:${row?.REGISTRY_ID || row?.NPDES_ID || row?.CWP_NAME || ''}`,
    name: row?.CWP_NAME,
    kind: 'water',
    source: 'epa-wastewater',
    country: 'US',
    latitude: row?.FAC_LAT,
    longitude: row?.FAC_LONG,
    street: row?.CWP_STREET,
    city: row?.CWP_CITY,
    region: row?.CWP_STATE,
    postal: row?.CWP_ZIP,
    detail: row?.CWP_MAJOR_MINOR_STATUS,
  });
}

function headerIndex(header, needle) {
  return header.findIndex((name) =>
    String(name).toLowerCase().includes(needle.toLowerCase()),
  );
}

/** Federal wastewater systems. The file publishes a city and postal code, not a street. */
export function mapWserRows(rows) {
  const header = rows[0] || [];
  const system = headerIndex(header, 'system name');
  const city = headerIndex(header, 'city');
  const province = headerIndex(header, 'province (english)');
  const postal = headerIndex(header, 'postal code');
  const latitude = headerIndex(header, 'latitude');
  const longitude = headerIndex(header, 'longitude');
  const owner = headerIndex(header, 'owner name');
  const sites = [];
  for (const row of rows.slice(1)) {
    const site = otSite({
      id: `wser:${row[system] || ''}:${row[latitude]}`,
      name: row[system],
      kind: 'water',
      source: 'wser',
      country: 'CA',
      latitude: row[latitude],
      longitude: row[longitude],
      city: row[city],
      region: row[province],
      postal: row[postal],
      operator: row[owner],
      detail: row[owner],
    });
    if (site) sites.push(site);
  }
  return sites;
}

function osmKind(tags) {
  if (tags.man_made === 'water_works' || tags.man_made === 'wastewater_plant')
    return 'water';
  return 'other';
}

export function mapOsm(payload) {
  const sites = [];
  for (const element of payload?.elements || []) {
    const tags = element.tags || {};
    const street = [tags['addr:housenumber'], tags['addr:street']]
      .filter(Boolean)
      .join(' ');
    const site = otSite({
      id: `osm:${element.type || 'n'}:${element.id}`,
      name: tags.name || tags.operator,
      kind: osmKind(tags),
      source: 'osm',
      country: tags['addr:country'],
      latitude: element.lat ?? element.center?.lat,
      longitude: element.lon ?? element.center?.lon,
      street,
      city: tags['addr:city'],
      region: tags['addr:state'],
      postal: tags['addr:postcode'],
      operator: tags.operator,
      detail:
        tags.man_made || tags.power || tags.waterway || tags.industrial || '',
    });
    if (site) sites.push(site);
  }
  return sites;
}

function csvObjects(text) {
  const rows = parseCsvRows(text);
  const header = rows[0] || [];
  return rows
    .slice(1)
    .map((row) =>
      Object.fromEntries(header.map((name, index) => [name, row[index] ?? ''])),
    );
}

function keep(sites) {
  return sites.filter(Boolean);
}

/**
 * Sites inside the view, largest first, with a cap so a whole-world view
 * stays readable. Counts are how many of each source fell in the view
 * before the cap.
 */
export function selectForView(catalog, box, extras = []) {
  const { width, height } = span(box);
  const limit = width > 40 || height > 25 ? 40 : 160;
  const counts = {};
  const chosen = [];
  for (const [source, rows] of Object.entries(catalog)) {
    const inside = (rows || []).filter((site) => inBox(site, box));
    counts[source] = inside.length;
    chosen.push(...capSites(inside, limit));
  }
  for (const extra of extras) {
    counts[extra.source] = extra.sites.length;
    chosen.push(...extra.sites.slice(0, limit));
  }
  return { sites: chosen, counts };
}

/** Local proxy for critical-infrastructure sites. No geocoder is called. */
export function otSitesProxy({
  fetchImpl = fetch,
  now = () => Date.now(),
} = {}) {
  let national = null;
  let nationalAt = 0;
  let loading = null;

  async function getText(url, cap = TEXT_CAP) {
    const response = await fetchImpl(url, {
      headers: { Accept: 'text/csv, application/xml, application/json, */*' },
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
    const text = await response.text();
    if (text.length > cap) throw new Error('response too large');
    return text;
  }

  async function getJson(url) {
    const text = await getText(url, 8 * 1024 * 1024);
    return JSON.parse(text);
  }

  async function arcgis(url, where, fields) {
    const rows = [];
    for (let offset = 0; rows.length < 6000; offset += 1000) {
      const query = new URLSearchParams({
        where,
        outFields: fields,
        returnGeometry: 'false',
        f: 'json',
        resultOffset: String(offset),
        resultRecordCount: '1000',
      });
      const payload = await getJson(`${url}/query?${query}`);
      const page = payload?.features || [];
      for (const feature of page) rows.push(feature.attributes || {});
      if (page.length < 1000) break;
    }
    return rows;
  }

  async function loadOne(id, task, errors) {
    try {
      return await task();
    } catch (error) {
      errors[id] = String(error?.message || 'unavailable').slice(0, 160);
      return [];
    }
  }

  async function loadNational() {
    if (national && now() - nationalAt < NATIONAL_TTL_MS) return national;
    if (loading) return loading;
    loading = (async () => {
      const errors = {};
      const [wriText, eiaRows, renewable, large, wserText, advisoryText] =
        await Promise.all([
          loadOne('wri', () => getText(WRI_URL), errors),
          loadOne(
            'eia',
            () =>
              arcgis(
                EIA_URL,
                'Total_MW >= 100',
                'Plant_Code,Plant_Name,Utility_Na,Street_Add,City,State,Zip,PrimSource,Total_MW,Latitude,Longitude',
              ),
            errors,
          ),
          loadOne(
            'nrcan-renewable',
            () =>
              arcgis(
                `${NRCAN}/28`,
                "Country='Canada'",
                'Facility,Owner,Operator,Address,City,StateProv,ZipCode,Latitude,Longitude,Total_MW,PrimSource,PrimRenew',
              ),
            errors,
          ),
          loadOne(
            'nrcan-100mw',
            () =>
              arcgis(
                `${NRCAN}/15`,
                "Country='Canada'",
                'Facility,Owner,Operator,Address,City,StateProv,ZipCode,Latitude,Longitude,Total_MW,PrimSource',
              ),
            errors,
          ),
          loadOne('wser', () => getText(WSER_URL, 8 * 1024 * 1024), errors),
          loadOne('ics', () => getText(ICS_URL, 2 * 1024 * 1024), errors),
        ]);
      const catalog = {
        wri:
          typeof wriText === 'string'
            ? keep(csvObjects(wriText).map(mapWri))
            : [],
        eia: keep(eiaRows.map(mapEia)),
        'nrcan-renewable': keep(
          renewable.map((row) => mapNrcan(row, 'nrcan-renewable')),
        ),
        'nrcan-100mw': keep(large.map((row) => mapNrcan(row, 'nrcan-100mw'))),
        wser:
          typeof wserText === 'string'
            ? mapWserRows(parseCsvRows(wserText))
            : [],
      };
      national = {
        catalog,
        advisories:
          typeof advisoryText === 'string'
            ? advisoriesFromXml(advisoryText)
            : [],
        errors,
      };
      nationalAt = now();
      loading = null;
      return national;
    })();
    try {
      return await loading;
    } catch (error) {
      loading = null;
      throw error;
    }
  }

  async function loadEpa(box) {
    const query = new URLSearchParams({
      where: '1=1',
      geometry: `${box.west},${box.south},${box.east},${box.north}`,
      geometryType: 'esriGeometryEnvelope',
      inSR: '4326',
      spatialRel: 'esriSpatialRelIntersects',
      outFields:
        'CWP_NAME,CWP_STREET,CWP_CITY,CWP_STATE,CWP_ZIP,FAC_LAT,FAC_LONG,CWP_MAJOR_MINOR_STATUS,REGISTRY_ID,NPDES_ID',
      returnGeometry: 'false',
      resultRecordCount: '160',
      f: 'json',
    });
    const payload = await getJson(`${EPA_URL}/query?${query}`);
    return keep(
      (payload?.features || []).map((feature) => mapEpa(feature.attributes)),
    );
  }

  async function loadOsm(box) {
    const body = `[out:json][timeout:20];
(
  nwr["man_made"="water_works"](${box.south},${box.west},${box.north},${box.east});
  nwr["man_made"="wastewater_plant"](${box.south},${box.west},${box.north},${box.east});
  nwr["power"="substation"](${box.south},${box.west},${box.north},${box.east});
  nwr["waterway"="dam"](${box.south},${box.west},${box.north},${box.east});
  nwr["industrial"="refinery"](${box.south},${box.west},${box.north},${box.east});
);
out center 80;`;
    const response = await fetchImpl(OVERPASS_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain', Accept: 'application/json' },
      body,
      signal: AbortSignal.timeout(25_000),
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
    return mapOsm(await response.json());
  }

  async function snapshot(box) {
    const loaded = await loadNational();
    const { width, height } = span(box);
    const extras = [];
    const errors = { ...loaded.errors };
    if (width < 25 && height < 20) {
      try {
        extras.push({ source: 'epa-wastewater', sites: await loadEpa(box) });
      } catch (error) {
        errors['epa-wastewater'] = String(
          error?.message || 'unavailable',
        ).slice(0, 160);
        extras.push({ source: 'epa-wastewater', sites: [] });
      }
    }
    if (width < 8 && height < 8) {
      try {
        extras.push({ source: 'osm', sites: await loadOsm(box) });
      } catch (error) {
        errors.osm = String(error?.message || 'unavailable').slice(0, 160);
        extras.push({ source: 'osm', sites: [] });
      }
    }
    const view = selectForView(loaded.catalog, box, extras);
    return {
      sites: view.sites,
      counts: view.counts,
      closeWater: width < 25 && height < 20,
      advisories: loaded.advisories,
      errors,
      note: 'Addresses come only from the source. Coordinates are shown when no street was published. Canadian renewable plants start at 1 MW. Canadian plants of every fuel start at 100 MW. US wastewater plants and OpenStreetMap sites load when the view is close enough.',
    };
  }

  function handler(req, res) {
    if (req.method !== 'GET')
      return serveJson(res, 405, { error: 'method_not_allowed' });
    const box = boxFrom(new URL(req.url || '/', 'http://local').searchParams);
    if (!box) return serveJson(res, 400, { error: 'invalid_box' });
    snapshot(box)
      .then((payload) => serveJson(res, 200, payload))
      .catch(() => serveJson(res, 503, { error: 'upstream_unavailable' }));
  }

  return {
    name: 'ot-sites',
    configureServer({ middlewares }) {
      middlewares.use('/api/ot-sites', handler);
    },
    configurePreviewServer({ middlewares }) {
      middlewares.use('/api/ot-sites', handler);
    },
  };
}
