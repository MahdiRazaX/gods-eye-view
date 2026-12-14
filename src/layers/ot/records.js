/** Site groups the OT layer can show or hide. */
export const OT_KINDS = Object.freeze(['power', 'water', 'other']);

const GENERIC = new Set([
  'energy',
  'power',
  'water',
  'wastewater',
  'oil',
  'gas',
  'inc',
  'ltd',
  'llc',
  'corp',
  'company',
  'the',
  'and',
  'group',
  'limited',
  'services',
  'utility',
  'utilities',
  'plant',
  'station',
  'electric',
  'electricity',
  'river',
  'creek',
  'lake',
  'falls',
  'renewable',
  'cooperative',
  'public',
  'service',
]);

const CRITICAL_SECTOR =
  /energy|utilit|water|wastewater|oil|gas|petroleum|power|electric|nuclear|pipeline/i;

/** ISO 3166-1 alpha-3 to alpha-2 for the countries the power catalogs use. */
const ISO3_TO_ISO2 = Object.freeze({
  ARE: 'AE',
  ARG: 'AR',
  AUS: 'AU',
  AUT: 'AT',
  AZE: 'AZ',
  BEL: 'BE',
  BGD: 'BD',
  BGR: 'BG',
  BHR: 'BH',
  BIH: 'BA',
  BLR: 'BY',
  BOL: 'BO',
  BRA: 'BR',
  CAN: 'CA',
  CHE: 'CH',
  CHL: 'CL',
  CHN: 'CN',
  CMR: 'CM',
  COD: 'CD',
  COL: 'CO',
  CRI: 'CR',
  CUB: 'CU',
  CYP: 'CY',
  CZE: 'CZ',
  DEU: 'DE',
  DNK: 'DK',
  DOM: 'DO',
  DZA: 'DZ',
  ECU: 'EC',
  EGY: 'EG',
  ESP: 'ES',
  EST: 'EE',
  ETH: 'ET',
  FIN: 'FI',
  FRA: 'FR',
  GBR: 'GB',
  GEO: 'GE',
  GHA: 'GH',
  GRC: 'GR',
  GTM: 'GT',
  HKG: 'HK',
  HND: 'HN',
  HRV: 'HR',
  HUN: 'HU',
  IDN: 'ID',
  IND: 'IN',
  IRL: 'IE',
  IRN: 'IR',
  IRQ: 'IQ',
  ISL: 'IS',
  ISR: 'IL',
  ITA: 'IT',
  JAM: 'JM',
  JOR: 'JO',
  JPN: 'JP',
  KAZ: 'KZ',
  KEN: 'KE',
  KOR: 'KR',
  KWT: 'KW',
  LBN: 'LB',
  LBY: 'LY',
  LKA: 'LK',
  LTU: 'LT',
  LUX: 'LU',
  LVA: 'LV',
  MAR: 'MA',
  MDA: 'MD',
  MEX: 'MX',
  MKD: 'MK',
  MLT: 'MT',
  MNG: 'MN',
  MOZ: 'MZ',
  MYS: 'MY',
  NGA: 'NG',
  NIC: 'NI',
  NLD: 'NL',
  NOR: 'NO',
  NPL: 'NP',
  NZL: 'NZ',
  OMN: 'OM',
  PAK: 'PK',
  PAN: 'PA',
  PER: 'PE',
  PHL: 'PH',
  POL: 'PL',
  PRI: 'PR',
  PRT: 'PT',
  PRY: 'PY',
  QAT: 'QA',
  ROU: 'RO',
  RUS: 'RU',
  SAU: 'SA',
  SDN: 'SD',
  SEN: 'SN',
  SGP: 'SG',
  SLV: 'SV',
  SRB: 'RS',
  SVK: 'SK',
  SVN: 'SI',
  SWE: 'SE',
  SYR: 'SY',
  THA: 'TH',
  TTO: 'TT',
  TUN: 'TN',
  TUR: 'TR',
  TWN: 'TW',
  TZA: 'TZ',
  UGA: 'UG',
  UKR: 'UA',
  URY: 'UY',
  USA: 'US',
  UZB: 'UZ',
  VEN: 'VE',
  VNM: 'VN',
  YEM: 'YE',
  ZAF: 'ZA',
  ZMB: 'ZM',
  ZWE: 'ZW',
});

function clean(value) {
  const text = String(value ?? '')
    .replace(/\s+/g, ' ')
    .trim();
  if (
    !text ||
    /^(n\/?a|none|null|unknown|unavailable|not available|-|—)$/i.test(text)
  )
    return '';
  return text;
}

/** ISO2 country code, or null when the source did not publish one we know. */
export function countryCode(value) {
  const text = clean(value).toUpperCase();
  if (/^[A-Z]{2}$/.test(text)) return text;
  return ISO3_TO_ISO2[text] || null;
}

/**
 * A street address only when the source published a street. City and postal
 * code stay as a place. Nothing here is looked up from the coordinates.
 * @param {{ street?: string, city?: string, region?: string, postal?: string }} parts
 */
export function publishedAddress(parts) {
  const street = clean(parts?.street);
  const place = [clean(parts?.city), clean(parts?.region), clean(parts?.postal)]
    .filter(Boolean)
    .join(', ');
  if (!street) return { address: null, place: place || null };
  return {
    address: place ? `${street}, ${place}` : street,
    place: place || null,
  };
}

function finite(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

/**
 * One site the map can draw. Returns null when the point is missing.
 * @param {object} input
 */
export function otSite(input) {
  const latitude = finite(input?.latitude);
  const longitude = finite(input?.longitude);
  if (
    latitude == null ||
    longitude == null ||
    latitude < -90 ||
    latitude > 90 ||
    longitude < -180 ||
    longitude > 180
  )
    return null;
  const kind = OT_KINDS.includes(input.kind) ? input.kind : 'other';
  const located = publishedAddress(input);
  const name = clean(input.name) || 'Unnamed site';
  return {
    id:
      clean(input.id) ||
      `${kind}:${latitude.toFixed(4)}:${longitude.toFixed(4)}:${name}`,
    name,
    kind,
    source: clean(input.source),
    country: countryCode(input.country),
    latitude,
    longitude,
    address: located.address,
    place: located.place,
    capacityMw: finite(input.capacityMw),
    operator: clean(input.operator),
    detail: clean(input.detail),
    sourceUrl: clean(input.sourceUrl) || SOURCE_URL[clean(input.source)] || '',
  };
}

const SOURCE_URL = Object.freeze({
  eia: 'https://www.eia.gov/electricity/data/eia860/',
  'nrcan-renewable':
    'https://open.canada.ca/data/en/dataset/490db619-ab58-4a2a-a245-2376ce1840de',
  'nrcan-100mw':
    'https://open.canada.ca/data/en/dataset/40fbe40c-01cd-49d3-8add-0d20ed64c90d',
  wri: 'https://datasets.wri.org/datasets/globalpowerplantdatabase',
  'epa-wastewater': 'https://www.epa.gov/frs',
  wser: 'https://open.canada.ca/data/en/dataset/9e11e114-ef0d-4814-8d93-24af23716489',
  osm: 'https://www.openstreetmap.org/copyright',
});

/** Public page for a site's dataset. */
export function sourcePage(source) {
  return SOURCE_URL[source] || '';
}

function nameTokens(value) {
  return clean(value)
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 4 && !GENERIC.has(token));
}

/**
 * A ransomware claim that names a similar organisation in the same country
 * and a critical-infrastructure sector. A match is the claim, not proof
 * that this plant was compromised. A country-wide claim with no shared
 * name does not match.
 * @param {object} site
 * @param {object[]} claims
 */
function siteTokens(site) {
  return [...nameTokens(site?.name), ...nameTokens(site?.operator)];
}

export function matchClaim(site, claims) {
  const tokens = siteTokens(site);
  if (!site?.country || !tokens.length) return null;
  for (const claim of Array.isArray(claims) ? claims : []) {
    if (countryCode(claim?.country) !== site.country) continue;
    if (!CRITICAL_SECTOR.test(claim?.sector || '')) continue;
    const claimTokens = nameTokens(claim?.victim);
    if (tokens.some((token) => claimTokens.includes(token))) return claim;
  }
  return null;
}

/**
 * An ICS advisory whose title names this plant or its operator. The advisory
 * is about a product, not a confirmed incident at the site.
 * @param {object} site
 * @param {object[]} advisories
 */
export function matchAdvisory(site, advisories) {
  const tokens = siteTokens(site).filter((token) => token.length >= 5);
  if (!tokens.length) return null;
  for (const advisory of Array.isArray(advisories) ? advisories : []) {
    const title = clean(advisory?.title).toLowerCase();
    if (!title) continue;
    if (tokens.some((token) => new RegExp(`\\b${token}\\b`).test(title)))
      return advisory;
  }
  return null;
}

/** Attach a claim id only where the name, country and sector all agree. */
export function withClaims(sites, claims) {
  return (Array.isArray(sites) ? sites : []).map((site) => {
    const claim = matchClaim(site, claims);
    return claim
      ? {
          ...site,
          claimId: clean(claim.id) || clean(claim.victim),
          claimGroup: clean(claim.group) || null,
          claimSector: clean(claim.sector) || null,
        }
      : { ...site, claimId: null, claimGroup: null, claimSector: null };
  });
}

/** Claims plus an ICS advisory when the plant or operator is named in one. */
export function withAlerts(sites, claims, advisories) {
  return withClaims(sites, claims).map((site) => {
    const advisory = matchAdvisory(site, advisories);
    return {
      ...site,
      advisoryTitle: advisory ? clean(advisory.title) : null,
      advisoryUrl: advisory ? clean(advisory.url) : null,
    };
  });
}

/** How to speak about the address the source actually published. */
export function addressFact(site) {
  if (site?.address) return { kind: 'street', text: site.address };
  if (site?.source === 'wser' && site.place)
    return { kind: 'wser', place: site.place };
  if (site?.place) return { kind: 'place', place: site.place };
  return { kind: 'none' };
}

export function inBox(site, box) {
  if (!box) return true;
  if (site.latitude < box.south || site.latitude > box.north) return false;
  if (box.west <= box.east)
    return site.longitude >= box.west && site.longitude <= box.east;
  return site.longitude >= box.west || site.longitude <= box.east;
}

/** Keep the largest plants when a view holds more sites than `limit`. */
export function capSites(sites, limit) {
  const rows = [...(Array.isArray(sites) ? sites : [])];
  rows.sort(
    (left, right) => (right.capacityMw ?? -1) - (left.capacityMw ?? -1),
  );
  return rows.slice(0, Math.max(0, limit));
}
