const GENERIC = new Set([
  'energy',
  'power',
  'water',
  'advisory',
  'industrial',
  'control',
  'product',
  'vulnerability',
  'systems',
  'system',
  'software',
  'update',
]);

function tokens(value) {
  return String(value || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 5 && !GENERIC.has(token));
}

/** The first https link in the notes that is not NVD or CISA. */
export function vendorAdvisoryUrl(item) {
  const text = `${item?.notes || ''} ${item?.requiredAction || ''}`;
  const urls = text.match(/https:\/\/[^\s)<>"]+/g) || [];
  return urls.find((url) => !/nvd\.nist\.gov|cisa\.gov/i.test(url)) || '';
}

/**
 * A map point only when a published advisory names this CVE and an operator
 * or plant already in the site list. A claim does not carry a CVE.
 * @param {string} cveId
 * @param {{ advisories?: object[], sites?: object[] }} sources
 */
export function cveMapPlace(cveId, { advisories = [], sites = [] } = {}) {
  const id = String(cveId || '').toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return null;
  for (const advisory of advisories) {
    const title = String(advisory?.title || '');
    if (!title.toUpperCase().includes(id)) continue;
    const named = new Set(tokens(title));
    const site = sites.find((item) =>
      tokens(`${item?.name || ''} ${item?.operator || ''}`).some((token) =>
        named.has(token),
      ),
    );
    if (
      site &&
      Number.isFinite(site.latitude) &&
      Number.isFinite(site.longitude)
    ) {
      return {
        latitude: site.latitude,
        longitude: site.longitude,
        name: String(site.name || site.operator || ''),
        advisory: title,
      };
    }
  }
  return null;
}
