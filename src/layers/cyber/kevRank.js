/** How the Known Exploited Vulnerabilities list can be ordered. */
export const KEV_SORTS = Object.freeze(['severity', 'exploit', 'newest']);

const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
});

// Product and vendor words used for industrial control systems. A flag is a
// hint from the name, not a confirmation that the product is in a plant.
const INDUSTRIAL =
  /\b(plc|scada|hmi|ics|rtu|dcs|opc|modbus|siemens|schneider|rockwell|allen-bradley|honeywell|emerson|yokogawa|omron|beckhoff|codesys|wonderware|citect|fanuc|moxa|wago|bachmann|abb|ge digital|delta electronics|mitsubishi electric|phoenix contact|inductive automation)\b/i;

/**
 * Whether the vendor or product name looks like industrial control equipment.
 * @param {string} vendor
 * @param {string} product
 */
export function isIndustrialControl(vendor, product) {
  return INDUSTRIAL.test(`${vendor || ''} ${product || ''}`);
}

function scoreOf(scores, cveId) {
  if (!scores) return null;
  if (typeof scores.get === 'function') return scores.get(cveId) || null;
  return scores[cveId] || null;
}

function addedTime(item) {
  const time = Date.parse(item?.dateAdded || '');
  return Number.isFinite(time) ? time : 0;
}

/**
 * Copy KEV rows with CVSS, EPSS and an industrial-control flag, worst first
 * for the chosen sort. Rows without a score sort after rows that have one.
 * @param {object[]} vulnerabilities
 * @param {Map<string, {cvss?: number|null, severity?: string|null, epss?: number|null}>|object} scores
 * @param {'severity'|'exploit'|'newest'} [sort]
 */
export function rankKev(vulnerabilities, scores, sort = 'severity') {
  const chosen = KEV_SORTS.includes(sort) ? sort : 'severity';
  const rows = (Array.isArray(vulnerabilities) ? vulnerabilities : []).map(
    (item) => {
      const score = scoreOf(scores, item.cveId);
      const cvss = Number.isFinite(score?.cvss) ? score.cvss : null;
      const epss = Number.isFinite(score?.epss) ? score.epss : null;
      return {
        ...item,
        cvss,
        severity: typeof score?.severity === 'string' ? score.severity : null,
        epss,
        industrial: isIndustrialControl(item.vendor, item.product),
      };
    },
  );
  rows.sort((left, right) => {
    if (chosen === 'newest')
      return (
        addedTime(right) - addedTime(left) ||
        left.cveId.localeCompare(right.cveId)
      );
    if (chosen === 'exploit') {
      const leftOdds = left.epss ?? -1;
      const rightOdds = right.epss ?? -1;
      return (
        rightOdds - leftOdds ||
        (right.cvss ?? -1) - (left.cvss ?? -1) ||
        addedTime(right) - addedTime(left)
      );
    }
    const leftScore = left.cvss ?? -1;
    const rightScore = right.cvss ?? -1;
    if (rightScore !== leftScore) return rightScore - leftScore;
    const leftKnown = left.ransomware === 'Known' ? 1 : 0;
    const rightKnown = right.ransomware === 'Known' ? 1 : 0;
    return (
      (SEVERITY_RANK[right.severity] || 0) -
        (SEVERITY_RANK[left.severity] || 0) ||
      (right.epss ?? -1) - (left.epss ?? -1) ||
      rightKnown - leftKnown ||
      addedTime(right) - addedTime(left)
    );
  });
  return rows;
}

/** Colour for a CVSS severity word. Unknown stays neutral. */
export function severityColor(severity) {
  return (
    {
      CRITICAL: '#c73e3a',
      HIGH: '#e07a3d',
      MEDIUM: '#c4a035',
      LOW: '#2f8f6b',
    }[severity] || '#8aa0b8'
  );
}
