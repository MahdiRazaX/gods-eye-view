const KEY = 'gev:cyber-cases:v1';

const CAVEAT_CLAIM =
  'These are unverified claims posted by criminal groups. Some are false.';
const CAVEAT_PLACE =
  'An approximate location is a network point or a country reference, not a device, a person, or a street address.';

function emptyStore() {
  return { cases: [], watch: [], seen: [], activeId: '' };
}

function clean(value, max = 240) {
  const text = String(value ?? '')
    .replace(/[\u0000-\u001f<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return text.slice(0, max);
}

function idFor(prefix, now) {
  return `${prefix}-${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

/** Read the saved cases and watchlist. A broken save starts empty. */
export function loadCaseStore(storage) {
  try {
    const raw = storage?.getItem?.(KEY);
    if (!raw) return emptyStore();
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return emptyStore();
    return {
      cases: Array.isArray(parsed.cases) ? parsed.cases.slice(0, 40) : [],
      watch: Array.isArray(parsed.watch) ? parsed.watch.slice(0, 80) : [],
      seen: Array.isArray(parsed.seen) ? parsed.seen.slice(0, 400) : [],
      activeId: clean(parsed.activeId, 80),
    };
  } catch {
    return emptyStore();
  }
}

export function saveCaseStore(storage, store) {
  storage?.setItem?.(KEY, JSON.stringify(store));
  return store;
}

export function createCase(store, name, now = Date.now()) {
  const next = {
    id: idFor('case', now),
    name: clean(name, 80) || 'Untitled case',
    notes: '',
    createdAt: new Date(now).toISOString(),
    items: [],
  };
  store.cases.unshift(next);
  store.cases = store.cases.slice(0, 40);
  store.activeId = next.id;
  return next;
}

export function activeCase(store) {
  return (
    store.cases.find((item) => item.id === store.activeId) ||
    store.cases[0] ||
    null
  );
}

export function pinItem(store, draft, now = Date.now()) {
  const folder = activeCase(store) || createCase(store, 'Untitled case', now);
  const title = clean(draft?.title, 160);
  if (!title) return null;
  const item = {
    id: idFor('item', now),
    kind: clean(draft.kind, 40) || 'note',
    title,
    source: clean(draft.source, 120),
    sourceUrl: clean(draft.sourceUrl, 300),
    addedAt: new Date(now).toISOString(),
    caveat: clean(draft.caveat, 240),
    location: place(draft.location),
    snapshot: (Array.isArray(draft.lines) ? draft.lines : [])
      .map((line) => clean(line, 240))
      .filter(Boolean)
      .slice(0, 12),
  };
  if (
    folder.items.some(
      (row) => row.kind === item.kind && row.title === item.title,
    )
  )
    return item;
  folder.items.push(item);
  folder.items = folder.items.slice(0, 40);
  store.activeId = folder.id;
  return item;
}

function place(value) {
  const latitude = Number(value?.latitude);
  const longitude = Number(value?.longitude);
  if (
    !Number.isFinite(latitude) ||
    latitude < -90 ||
    latitude > 90 ||
    !Number.isFinite(longitude) ||
    longitude < -180 ||
    longitude > 180
  )
    return null;
  return {
    latitude,
    longitude,
    label: clean(value.label, 120),
    approximate: value.approximate !== false,
    note: clean(value.note, 200) || CAVEAT_PLACE,
  };
}

export function setCaseNotes(store, notes) {
  const folder = activeCase(store);
  if (!folder) return;
  folder.notes = clean(notes, 2000);
}

/** A watch phrase. "Canada + energy" must match every part. */
export function parseWatch(raw, kind = 'keyword') {
  const text = clean(raw, 120);
  if (!text) return null;
  const allowed = [
    'keyword',
    'organisation',
    'domain',
    'ip',
    'asn',
    'cve',
    'country',
    'sector',
  ];
  const chosen = allowed.includes(kind) ? kind : 'keyword';
  if (text.includes('+')) {
    const terms = text
      .split('+')
      .map((part) => clean(part, 60).toLowerCase())
      .filter((part) => part.length >= 2);
    if (terms.length < 2) return null;
    return { kind: 'combo', value: text, terms, label: text };
  }
  let value = text;
  if (chosen === 'cve') {
    const compact = text.replace(/\s+/g, '');
    if (/^\d{4}-\d{4,}$/.test(compact)) value = `CVE-${compact}`;
    else if (/^cve-\d{4}-\d{4,}$/i.test(compact)) value = compact.toUpperCase();
  }
  if (chosen === 'asn') value = `AS${text.replace(/^AS/i, '')}`.toUpperCase();
  return { kind: chosen, value, terms: [value.toLowerCase()], label: value };
}

export function addWatch(store, raw, kind, now = Date.now()) {
  const rule = parseWatch(raw, kind);
  if (!rule) return null;
  if (
    store.watch.some(
      (item) => item.kind === rule.kind && item.value === rule.value,
    )
  )
    return null;
  const saved = { ...rule, id: idFor('watch', now) };
  store.watch.unshift(saved);
  store.watch = store.watch.slice(0, 80);
  return saved;
}

function blob(record) {
  return [
    record?.title,
    record?.text,
    record?.country,
    record?.countryName,
    record?.sector,
    record?.domain,
    record?.ip,
    record?.cve,
    record?.asn,
    record?.org,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

function fieldHit(rule, record) {
  const hay = blob(record);
  if (rule.kind === 'combo' || rule.kind === 'keyword')
    return rule.terms.every((term) => hay.includes(term));
  const direct = {
    organisation: record.org || record.title,
    domain: record.domain,
    ip: record.ip,
    asn: record.asn,
    cve: record.cve,
    country: `${record.country || ''} ${record.countryName || ''}`,
    sector: record.sector,
  }[rule.kind];
  const text = String(direct || hay).toLowerCase();
  return rule.terms.every((term) => text.includes(term));
}

/** Rows the Cyber panel already has, shaped for the watchlist. */
export function feedsFromCyberState(state) {
  const feeds = [];
  const kev = state?.kevSnapshot?.vulnerabilities || [];
  if (kev.length)
    feeds.push({
      source: 'CISA KEV',
      records: kev.map((item) => ({
        id: item.cveId,
        title: item.cveId,
        cve: item.cveId,
        text: `${item.vendor || ''} ${item.product || ''} ${item.name || ''}`,
      })),
    });
  for (const provider of state?.nonGeographicProviders || []) {
    if (provider.id === 'ioda' && provider.events?.length)
      feeds.push({
        source: 'IODA',
        records: provider.events.slice(0, 40).map((event) => ({
          id: event.id || `${event.countryCode}-${event.startedAt}`,
          title: event.country_name || event.countryName || event.countryCode,
          country: event.countryCode,
          countryName: event.country_name || event.countryName,
          text: `${event.datasource || ''} ${event.method || ''}`,
        })),
      });
    if (provider.id === 'dshield')
      feeds.push({
        source: 'SANS ISC / DShield',
        records: (provider.observations || []).slice(0, 20).map((row) => ({
          id: row.indicator?.value,
          title: row.indicator?.value,
          ip: row.indicator?.value,
          domain: row.hostname || '',
        })),
      });
  }
  if (state?.radarWatch?.length)
    feeds.push({ source: 'Cloudflare Radar', records: state.radarWatch });
  if (state?.stories?.length)
    feeds.push({
      source: 'Cyber news',
      records: state.stories.map((story) => ({
        id: story.id,
        title: story.title,
        text: `${story.title} ${story.source} ${story.place?.label || ''}`,
        country: story.place?.level === 'country' ? story.place.name : '',
        countryName: story.place?.label || '',
      })),
    });
  return feeds;
}

/** Fresh feed rows that match the watchlist and have not been opened. */
export function unseenMatches(store, feeds) {
  const found = [];
  for (const rule of store.watch) {
    for (const feed of feeds || []) {
      for (const record of feed.records || []) {
        if (!fieldHit(rule, record)) continue;
        const id = `${rule.id}:${feed.source}:${record.id || record.title}`;
        if (store.seen.includes(id)) continue;
        found.push({
          id,
          ruleId: rule.id,
          reason: `${rule.label} matched ${feed.source}`,
          source: feed.source,
          title: record.title || rule.label,
          record,
        });
      }
    }
  }
  return found.slice(0, 40);
}

export function markMatchSeen(store, matchId) {
  if (!matchId || store.seen.includes(matchId)) return;
  store.seen.unshift(matchId);
  store.seen = store.seen.slice(0, 400);
}

export function exportCaseJson(store, caseId) {
  const folder =
    store.cases.find((item) => item.id === caseId) || activeCase(store);
  if (!folder) return '';
  return JSON.stringify(
    { kind: 'gev-case', version: 1, case: folder },
    null,
    2,
  );
}

export function importCaseJson(store, text, now = Date.now()) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  const folder = parsed?.case;
  if (parsed?.kind !== 'gev-case' || !clean(folder?.name, 80)) return null;
  const copy = {
    id: idFor('case', now),
    name: clean(folder.name, 80),
    notes: clean(folder.notes, 2000),
    createdAt: folder.createdAt || new Date(now).toISOString(),
    items: (Array.isArray(folder.items) ? folder.items : [])
      .slice(0, 40)
      .map((item) => ({
        id: idFor('item', now),
        kind: clean(item.kind, 40) || 'note',
        title: clean(item.title, 160),
        source: clean(item.source, 120),
        sourceUrl: clean(item.sourceUrl, 300),
        addedAt: item.addedAt || new Date(now).toISOString(),
        caveat: clean(item.caveat, 240),
        location: place(item.location),
        snapshot: (item.snapshot || [])
          .map((line) => clean(line, 240))
          .filter(Boolean)
          .slice(0, 12),
      }))
      .filter((item) => item.title),
  };
  store.cases.unshift(copy);
  store.activeId = copy.id;
  return copy;
}

function linesFor(folder) {
  const body = [
    `# ${folder.name}`,
    '',
    folder.notes ? folder.notes : 'No notes.',
    '',
    '## Items',
  ];
  for (const item of folder.items) {
    body.push(
      '',
      `### ${item.title}`,
      `- Source: ${item.source || 'not recorded'}`,
      `- Added: ${item.addedAt}`,
    );
    if (item.location)
      body.push(
        `- Place: ${item.location.label || `${item.location.latitude}, ${item.location.longitude}`}`,
      );
    for (const line of item.snapshot || []) body.push(`- ${line}`);
    if (item.caveat) body.push(`- Caveat: ${item.caveat}`);
    if (item.location?.approximate) body.push(`- Caveat: ${CAVEAT_PLACE}`);
  }
  body.push('', '## Caveats', '', CAVEAT_CLAIM, '', CAVEAT_PLACE, '');
  return body.join('\n');
}

export function caseMarkdown(folder) {
  if (!folder) return '';
  return linesFor(folder);
}

export function caseReportHtml(folder, mapUrl = '') {
  if (!folder) return '';
  const items = folder.items
    .map((item) => {
      const facts = [
        item.source ? `Source: ${escapeHtml(item.source)}` : '',
        `Added: ${escapeHtml(item.addedAt)}`,
        item.location
          ? `Place: ${escapeHtml(item.location.label || 'coordinates on file')}`
          : '',
        ...(item.snapshot || []).map((line) => escapeHtml(line)),
        item.caveat ? `Caveat: ${escapeHtml(item.caveat)}` : '',
        item.location?.approximate ? `Caveat: ${escapeHtml(CAVEAT_PLACE)}` : '',
      ].filter(Boolean);
      return `<section><h2>${escapeHtml(item.title)}</h2><ul>${facts.map((line) => `<li>${line}</li>`).join('')}</ul></section>`;
    })
    .join('');
  const map = mapUrl
    ? `<img alt="Map at the time of the report" src="${escapeHtml(mapUrl)}" />`
    : '<p>No map picture was available.</p>';
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${escapeHtml(folder.name)}</title><style>body{font:15px/1.45 Georgia,serif;color:#14202b;margin:24px;max-width:800px}h1{font-size:28px;margin:0 0 8px}img{width:100%;max-height:320px;object-fit:cover;border-radius:8px}section{margin-top:16px}li{margin:2px 0}.caveat{margin-top:24px;font-size:13px}</style></head><body><h1>${escapeHtml(folder.name)}</h1><p>${escapeHtml(folder.notes || 'No notes.')}</p>${map}${items}<div class="caveat"><p>${escapeHtml(CAVEAT_CLAIM)}</p><p>${escapeHtml(CAVEAT_PLACE)}</p></div></body></html>`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export { CAVEAT_CLAIM, CAVEAT_PLACE, KEY as CASE_STORE_KEY };
