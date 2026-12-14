import test from 'node:test';
import assert from 'node:assert/strict';
import {
  addWatch,
  caseMarkdown,
  caseReportHtml,
  createCase,
  exportCaseJson,
  importCaseJson,
  loadCaseStore,
  pinItem,
  unseenMatches,
  markMatchSeen,
  saveCaseStore,
} from './cyberCases.js';

function memory() {
  const bag = new Map();
  return {
    getItem: (key) => (bag.has(key) ? bag.get(key) : null),
    setItem: (key, value) => bag.set(key, String(value)),
  };
}

test('a case keeps a snapshot and can move to another browser as JSON', () => {
  const store = loadCaseStore(memory());
  createCase(store, 'North grid', 1_000);
  pinItem(
    store,
    {
      kind: 'ip',
      title: '1.1.1.1',
      source: 'Investigate',
      lines: ['Registered to Example Net'],
      location: {
        latitude: -27.47,
        longitude: 153.02,
        label: 'Brisbane',
        approximate: true,
      },
    },
    2_000,
  );
  pinItem(
    store,
    {
      kind: 'ransomware',
      title: 'Northwind Clinic',
      source: 'ransomware.live',
      caveat: 'Unverified claim',
      lines: ['Sector: Healthcare', 'Country: US'],
    },
    3_000,
  );
  const saved = memory();
  saveCaseStore(saved, store);
  const again = loadCaseStore(saved);
  assert.equal(again.cases[0].items.length, 2);
  assert.match(again.cases[0].items[0].snapshot[0], /Example Net/);
  assert.equal(again.cases[0].items[0].location.approximate, true);
  const raw = exportCaseJson(again);
  const other = loadCaseStore(memory());
  const imported = importCaseJson(other, raw, 4_000);
  assert.equal(imported.name, 'North grid');
  assert.equal(imported.items.length, 2);
  assert.match(caseMarkdown(imported), /unverified claims/i);
  assert.match(caseMarkdown(imported), /approximate location/i);
  assert.match(caseReportHtml(imported, ''), /Unverified claim/);
  assert.match(caseReportHtml(imported), /<h1>North grid<\/h1>/);
});

test('Canada plus energy matches a claim, and a seen match stays quiet', () => {
  const store = loadCaseStore(memory());
  addWatch(store, 'Canada + energy', 'keyword', 1_000);
  addWatch(store, '2025-41688', 'cve', 1_100);
  const feeds = [
    {
      source: 'ransomware.live',
      records: [
        {
          id: 'ca1',
          title: 'Hydro One',
          country: 'CA',
          countryName: 'Canada',
          sector: 'Energy',
        },
        {
          id: 'us1',
          title: 'Other Clinic',
          countryName: 'United States',
          sector: 'Healthcare',
        },
      ],
    },
    {
      source: 'CISA KEV',
      records: [{ id: 'cve', title: 'Widget', cve: 'CVE-2025-41688' }],
    },
  ];
  const first = unseenMatches(store, feeds);
  assert.equal(first.length, 2);
  const canada = first.find((row) => /Canada \+ energy/.test(row.reason));
  const cve = first.find((row) => /CVE-2025-41688/.test(row.reason));
  assert.ok(canada);
  assert.match(cve.title, /Widget/);
  markMatchSeen(store, canada.id);
  const second = unseenMatches(store, feeds);
  assert.equal(second.length, 1);
  assert.match(second[0].title, /Widget/);
});
