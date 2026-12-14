import test from 'node:test';
import assert from 'node:assert/strict';
import { isIndustrialControl, rankKev } from './kevRank.js';

const rows = [
  {
    cveId: 'CVE-2020-0001',
    vendor: 'Example',
    product: 'Web app',
    dateAdded: '2020-01-01',
    ransomware: 'Unknown',
  },
  {
    cveId: 'CVE-2024-0002',
    vendor: 'Siemens',
    product: 'SIMATIC S7-1500 PLC',
    dateAdded: '2024-06-01',
    ransomware: 'Known',
  },
  {
    cveId: 'CVE-2023-0003',
    vendor: 'Other',
    product: 'Router',
    dateAdded: '2023-03-01',
    ransomware: 'Unknown',
  },
];

test('industrial control products are flagged from the vendor or product name', () => {
  assert.equal(isIndustrialControl('Siemens', 'SIMATIC S7-1500 PLC'), true);
  assert.equal(isIndustrialControl('Example', 'Web app'), false);
});

test('severity sort puts the highest CVSS first and flags the PLC', () => {
  const ranked = rankKev(rows, {
    'CVE-2020-0001': { cvss: 9.8, severity: 'CRITICAL', epss: 0.1 },
    'CVE-2024-0002': { cvss: 7.5, severity: 'HIGH', epss: 0.8 },
    'CVE-2023-0003': { cvss: 9.8, severity: 'CRITICAL', epss: 0.4 },
  });
  assert.deepEqual(
    ranked.map((row) => row.cveId),
    ['CVE-2023-0003', 'CVE-2020-0001', 'CVE-2024-0002'],
  );
  assert.equal(ranked[2].industrial, true);
  assert.equal(ranked[2].epss, 0.8);
});

test('exploit-odds sort uses EPSS, and newest uses the date added', () => {
  const scores = {
    'CVE-2020-0001': { cvss: 9.8, severity: 'CRITICAL', epss: 0.1 },
    'CVE-2024-0002': { cvss: 7.5, severity: 'HIGH', epss: 0.8 },
    'CVE-2023-0003': { cvss: 4, severity: 'MEDIUM', epss: 0.5 },
  };
  assert.equal(rankKev(rows, scores, 'exploit')[0].cveId, 'CVE-2024-0002');
  assert.equal(rankKev(rows, scores, 'newest')[0].cveId, 'CVE-2024-0002');
});

test('rows without a score sort after scored rows', () => {
  const ranked = rankKev(rows, {
    'CVE-2023-0003': { cvss: 5, severity: 'MEDIUM', epss: 0.2 },
  });
  assert.equal(ranked[0].cveId, 'CVE-2023-0003');
  assert.equal(ranked[1].cvss, null);
});
