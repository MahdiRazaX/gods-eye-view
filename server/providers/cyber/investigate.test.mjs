import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyInvestigate,
  createInvestigateProvider,
} from './investigate.js';

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get() { return null; } },
    async text() {
      return JSON.stringify(body);
    },
    body: { cancel() {} },
  };
}

test('a bare CVE number, address, name and hash are told apart', () => {
  assert.deepEqual(classifyInvestigate('  2025-41688 '), {
    kind: 'cve',
    value: 'CVE-2025-41688',
  });
  assert.equal(classifyInvestigate('1.1.1.1').kind, 'ip');
  assert.equal(classifyInvestigate('Example.COM').value, 'example.com');
  assert.equal(
    classifyInvestigate('a'.repeat(64)).kind,
    'hash',
  );
  assert.equal(classifyInvestigate('Northwind Clinic').kind, 'organisation');
  assert.equal(classifyInvestigate(''), null);
});

test('an address investigation keeps going when a keyed source is missing', async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    if (url.includes('rdap.org/ip/'))
      return jsonResponse({
        name: 'Example Net',
        country: 'US',
        startAddress: '1.1.1.0',
        endAddress: '1.1.1.255',
      });
    if (url.includes('dns-query'))
      return jsonResponse({
        Answer: [{ type: 12, data: 'one.one.one.one.' }],
      });
    if (url.includes('ipwho.is'))
      return jsonResponse({
        success: true,
        city: 'Research',
        country: 'Australia',
        latitude: -27.47,
        longitude: 153.02,
        connection: { asn: 13335, org: 'Cloudflare' },
      });
    throw new Error(`unexpected ${url}`);
  };
  const provider = createInvestigateProvider({
    fetchImpl,
    now: () => 1_000,
    enrichment: {
      lookupShodanHost: async () => {
        throw Object.assign(new Error('missing_credentials'), {
          code: 'missing_credentials',
        });
      },
      lookupGreyNoise: async () => {
        throw Object.assign(new Error('missing_credentials'), {
          code: 'missing_credentials',
        });
      },
    },
    otx: {
      lookupIndicator: async () => {
        throw Object.assign(new Error('missing_credentials'), {
          code: 'missing_credentials',
        });
      },
    },
    readClaims: async () => [],
  });
  const result = await provider.lookup('1.1.1.1');
  assert.equal(result.kind, 'ip');
  assert.match(
    result.sections.find((row) => row.id === 'registration').verdict,
    /Example Net/,
  );
  assert.match(
    result.sections.find((row) => row.id === 'shodan').unavailable,
    /Shodan key/,
  );
  assert.match(
    result.sections.find((row) => row.id === 'greynoise').unavailable,
    /GreyNoise key/,
  );
  assert.match(
    result.sections.find((row) => row.id === 'otx').unavailable,
    /OTX key/,
  );
  const dns = result.sections.find((row) => row.id === 'dns');
  assert.equal(dns.pivots[0].value, 'one.one.one.one');
  assert.equal(result.location.approximate, true);
  assert.equal(result.location.precision, 'ip-network');
  assert.match(result.location.note, /not a device/);
  const again = await provider.lookup('1.1.1.1');
  assert.equal(again.cached, true);
  assert.equal(calls.length, 3);
});

test('a dead certificate source does not hide the name servers', async () => {
  const provider = createInvestigateProvider({
    fetchImpl: async (url) => {
      if (url.includes('crt.sh')) throw new Error('down');
      if (url.includes('dns-query') && url.includes('type=A'))
        return jsonResponse({ Answer: [{ type: 1, data: '93.184.216.34' }] });
      if (url.includes('dns-query')) return jsonResponse({ Answer: [] });
      if (url.includes('rdap.org/domain/'))
        return jsonResponse({ name: 'example.com' });
      throw new Error(url);
    },
    now: () => 5_000,
    readClaims: async () => [
      {
        victim: 'Other',
        domain: 'elsewhere.example',
        country: 'US',
        group: 'Test',
      },
    ],
  });
  const result = await provider.lookup('example.com');
  assert.match(
    result.sections.find((row) => row.id === 'certificates').unavailable,
    /did not answer/,
  );
  assert.equal(
    result.sections.find((row) => row.id === 'dns').pivots[0].value,
    '93.184.216.34',
  );
  assert.match(
    result.sections.find((row) => row.id === 'ransomware').verdict,
    /No matching claim/,
  );
});

test('a vulnerability investigation names the known-exploited entry', async () => {
  const provider = createInvestigateProvider({
    fetchImpl: async () => {
      throw new Error('no network');
    },
    now: () => 9_000,
    findKev: (id) =>
      id === 'CVE-2025-41688'
        ? { product: 'Widget', dueDate: '2026-01-02', ransomware: 'Unknown' }
        : null,
    scores: {
      lookupScores: async () => ({
        scores: {
          'CVE-2025-41688': { cvss: 9.8, severity: 'CRITICAL', epss: 0.42 },
        },
      }),
    },
    otx: { lookupIndicator: async () => null },
  });
  const result = await provider.lookup('2025-41688');
  assert.equal(result.kind, 'cve');
  assert.match(
    result.sections.find((row) => row.id === 'kev').verdict,
    /Widget/,
  );
  assert.match(
    result.sections.find((row) => row.id === 'scores').verdict,
    /9\.8/,
  );
  assert.match(
    result.sections.find((row) => row.id === 'otx').unavailable,
    /OTX key/,
  );
});
