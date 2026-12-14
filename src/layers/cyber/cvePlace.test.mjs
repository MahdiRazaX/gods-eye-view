import test from 'node:test';
import assert from 'node:assert/strict';
import { cveMapPlace, vendorAdvisoryUrl } from './cvePlace.js';

test('a vendor link is kept and a CISA link is not the vendor fix', () => {
  assert.equal(
    vendorAdvisoryUrl({
      notes: 'See https://vendor.example/fix and https://www.cisa.gov/kev',
      requiredAction: 'Apply the update.',
    }),
    'https://vendor.example/fix',
  );
  assert.equal(
    vendorAdvisoryUrl({ notes: '', requiredAction: 'Apply updates.' }),
    '',
  );
});

test('an advisory that names the CVE and the operator can be flown to', () => {
  const place = cveMapPlace('CVE-2024-1000', {
    advisories: [
      { title: 'ICS Advisory CVE-2024-1000 Horizon controllers' },
    ],
    sites: [
      {
        name: 'Beaver Creek',
        operator: 'Horizon Energy',
        latitude: 40.1,
        longitude: -75.2,
      },
    ],
  });
  assert.equal(place.name, 'Beaver Creek');
  assert.equal(
    cveMapPlace('CVE-2024-1000', {
      advisories: [{ title: 'ICS Advisory CVE-2024-1000' }],
      sites: [
        { name: 'Other Plant', operator: 'Other Co', latitude: 1, longitude: 2 },
      ],
    }),
    null,
  );
});
