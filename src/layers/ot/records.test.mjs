import test from 'node:test';
import assert from 'node:assert/strict';
import {
  addressFact,
  capSites,
  matchAdvisory,
  matchClaim,
  otSite,
  publishedAddress,
  withClaims,
} from './records.js';

test('a street address is shown and a city alone is not an address', () => {
  assert.deepEqual(
    publishedAddress({
      street: '5000 Overlook Ave SW',
      city: 'Washington',
      region: 'DC',
      postal: '20372',
    }),
    {
      address: '5000 Overlook Ave SW, Washington, DC, 20372',
      place: 'Washington, DC, 20372',
    },
  );
  assert.deepEqual(
    publishedAddress({ city: 'Ponoka', region: 'Alberta', postal: 'T5J 1R8' }),
    { address: null, place: 'Ponoka, Alberta, T5J 1R8' },
  );
});

test('a site without a point is dropped', () => {
  assert.equal(otSite({ name: 'Nowhere', kind: 'power' }), null);
  const site = otSite({
    name: 'Blue Plains',
    kind: 'water',
    source: 'epa-wastewater',
    country: 'US',
    latitude: 38.82,
    longitude: -77.03,
    street: '5000 Overlook Ave SW',
    city: 'Washington',
    region: 'DC',
    postal: '20372',
  });
  assert.equal(site.address.startsWith('5000 Overlook'), true);
});

test('a claim matches only the same country, a critical sector and a shared name', () => {
  const plant = otSite({
    name: 'Horizon Energy Station',
    kind: 'power',
    country: 'US',
    latitude: 40,
    longitude: -75,
  });
  const claims = [
    { id: 'a', victim: 'Horizon Energy LLC', country: 'US', sector: 'Energy' },
    { id: 'b', victim: 'Horizon Energy', country: 'CA', sector: 'Energy' },
    { id: 'c', victim: 'Horizon Retail', country: 'US', sector: 'Retail' },
    { id: 'd', victim: 'Other Power', country: 'US', sector: 'Energy' },
  ];
  assert.equal(matchClaim(plant, claims).id, 'a');
  const marked = withClaims([plant], claims);
  assert.equal(marked[0].claimId, 'a');
  assert.equal(marked[0].claimGroup, null);
});

test('an operator name can match a claim, and an advisory title can match a plant', () => {
  const plant = otSite({
    name: 'Beaver Creek',
    operator: 'Horizon Energy',
    kind: 'power',
    source: 'eia',
    country: 'US',
    latitude: 40,
    longitude: -75,
  });
  assert.equal(
    matchClaim(plant, [
      { id: 'a', victim: 'Horizon Energy LLC', country: 'US', sector: 'Utilities' },
    ]).id,
    'a',
  );
  assert.equal(plant.sourceUrl.includes('eia.gov'), true);
  const advisory = matchAdvisory(plant, [
    { title: 'ICS Advisory for Horizon controllers', url: 'https://www.cisa.gov/example' },
  ]);
  assert.match(advisory.title, /Horizon/);
  assert.equal(
    addressFact({ source: 'wser', address: null, place: 'Ponoka, Alberta' }).kind,
    'wser',
  );
});

test('a shared word like river does not mark a different organisation', () => {
  const plant = otSite({
    name: 'Crystal River',
    operator: 'Duke Energy',
    kind: 'power',
    source: 'eia',
    country: 'US',
    latitude: 28.9,
    longitude: -82.7,
  });
  assert.equal(
    matchClaim(plant, [
      {
        victim: 'Escambia River Electric Cooperative',
        country: 'US',
        sector: 'Energy',
      },
    ]),
    null,
  );
  assert.equal(
    publishedAddress({ street: 'n/a', city: 'Grand Coulee', region: 'Washington' })
      .address,
    null,
  );
});

test('larger plants are kept when the view is capped', () => {
  const sites = [
    otSite({ name: 'Small', kind: 'power', latitude: 1, longitude: 1, capacityMw: 2 }),
    otSite({ name: 'Large', kind: 'power', latitude: 1, longitude: 2, capacityMw: 800 }),
  ];
  assert.equal(capSites(sites, 1)[0].name, 'Large');
});
