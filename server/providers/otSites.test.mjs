import test from 'node:test';
import assert from 'node:assert/strict';
import {
  advisoriesFromXml,
  mapEia,
  mapEpa,
  mapNrcan,
  mapOsm,
  mapWserRows,
  selectForView,
} from './otSites.js';

test('EIA and EPA keep a published street, and WSER does not invent one', () => {
  const plant = mapEia({
    Plant_Name: 'Example Station',
    Plant_Code: 1,
    Street_Add: '1 Power Road',
    City: 'Austin',
    State: 'TX',
    Zip: '78701',
    Latitude: 30.2,
    Longitude: -97.7,
    Total_MW: 200,
    PrimSource: 'natural gas',
  });
  assert.equal(plant.address, '1 Power Road, Austin, TX, 78701');
  const works = mapEpa({
    CWP_NAME: 'Blue Plains',
    CWP_STREET: '5000 Overlook Ave SW',
    CWP_CITY: 'Washington',
    CWP_STATE: 'DC',
    CWP_ZIP: '20372',
    FAC_LAT: 38.8,
    FAC_LONG: -77.0,
  });
  assert.match(works.address, /5000 Overlook/);
  const wastewater = mapWserRows([
    [
      'System Name',
      'Ville/ City',
      'Province (English)',
      'Code postal/ Postal Code',
      'Latitude/ Latitude',
      'Longitude/ Longitude',
      'Owner Name',
    ],
    ['Town Plant', 'Ponoka', 'Alberta', 'T5J 1R8', '52.66', '-113.58', 'Town'],
  ]);
  assert.equal(wastewater[0].address, null);
  assert.equal(wastewater[0].place, 'Ponoka, Alberta, T5J 1R8');
  assert.equal(wastewater[0].country, 'CA');
});

test('NRCan renewable plants are tagged separately from the 100 MW set', () => {
  const site = mapNrcan(
    {
      Facility: 'Side Road',
      Address: '',
      City: 'Simcoe',
      StateProv: 'Ontario',
      Latitude: 42.8,
      Longitude: -80.3,
      Total_MW: 9.5,
    },
    'nrcan-renewable',
  );
  assert.equal(site.source, 'nrcan-renewable');
  assert.equal(site.address, null);
  assert.equal(site.place, 'Simcoe, Ontario');
});

test('OpenStreetMap uses a street tag when one was published', () => {
  const [withStreet, without] = mapOsm({
    elements: [
      {
        type: 'node',
        id: 1,
        lat: 45.5,
        lon: -73.5,
        tags: {
          man_made: 'water_works',
          name: 'Works',
          'addr:street': 'Rue Example',
          'addr:city': 'Montreal',
        },
      },
      {
        type: 'way',
        id: 2,
        center: { lat: 51.5, lon: -0.1 },
        tags: { power: 'substation', name: 'Yard' },
      },
    ],
  });
  assert.equal(withStreet.kind, 'water');
  assert.match(withStreet.address, /Rue Example/);
  assert.equal(without.kind, 'other');
  assert.equal(without.address, null);
});

test('a wide view keeps the largest plants and counts every plant in view', () => {
  const catalog = {
    eia: Array.from({ length: 41 }, (_, index) =>
      mapEia({
        Plant_Name: index === 40 ? 'Large' : `Plant ${index}`,
        Latitude: 40,
        Longitude: -75,
        Total_MW: index === 40 ? 900 : index,
      }),
    ),
  };
  const view = selectForView(catalog, {
    west: -80,
    south: 30,
    east: 10,
    north: 50,
  });
  assert.equal(view.counts.eia, 41);
  assert.equal(view.sites.length, 40);
  assert.equal(view.sites[0].name, 'Large');
});

test('ICS advisories are titles, not map points', () => {
  const items = advisoriesFromXml(
    '<rss><item><title><![CDATA[ICS Advisory: Example PLC]]></title><link>https://www.cisa.gov/example</link><pubDate>Mon, 01 Jan 2024</pubDate></item></rss>',
  );
  assert.equal(items[0].title, 'ICS Advisory: Example PLC');
  assert.match(items[0].url, /cisa\.gov/);
});
