import test from 'node:test';
import assert from 'node:assert/strict';
import { bindFakeDraw } from '../../testSupport/fakeDrawPort.mjs';
import { createCyberLayer } from './index.js';

function rig() {
  const viewer = { canvas: {} };
  const { draw, unbind } = bindFakeDraw(viewer, {
    camera: {
      on: () => () => {},
      viewRectangle: () => ({
        west: -75.1,
        south: 39.9,
        east: -74.9,
        north: 40.1,
      }),
    },
  });
  let handler = null;
  return {
    viewer,
    draw,
    unbind,
    input() {
      return {
        onClick(fn) {
          handler = fn;
          return () => {
            if (handler === fn) handler = null;
          };
        },
      };
    },
    click(id, position = { x: 1, y: 1 }) {
      handler?.({ topHit: { id }, position });
    },
  };
}

const radar = {
  provider: 'cloudflare-radar',
  fetchedAt: '2026-09-20T01:00:00Z',
  stale: false,
  observations: [
    {
      id: 'cloudflare-radar:origin:US',
      category: 'layer7-attack-origin',
      provider: 'cloudflare-radar',
      locationName: 'United States',
      locationCode: 'US',
      latitude: 39.8,
      longitude: -98.6,
      geographicPrecision: 'country',
      geographicMethod: 'Country reference',
      geographicProvenance: 'United States; aggregate',
      share: 5,
      rank: 1,
      windowStart: '2026-09-19T00:00:00Z',
      windowEnd: '2026-09-20T00:00:00Z',
      detail: 'Country aggregate only',
    },
    {
      id: 'cloudflare-radar:target:US',
      category: 'layer7-attack-target',
      provider: 'cloudflare-radar',
      locationName: 'United States',
      locationCode: 'US',
      latitude: 39.8,
      longitude: -98.6,
      geographicPrecision: 'country',
      geographicMethod: 'Country reference',
      geographicProvenance: 'United States; aggregate',
      share: 7,
      rank: 2,
      windowStart: '2026-09-19T00:00:00Z',
      windowEnd: '2026-09-20T00:00:00Z',
      detail: 'Country aggregate only',
    },
  ],
  flows: [
    {
      id: 'cloudflare-radar:flow:US:CA',
      provider: 'cloudflare-radar',
      origin: {
        code: 'US',
        name: 'United States',
        latitude: 39.8,
        longitude: -98.6,
      },
      target: { code: 'CA', name: 'Canada', latitude: 56.1, longitude: -106.3 },
      share: 2.4,
      rank: 1,
      windowStart: '2026-09-19T00:00:00Z',
      windowEnd: '2026-09-20T00:00:00Z',
      geographicMethod: 'Country reference coordinates',
      geographicProvenance: 'Cloudflare Radar country-level pair',
    },
  ],
};
const dshield = {
  provider: 'dshield',
  fetchedAt: '2026-09-20T01:00:00Z',
  stale: false,
  observations: [
    {
      id: 'dshield:top-ip:1:192.0.2.1',
      provider: 'dshield',
      category: 'reported-top-source-ip',
      indicator: { type: 'ipv4', value: '192.0.2.1' },
      rank: 1,
      hostname: null,
    },
  ],
  ports: [{ rank: 1, port: 443, protocol: 'tcp', label: 'https' }],
  notice: 'not a blocklist',
};
const kev = {
  provider: 'cisa-kev',
  attribution: 'CISA Known Exploited Vulnerabilities Catalog',
  catalogVersion: '2026.09.23',
  dateReleased: '2026-09-23T12:51:35.821Z',
  fetchedAt: '2026-09-23T13:00:00.000Z',
  stale: false,
  count: 1,
  vulnerabilities: [
    {
      cveId: 'CVE-2024-12345',
      vendor: 'Example Vendor',
      product: 'Example Product',
      name: 'Example vulnerability',
      dateAdded: '2026-09-22',
      shortDescription: 'Example description.',
      requiredAction: 'Apply the vendor update.',
      dueDate: '2026-10-01',
      ransomware: 'Unknown',
      forensicTriage: false,
      notes: null,
      cwes: [],
    },
  ],
};
const ioda = {
  provider: 'ioda',
  fetchedAt: '2026-09-23T13:00:00.000Z',
  stale: false,
  attribution: 'IODA · Georgia Tech Internet Intelligence Lab',
  windowHours: 24,
  events: [],
  countries: [],
};

test('renders Radar aggregates only and keeps DShield in the non-geographic row list', async () => {
  const host = rig();
  const layer = createCyberLayer({
    input: host.input,
    source: {
      getRadarSnapshot: async () => radar,
      getDshieldSnapshot: async () => dshield,
      getKevSnapshot: async () => kev,
      getIodaSnapshot: async () => ioda,
    },
  });
  layer.init(host.viewer);
  layer.enable();
  assert.equal(await layer.update(), true);
  const rows = layer.getRowControls();
  assert.equal(layer.getStats().count, 3);
  const flowSegments = host.draw.records('cyber:flows');
  assert.equal(flowSegments.length, 1);
  assert.equal(flowSegments[0].meta.heights[0], 0);
  assert.equal(flowSegments[0].widthPx, 4);
  assert.equal(flowSegments[0].meta.heights.at(-1), 0);
  assert.ok(Math.max(...flowSegments[0].meta.heights) > 1_000_000);
  assert.equal(rows.list.items.length, 4);
  assert.ok(
    rows.list.items.some((row) => row.text.includes('no geographic data')),
  );
  assert.equal(
    layer.getAnalystRecords().find((row) => row.provider === 'dshield')
      .latitude,
    undefined,
  );
  const rendered = layer.getStats();
  assert.equal(rendered.count, 3);
  assert.match(rendered.countLabel, /2 Radar countries · 1 flows/);
  const flow = layer.getThreatIntelState().selectedRadar;
  assert.equal(flow, null);
  layer.destroy();
  host.unbind();
});

test('Radar map selection reports marker and paired-flow context and clears on disable', async () => {
  const host = rig();
  const states = [];
  const layer = createCyberLayer({
    input: host.input,
    source: {
      getRadarSnapshot: async () => radar,
      getDshieldSnapshot: async () => dshield,
      getKevSnapshot: async () => kev,
      getIodaSnapshot: async () => ioda,
    },
  });
  layer.init(host.viewer);
  layer.setThreatIntelListener((state) => states.push(state));
  layer.enable();
  await layer.update();
  host.click('cyber:location:US', { x: 10, y: 20 });
  assert.equal(states.at(-1).selectedRadar.type, 'location');
  assert.equal(states.at(-1).selectedRadar.locationName, 'United States');
  assert.deepEqual(
    states.at(-1).selectedRadar.roles.map((role) => role.role),
    ['origin', 'target'],
  );
  host.click('cyber-flow:cloudflare-radar:flow:US:CA', { x: 10, y: 20 });
  assert.equal(states.at(-1).selectedRadar.type, 'flow');
  assert.equal(states.at(-1).selectedRadar.target.name, 'Canada');
  layer.disable();
  assert.equal(states.at(-1).enabled, false);
  assert.equal(states.at(-1).selectedRadar, null);
  layer.destroy();
  host.unbind();
});

test('IODA country events map to explicit country reference points and show details on click', async () => {
  const iodaFixture = {
    ...ioda,
    events: [
      {
        id: 'ioda:event:US:bgp:bgp:1790000000',
        countryCode: 'US',
        countryName: 'United States',
        datasource: 'bgp',
        method: 'bgp',
        startedAt: '2026-09-22T00:00:00.000Z',
        durationSeconds: 3600,
        overlapsWindow: true,
      },
    ],
    countries: [
      {
        id: 'ioda:country:US',
        countryCode: 'US',
        countryName: 'United States',
        eventCount: 1,
        latestEventAt: '2026-09-22T00:00:00.000Z',
        datasources: ['bgp'],
        latitude: 39.8,
        longitude: -98.6,
        geographicPrecision: 'country-reference',
        geographicMethod: 'Natural Earth country label point',
        geographicProvenance:
          'United States country reference; outage scope supplied at country level by IODA.',
      },
    ],
  };
  const host = rig();
  let state;
  const layer = createCyberLayer({
    input: host.input,
    source: {
      getRadarSnapshot: async () => radar,
      getDshieldSnapshot: async () => dshield,
      getKevSnapshot: async () => kev,
      getIodaSnapshot: async () => iodaFixture,
    },
  });
  layer.init(host.viewer);
  layer.setThreatIntelListener((value) => {
    state = value;
  });
  layer.enable();
  await layer.update();
  const marker = host.draw
    .records('cyber:ioda')
    .find((item) => item.id === 'cyber-ioda:US');
  assert.equal(marker.meta.geographicPrecision, 'country-reference');
  host.click(marker.id);
  assert.equal(state.selectedIoda.type, 'ioda-country');
  assert.equal(state.selectedIoda.geographicPrecision, 'country-reference');
  assert.match(state.selectedIoda.geographicProvenance, /country reference/i);
  assert.equal(state.selectedIoda.events[0].datasource, 'bgp');
  layer.setParams({ iodaEnabled: false });
  assert.equal(host.draw.records('cyber:ioda').length, 0);
  assert.equal(layer.getParams().iodaEnabled, false);
  layer.destroy();
  host.unbind();
});

test('Shodan area search uses the visible map radius, renders devices, and exposes selected device details', async () => {
  const host = rig();
  let receivedArea;
  const device = {
    provider: 'shodan',
    ip: '8.8.4.4',
    latitude: 37.751,
    longitude: -97.822,
    organization: 'Example Org',
    services: [
      {
        port: 443,
        transport: 'tcp',
        product: 'HTTPS',
        vulnerabilities: ['CVE-2024-12345'],
      },
    ],
    hostnames: ['example.net'],
    domains: [],
    geographicPrecision: 'network-approximate',
    geographicMethod: 'IPwho.is IP geolocation',
    geographicProvenance:
      'Approximate IP network position; not a device location.',
    attribution: 'Shodan',
    fetchedAt: '2026-09-20T01:00:00Z',
  };
  const layer = createCyberLayer({
    input: host.input,
    source: {
      getRadarSnapshot: async () => radar,
      getDshieldSnapshot: async () => dshield,
      getKevSnapshot: async () => kev,
      getIodaSnapshot: async () => ioda,
      searchShodanArea: async (area) => {
        receivedArea = area;
        return {
          provider: 'shodan',
          query: 'geo:40.0000,-75.0000,20',
          page: 1,
          pageLimit: 3,
          pageSize: 100,
          total: 2,
          fetchedAt: '2026-09-20T01:00:00Z',
          attribution: 'Shodan',
          matches: [device, { ...device, ip: '8.8.8.8' }],
        };
      },
    },
  });
  const states = [];
  layer.init(host.viewer);
  layer.setThreatIntelListener((state) => states.push(state));
  layer.enable();
  await layer.update();
  await layer.getThreatIntelState().onShodanAreaSearch();
  assert.ok(Math.abs(receivedArea.latitude - 40) < 1e-9);
  assert.ok(Math.abs(receivedArea.longitude + 75) < 1e-9);
  assert.ok(receivedArea.radiusKm > 10 && receivedArea.radiusKm < 20);
  const markers = host.draw.records('cyber:shodan');
  const entity = markers.find((item) => item.id === 'cyber-shodan:8.8.4.4');
  const secondEntity = markers.find(
    (item) => item.id === 'cyber-shodan:8.8.8.8',
  );
  assert.notEqual(entity.meta.longitude, device.longitude);
  assert.notEqual(entity.meta.longitude, secondEntity.meta.longitude);
  const connector = host.draw
    .records('cyber:shodan-links')
    .find((item) => item.id === 'cyber-shodan-link:8.8.4.4');
  assert.ok(connector);
  assert.equal(connector.clampTo, 'both');
  assert.equal(connector.mode, 'geodesic');
  host.click(entity.id);
  assert.equal(states.at(-1).selectedShodan.ip, '8.8.4.4');
  assert.ok(states.at(-1).selectedShodan.visualOffsetMeters > 0);
  assert.equal(
    states.at(-1).selectedShodan.kevMatches[0].cveId,
    'CVE-2024-12345',
  );
  assert.equal(states.at(-1).selectedRadar, null);
  layer.destroy();
  host.unbind();
});

test('provider errors remain isolated and provider toggles remove their records', async () => {
  const host = rig();
  let radarCalls = 0;
  const layer = createCyberLayer({
    input: host.input,
    source: {
      getRadarSnapshot: async () => {
        radarCalls++;
        throw new Error('Radar offline');
      },
      getDshieldSnapshot: async () => dshield,
      getKevSnapshot: async () => kev,
      getIodaSnapshot: async () => ioda,
    },
  });
  layer.init(host.viewer);
  layer.enable();
  assert.equal(await layer.update(), true);
  assert.equal(layer.getStats().dshieldCount, 1);
  assert.equal(layer.getStats().keyRequired, false);
  assert.equal(layer.getStats().error, null);
  layer.setParams({ dshieldEnabled: false });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(layer.getParams().dshieldEnabled, false);
  layer.disable();
  assert.equal(radarCalls, 2);
  layer.destroy();
  host.unbind();
});
