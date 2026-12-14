import '../../testSupport/registerDom.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { bindFakeDraw } from '../../testSupport/fakeDrawPort.mjs';
import { createOtLayer } from './index.js';

function rig() {
  const canvas = document.createElement('canvas');
  document.body.append(canvas);
  const viewer = { canvas };
  const { draw, unbind } = bindFakeDraw(viewer, {
    camera: {
      on: () => () => {},
      viewRectangle: () => ({ west: -80, south: 38, east: -70, north: 42 }),
    },
  });
  return { viewer, draw, unbind, input: () => ({ onClick() {} }) };
}

const sites = [
  {
    id: 'blue',
    name: 'Blue Plains',
    kind: 'water',
    source: 'epa-wastewater',
    country: 'US',
    latitude: 38.8,
    longitude: -77,
    address: '5000 Overlook Ave SW, Washington, DC, 20372',
    place: 'Washington, DC, 20372',
    claimId: null,
  },
  {
    id: 'town',
    name: 'Town Plant',
    kind: 'water',
    source: 'wser',
    country: 'CA',
    latitude: 52.6,
    longitude: -113.5,
    address: null,
    place: 'Ponoka, Alberta, T5J 1R8',
    operator: 'Town',
    capacityMw: 1,
    claimId: 'claim-1',
    claimSector: 'Energy',
  },
];

test('a card shows a published street and says when none was published', async () => {
  const { viewer, draw, unbind, input } = rig();
  const layer = createOtLayer({
    source: {
      getSnapshot: async () => ({
        sites,
        counts: { 'epa-wastewater': 1, wser: 1 },
        advisories: [{ title: 'ICS Advisory: Example PLC', date: '2024-01-01' }],
      }),
    },
    input,
  });
  layer.init(viewer, { panel: { invalidate() {} } });
  layer.enable();
  assert.equal(await layer.update(), true);
  assert.equal(draw.records('ot-infrastructure:sites').length, 2);
  layer.setParams({ select: 'blue' });
  assert.match(layer.getRowControls().info, /5000 Overlook Ave SW/);
  layer.setParams({ select: 'town' });
  const card = document.getElementById('ot-site-card');
  assert.match(card.textContent, /Canadian wastewater file/);
  assert.match(card.textContent, /Ponoka, Alberta/);
  assert.match(card.textContent, /not proof/);
  assert.match(card.textContent, /Operator Town/);
  assert.match(layer.getRowControls().info, /Canadian wastewater file/);
  layer.setParams({ water: false });
  assert.equal(draw.records('ot-infrastructure:sites').length, 0);
  assert.equal(layer.recordIdForPick(), null);
  unbind();
});
