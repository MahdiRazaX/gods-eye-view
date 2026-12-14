import '../../testSupport/registerDom.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { bindFakeDraw } from '../../testSupport/fakeDrawPort.mjs';
import * as picking from '../../data/pickRegistry.js';
import { createRansomwareVictimsLayer } from './index.js';

const NOW = Date.parse('2026-12-14T12:00:00Z');

function claim(extra) {
  return {
    id: extra.id,
    postedAt: Date.parse(extra.postedAt),
    country: extra.country,
    sector: extra.sector,
    group: extra.group,
    victim: extra.victim,
  };
}

const CLAIMS = [
  claim({
    id: 'us1',
    postedAt: '2026-12-14T01:00:00Z',
    country: 'US',
    sector: 'Healthcare',
    group: 'LockBit',
    victim: 'Northwind Clinic',
  }),
  claim({
    id: 'us2',
    postedAt: '2026-12-13T08:00:00Z',
    country: 'US',
    sector: 'Education',
    group: 'Rhysida',
    victim: 'Harbour School',
  }),
  claim({
    id: 'de1',
    postedAt: '2026-12-12T08:00:00Z',
    country: 'DE',
    sector: 'Healthcare',
    group: 'LockBit',
    victim: 'Nord Klinik',
  }),
];

function harness(answers) {
  const queue = Array.isArray(answers) ? [...answers] : [answers];
  const viewer = {};
  const { draw } = bindFakeDraw(viewer);
  let pick = null;
  const clicks = [];
  const layer = createRansomwareVictimsLayer({
    now: () => NOW,
    scheduleFrame: () => () => {},
    picking,
    input: () => ({
      onClick(callback) {
        clicks.push(callback);
        return () => {};
      },
    }),
    source: {
      async getSnapshot() {
        const next = queue.length ? queue.shift() : queue[0];
        if (next instanceof Error) throw next;
        return next;
      },
    },
  });
  layer.init(viewer, { panel: { invalidate() {} } });
  return {
    layer,
    draw,
    click() {
      clicks[0]({
        topHit: pick ? { id: pick, surface: false } : null,
      });
    },
    pick(id) {
      pick = id;
    },
  };
}

test('dots grow with the number of claims, and names stay hidden until a row is opened', async () => {
  const { layer, draw, click, pick } = harness({
    claims: CLAIMS,
    unplaced: 1,
    fetchedAt: NOW,
    stale: false,
  });
  layer.enable();
  assert.equal(await layer.update(), true);
  const dots = draw.set('ransomware-victims:dots');
  assert.equal(dots.items.size, 3);
  const first = dots.items.get('ransom:us1');
  const second = dots.items.get('ransom:us2');
  assert.notEqual(first.pos.x, second.pos.x);
  const hidden = JSON.stringify(layer.getRowControls());
  assert.equal(hidden.includes('Northwind Clinic'), false);
  assert.equal(hidden.includes('Harbour School'), false);
  assert.match(hidden, /unverified claims posted by criminal groups/i);
  assert.match(hidden, /Tap a country/);
  assert.match(hidden, /Some claims had no country/);

  pick('ransom:us1');
  click();
  const open = layer.getRowControls();
  assert.equal(open.list.items.length, 2);
  assert.equal(
    open.list.items.some((item) => item.text.includes('Northwind')),
    false,
  );
  const shown = open.list.items.find((item) => item.id === 'us1');
  assert.equal(shown.note, 'Northwind Clinic');
  const card = document.getElementById('ransom-victim-card');
  assert.match(card.textContent, /Northwind Clinic/);
  assert.match(card.textContent, /Healthcare/);
  assert.match(card.textContent, /1 of 2/);
  assert.match(card.textContent, /No city was published/);
  assert.match(card.textContent, /unverified claims/i);
  layer.setParams({ reveal: shown.id });
  assert.equal(
    layer.getRowControls().list.items[1].text.includes('Harbour'),
    false,
  );
  assert.match(
    layer.getRowControls().list.items.find((item) => item.id === 'us1').note,
    /Show name/,
  );

  layer.setParams({ sector: 'education' });
  assert.equal(draw.set('ransomware-victims:dots').items.size, 1);
  assert.equal(layer.getStats().count, 1);

  layer.setParams({ window: '24h', sector: 'all' });
  assert.equal(layer.getStats().count, 1);
  assert.deepEqual(layer.getParams(), { window: '24h', sector: 'all' });
  layer.destroy();
});

test('a failed feed with nothing saved says so, and a later failure keeps the dots as stale', async () => {
  const empty = harness(new Error('down'));
  empty.layer.enable();
  assert.equal(await empty.layer.update(), false);
  assert.match(empty.layer.getRowControls().info, /unavailable right now/);
  assert.equal(empty.layer.getStats().error.includes('unavailable'), true);
  assert.equal(empty.draw.set('ransomware-victims:dots').items.size, 0);
  empty.layer.destroy();

  const saved = harness([
    { claims: CLAIMS, unplaced: 0, fetchedAt: NOW - 1000, stale: false },
    new Error('down'),
  ]);
  saved.layer.enable();
  assert.equal(await saved.layer.update(), true);
  assert.equal(await saved.layer.update(), false);
  assert.equal(saved.layer.getStats().stale, true);
  assert.match(saved.layer.getRowControls().info, /saved claims/);
  assert.equal(saved.layer.getStats().count, 3);
  saved.layer.destroy();
});
