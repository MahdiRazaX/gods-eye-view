import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GLOBE_CLEAR_WIDTHS,
  clearanceLane,
  discClearsPanels,
  fittedDisc,
} from './globeClearance.js';

function layout(width, height) {
  const data = {
    left: 100,
    top: 80,
    right: 380,
    bottom: height - 80,
    width: 280,
    height: height - 160,
  };
  const cyber = {
    left: 396,
    top: 72,
    right: 696,
    bottom: height - 160,
    width: 300,
    height: height - 232,
  };
  const context = {
    left: width - 340,
    top: 70,
    right: width - 16,
    bottom: height - 40,
    width: 324,
    height: height - 110,
  };
  return [data, cyber, context];
}

test('at laptop and desktop sizes the Earth disc sits clear of the side panels', () => {
  for (const width of GLOBE_CLEAR_WIDTHS) {
    for (const height of [800, 900, 1080]) {
      const boxes = layout(width, height);
      const lane = clearanceLane({ width, height }, boxes);
      assert.equal(lane.inset, true, `${width}x${height}`);
      assert.ok(discClearsPanels(lane, boxes), `${width}x${height}`);
      const disc = fittedDisc(lane);
      assert.ok(disc.cx > boxes[1].right, 'disc is right of the cyber panel');
      assert.ok(disc.cx < boxes[2].left, 'disc is left of Context');
      assert.ok(disc.cx - disc.r >= lane.left - 1);
      assert.ok(disc.cx + disc.r <= lane.right + 1);
    }
  }
});

test('a phone keeps the full view so the sheet can be dismissed', () => {
  const lane = clearanceLane({ width: 390, height: 844 }, [
    { left: 8, top: 52, right: 348, bottom: 700, width: 340, height: 648 },
  ]);
  assert.equal(lane.inset, false);
  assert.equal(lane.left, 0);
  assert.equal(lane.right, 390);
});
