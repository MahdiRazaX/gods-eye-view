import assert from 'node:assert/strict';
import test from 'node:test';
import { remoteAssetUrl } from './remoteAssets.js';

test('a normal build keeps bundled asset paths', () => {
  assert.equal(remoteAssetUrl('/sprites/aircraft-views.webp', false), null);
  assert.equal(remoteAssetUrl('events/bhote-koshi-2026/pre.webp', false), null);
});

test('the preview build loads omitted pictures and models from the public repo', () => {
  const sheet = remoteAssetUrl('/sprites/aircraft-views.webp?v=3', true);
  assert.equal(
    sheet,
    'https://cdn.jsdelivr.net/gh/MahdiRazaX/gods-eye-view@69301ef060c8b15b3c2eabfae87a903f620da203/public/sprites/aircraft-views.webp?v=3',
  );
  assert.match(
    remoteAssetUrl('models/iss.glb', true),
    /\/public\/models\/iss\.glb$/,
  );
  assert.match(
    remoteAssetUrl('events/bhote-koshi-2026/pre.webp', true),
    /\/public\/events\/bhote-koshi-2026\/pre\.webp$/,
  );
  assert.equal(
    remoteAssetUrl('events/bhote-koshi-2026/event.json', true),
    null,
  );
  assert.equal(remoteAssetUrl('models/fleet/aircraft/a320.glb', true), null);
});
