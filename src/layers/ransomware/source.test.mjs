import test from 'node:test';
import assert from 'node:assert/strict';
import { createRansomwareVictimsSource } from './source.js';

test('the source reads the same-origin list and refuses a bad body', async () => {
  const postedAt = Date.parse('2026-12-13T21:26:35.717Z');
  const source = createRansomwareVictimsSource({
    fetchImpl: async (url) => {
      assert.equal(url, '/api/ransomware-victims');
      return Response.json({
        fetchedAt: 10,
        stale: true,
        partial: true,
        unplaced: 2,
        claims: [
          {
            id: 'abc',
            postedAt,
            country: 'US',
            sector: 'Healthcare',
            group: 'LockBit',
            victim: 'Northwind Clinic',
            description: 'SECRET LEAK TEXT',
          },
        ],
      });
    },
  });
  const snapshot = await source.getSnapshot();
  assert.equal(snapshot.stale, true);
  assert.equal(snapshot.partial, true);
  assert.equal(snapshot.unplaced, 2);
  assert.equal(snapshot.claims[0].victim, 'Northwind Clinic');
  assert.equal(JSON.stringify(snapshot).includes('SECRET LEAK'), false);

  const broken = createRansomwareVictimsSource({
    fetchImpl: async () => Response.json({ nope: true }),
  });
  await assert.rejects(
    () => broken.getSnapshot(),
    /Malformed ransomware victims snapshot/,
  );
});
