import test from 'node:test';
import assert from 'node:assert/strict';
import {
  claimPoint,
  claimsWithin,
  normalizeRansomCountry,
  parseRansomVictim,
  parseRansomVictims,
  publishedDomain,
  ransomMarkerPixelSize,
  ransomMonths,
  summarizeRansomClaims,
} from './records.js';

const NOW = Date.parse('2026-12-14T12:00:00Z');

const leak = {
  victim: 'Northwind Clinic',
  group: 'LockBit',
  discovered: '2026-12-13T21:26:35.717Z',
  attackdate: '2026-12-13T21:26:15.704Z',
  country: 'US',
  activity: 'Healthcare',
  description: 'SECRET LEAK TEXT about the clinic and its files',
  claim_url: 'http://au7cl4uhmcu4m4ewl.onion/c/0dk982sx/',
  url: 'https://www.ransomware.live/id/SW50ZXJmYWl0aA==',
  domain: 'northwind.example',
  screenshot: 'https://images.ransomware.live/victims/abc.png',
  press: 'https://news.example/story',
  infostealer: { users: 12, employees: ['a@example.com'] },
  website: 'http://lockbit.onion',
  telegram: '@lockbit_support',
};

test('a victim row keeps only the list fields', () => {
  const claim = parseRansomVictim(leak);
  assert.equal(claim.country, 'US');
  assert.equal(claim.sector, 'Healthcare');
  assert.equal(claim.group, 'LockBit');
  assert.equal(claim.victim, 'Northwind Clinic');
  assert.equal(claim.postedAt, Date.parse(leak.discovered));
  assert.equal(claim.domain, 'northwind.example');
  const packed = JSON.stringify(claim);
  for (const secret of [
    'SECRET LEAK',
    '.onion',
    'images.ransomware.live',
    'news.example',
    'a@example.com',
    'lockbit_support',
    'ransomware.live/id',
  ]) {
    assert.equal(packed.includes(secret), false, secret);
  }
});

test('links and emails are not kept as a name, sector or group', () => {
  const claim = parseRansomVictim({
    ...leak,
    victim: 'http://files.onion/download',
    group: 'crew@leak.onion',
    activity: 'See https://example.com/dump',
  });
  assert.equal(claim.victim, '');
  assert.equal(claim.group, 'Unknown group');
  assert.equal(claim.sector, 'See');
});

test('UK is placed on Great Britain, and an unknown country is not placed', () => {
  assert.equal(normalizeRansomCountry('uk'), 'GB');
  assert.equal(normalizeRansomCountry('EL'), 'GR');
  assert.equal(normalizeRansomCountry('ZZ'), '');
  assert.equal(normalizeRansomCountry('United States'), '');
  const feed = parseRansomVictims([
    leak,
    {
      ...leak,
      victim: 'Other',
      country: 'Atlantis',
      discovered: leak.discovered,
    },
  ]);
  assert.equal(feed.claims.length, 1);
  assert.equal(feed.unplaced, 1);
});

test('the window and sector filter count claims, newest first', () => {
  const older = {
    ...leak,
    victim: 'Older Co',
    discovered: '2026-12-10T12:00:00Z',
    activity: 'Education',
    country: 'DE',
  };
  const recent = {
    ...leak,
    victim: 'Recent Co',
    discovered: '2026-12-14T01:00:00Z',
    country: 'US',
  };
  const ancient = {
    ...leak,
    victim: 'Ancient Co',
    discovered: '2026-12-01T00:00:00Z',
    country: 'FR',
  };
  const { claims } = parseRansomVictims([older, recent, ancient]);
  const week = summarizeRansomClaims(claims, { windowId: '7d', now: NOW });
  assert.deepEqual(
    week.countries.map((row) => [row.country, row.count]),
    [
      ['DE', 1],
      ['US', 1],
    ],
  );
  assert.equal(week.claims[0].victim, 'Recent Co');
  const day = summarizeRansomClaims(claims, { windowId: '24h', now: NOW });
  assert.deepEqual(
    day.claims.map((claim) => claim.victim),
    ['Recent Co'],
  );
  const schools = summarizeRansomClaims(claims, {
    windowId: '7d',
    sector: 'education',
    now: NOW,
  });
  assert.deepEqual(
    schools.claims.map((claim) => claim.country),
    ['DE'],
  );
  assert.ok(week.countries.every((row) => Number.isFinite(row.lat)));
});

test('claims older than the keep window are dropped', () => {
  const { claims } = parseRansomVictims([
    leak,
    {
      ...leak,
      victim: 'Old',
      discovered: '2026-11-01T00:00:00Z',
      country: 'FR',
    },
  ]);
  assert.equal(claimsWithin(claims, NOW).length, 1);
});

test('an onion address is not a website, and two claims in one country do not share a point', () => {
  assert.equal(publishedDomain('http://lockbit.onion'), '');
  assert.equal(publishedDomain('https://www.ransomware.live/id/abc'), '');
  const first = claimPoint('US', 'us1');
  const second = claimPoint('US', 'us2');
  assert.equal(first.countryLevel, true);
  assert.notEqual(
    `${first.lat.toFixed(3)},${first.lon.toFixed(3)}`,
    `${second.lat.toFixed(3)},${second.lon.toFixed(3)}`,
  );
});

test('a quiet country stays smaller than a busy one', () => {
  assert.ok(ransomMarkerPixelSize(1) < ransomMarkerPixelSize(8));
  assert.equal(ransomMarkerPixelSize(16), ransomMarkerPixelSize(800));
});

test('early in a month the previous month is fetched too', () => {
  const early = Date.parse('2026-12-03T12:00:00Z');
  assert.deepEqual(ransomMonths(early), [
    { year: 2026, month: '11' },
    { year: 2026, month: '12' },
  ]);
  assert.deepEqual(ransomMonths(NOW), [{ year: 2026, month: '12' }]);
});
