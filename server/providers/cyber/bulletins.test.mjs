import assert from 'node:assert/strict';
import test from 'node:test';
import { assembleBulletins, storiesFromFeed } from './bulletins.js';

test('an RSS item becomes a story and a city pin only when the city is named', () => {
  const xml = `<?xml version="1.0"?><rss><channel><item>
    <title>Hospital in Toronto locked by ransomware</title>
    <link>https://www.bleepingcomputer.com/news/example</link>
    <pubDate>Mon, 15 Dec 2026 12:00:00 GMT</pubDate>
    <description>Staff are recovering systems.</description>
  </item><item>
    <title>Researchers describe a new loader</title>
    <link>https://www.bleepingcomputer.com/news/loader</link>
    <pubDate>Mon, 15 Dec 2026 11:00:00 GMT</pubDate>
    <description>No organisation is named.</description>
  </item></channel></rss>`;
  const stories = storiesFromFeed(xml, 'BleepingComputer');
  assert.equal(stories.length, 2);
  assert.equal(stories[0].place.level, 'city');
  assert.equal(stories[0].place.name, 'Toronto');
  assert.equal(stories[1].place, null);
  const bulletin = assembleBulletins({
    feeds: [{ alerts: false, stories }],
  });
  assert.equal(bulletin.stories.length, 2);
  assert.equal(bulletin.feeds.gps.status, 'skipped');
  assert.match(bulletin.feeds.phishing.note, /OpenPhish/);
});
