/**
 * A story is pinned only when its own words name a headquarters, a city,
 * or a country in this list. Nothing is guessed from the publisher's
 * country, and a story that names none of these stays in the list only.
 */

const PLACES = Object.freeze([
  hq('Microsoft', 'Redmond', 'United States', 47.67, -122.12),
  hq('Google', 'Mountain View', 'United States', 37.42, -122.08),
  hq('Apple', 'Cupertino', 'United States', 37.32, -122.03),
  hq('Amazon', 'Seattle', 'United States', 47.62, -122.34),
  hq('CrowdStrike', 'Austin', 'United States', 30.27, -97.74),
  hq('Cisco', 'San Jose', 'United States', 37.41, -121.93),
  hq('Oracle', 'Austin', 'United States', 30.27, -97.74),
  hq('IBM', 'Armonk', 'United States', 41.13, -73.71),
  hq('Intel', 'Santa Clara', 'United States', 37.39, -121.96),
  hq('Nvidia', 'Santa Clara', 'United States', 37.37, -121.96),
  hq('Samsung', 'Suwon', 'South Korea', 37.26, 127.03),
  hq('Sony', 'Tokyo', 'Japan', 35.68, 139.76),
  hq('Shopify', 'Ottawa', 'Canada', 45.42, -75.69),
  hq('OpenAI', 'San Francisco', 'United States', 37.79, -122.4),
  hq('Cloudflare', 'San Francisco', 'United States', 37.79, -122.4),
  hq('Okta', 'San Francisco', 'United States', 37.79, -122.4),
  hq('Palo Alto Networks', 'Santa Clara', 'United States', 37.37, -121.96),
  hq('Fortinet', 'Sunnyvale', 'United States', 37.37, -122.04),
  hq('Mandiant', 'Reston', 'United States', 38.96, -77.36),
  hq('UnitedHealth', 'Minnetonka', 'United States', 44.92, -93.47),
  hq('Boeing', 'Arlington', 'United States', 38.88, -77.1),
  hq('Lockheed Martin', 'Bethesda', 'United States', 38.98, -77.1),
  hq('Pfizer', 'New York', 'United States', 40.75, -73.97),
  hq('Siemens', 'Munich', 'Germany', 48.14, 11.58),
  hq('HSBC', 'London', 'United Kingdom', 51.51, -0.09),
  hq('JPMorgan', 'New York', 'United States', 40.76, -73.98),
  city('Toronto', 'Canada', 43.65, -79.38),
  city('Ottawa', 'Canada', 45.42, -75.69),
  city('Montreal', 'Canada', 45.5, -73.57),
  city('Vancouver', 'Canada', 49.28, -123.12),
  city('Calgary', 'Canada', 51.05, -114.07),
  city('Washington', 'United States', 38.91, -77.04),
  city('New York', 'United States', 40.71, -74.01),
  city('Seattle', 'United States', 47.61, -122.33),
  city('San Francisco', 'United States', 37.77, -122.42),
  city('Los Angeles', 'United States', 34.05, -118.24),
  city('Chicago', 'United States', 41.88, -87.63),
  city('Boston', 'United States', 42.36, -71.06),
  city('Austin', 'United States', 30.27, -97.74),
  city('Redmond', 'United States', 47.67, -122.12),
  city('London', 'United Kingdom', 51.51, -0.13),
  city('Manchester', 'United Kingdom', 53.48, -2.24),
  city('Paris', 'France', 48.86, 2.35),
  city('Berlin', 'Germany', 52.52, 13.41),
  city('Munich', 'Germany', 48.14, 11.58),
  city('Frankfurt', 'Germany', 50.11, 8.68),
  city('Kyiv', 'Ukraine', 50.45, 30.52),
  city('Moscow', 'Russia', 55.76, 37.62),
  city('Beijing', 'China', 39.9, 116.41),
  city('Shanghai', 'China', 31.23, 121.47),
  city('Tokyo', 'Japan', 35.68, 139.69),
  city('Seoul', 'South Korea', 37.57, 126.98),
  city('Taipei', 'Taiwan', 25.03, 121.57),
  city('Singapore', 'Singapore', 1.35, 103.82),
  city('Sydney', 'Australia', -33.87, 151.21),
  city('Melbourne', 'Australia', -37.81, 144.96),
  city('Tel Aviv', 'Israel', 32.09, 34.78),
  city('Dubai', 'United Arab Emirates', 25.2, 55.27),
  city('Amsterdam', 'Netherlands', 52.37, 4.9),
  city('Brussels', 'Belgium', 50.85, 4.35),
  city('Stockholm', 'Sweden', 59.33, 18.07),
  city('Warsaw', 'Poland', 52.23, 21.01),
  city('Rome', 'Italy', 41.9, 12.5),
  city('Madrid', 'Spain', 40.42, -3.7),
  city('Dublin', 'Ireland', 53.35, -6.26),
  country('Canada', 56.13, -106.35),
  country('United States', 39.83, -98.58),
  country('United Kingdom', 54.0, -2.5),
  country('Australia', -25.27, 133.78),
  country('Germany', 51.17, 10.45),
  country('France', 46.23, 2.21),
  country('Ukraine', 48.38, 31.17),
  country('Russia', 61.52, 105.32),
  country('China', 35.86, 104.2),
  country('Japan', 36.2, 138.25),
  country('India', 20.59, 78.96),
  country('Israel', 31.05, 34.85),
  country('Iran', 32.43, 53.69),
  country('Brazil', -14.24, -51.93),
  country('Mexico', 23.63, -102.55),
  country('Netherlands', 52.13, 5.29),
  country('Sweden', 60.13, 18.64),
  country('Poland', 51.92, 19.15),
  country('Italy', 41.87, 12.57),
  country('Spain', 40.46, -3.75),
  country('South Korea', 35.91, 127.77),
  country('North Korea', 40.34, 127.51),
  country('Taiwan', 23.7, 120.96),
  country('Ireland', 53.14, -7.69),
  country('Switzerland', 46.82, 8.23),
  country('Belgium', 50.5, 4.47),
  country('Denmark', 56.26, 9.5),
  country('Finland', 61.92, 25.75),
  country('Norway', 60.47, 8.47),
  country('Turkey', 38.96, 35.24),
  country('Saudi Arabia', 23.89, 45.08),
  country('United Arab Emirates', 23.42, 53.85),
  country('South Africa', -30.56, 22.94),
  country('Nigeria', 9.08, 8.68),
  country('Egypt', 26.82, 30.8),
  country('Indonesia', -0.79, 113.92),
  country('Philippines', 12.88, 121.77),
  country('Vietnam', 14.06, 108.28),
  country('Singapore', 1.35, 103.82),
  country('New Zealand', -40.9, 174.89),
  country('Argentina', -38.42, -63.62),
]);

function hq(name, cityName, countryName, lat, lon) {
  return {
    level: 'hq',
    name,
    label: `${name} headquarters, ${cityName}`,
    lat,
    lon,
  };
}

function city(name, countryName, lat, lon) {
  return {
    level: 'city',
    name,
    label: `${name}, ${countryName}`,
    lat,
    lon,
  };
}

function country(name, lat, lon) {
  return { level: 'country', name, label: name, lat, lon };
}

function nameAt(hay, name) {
  const needle = name.toLowerCase();
  const pattern = new RegExp(
    `(^|[^a-z0-9])${needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9]|$)`,
  );
  const found = pattern.exec(hay);
  return found ? found.index + found[1].length : -1;
}

const RANK = { hq: 3, city: 2, country: 1 };

/**
 * The most specific place the story names, or null.
 * @param {string} text
 */
export function placeForStory(text) {
  const hay = String(text || '').toLowerCase();
  let best = null;
  for (const place of PLACES) {
    const index = nameAt(hay, place.name);
    if (index < 0) continue;
    const rank = RANK[place.level];
    if (
      !best ||
      rank > best.rank ||
      (rank === best.rank && index < best.index)
    ) {
      best = { place, rank, index };
    }
  }
  if (!best) return null;
  return {
    level: best.place.level,
    label: best.place.label,
    name: best.place.name,
    lat: best.place.lat,
    lon: best.place.lon,
  };
}
