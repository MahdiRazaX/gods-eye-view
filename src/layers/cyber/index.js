import { t } from '../../i18n/index.js';
import { fromDegrees } from '../../geo/ellipsoid.js';
import { inputFor } from '../../input/dispatcher.js';
import { spriteDrawOrder } from '../../data/spriteOrder.js';
import { drawOf, findCamera } from '../../render/rendererOf.js';
import { createCyberMarkerImage } from './markers.js';
import { rankKev } from './kevRank.js';
import { cveMapPlace } from './cvePlace.js';

const RADAR_SOURCE = 'cloudflare-radar';
const DSHIELD_SOURCE = 'dshield';
const KEV_SOURCE = 'cisa-kev';
const IODA_SOURCE = 'ioda';
const SHODAN_MARKER_DEPTH_BYPASS_METERS = 2_500;

function formatShare(value) {
  return Number.isFinite(value) ? `${value.toFixed(value < 1 ? 2 : 1)}%` : '—';
}

function flowColor(fraction) {
  const start = [1, 0.27, 0];
  const end = [0, 0.75, 1];
  const channel = (index) =>
    Math.round((start[index] + (end[index] - start[index]) * fraction) * 255);
  return `rgb(${channel(0)} ${channel(1)} ${channel(2)})`;
}

function groupShodanByCoordinate(matches) {
  const groups = new Map();
  for (const match of matches) {
    if (!Number.isFinite(match.latitude) || !Number.isFinite(match.longitude))
      continue;
    const key = `${match.latitude.toFixed(5)}:${match.longitude.toFixed(5)}`;
    const group = groups.get(key) || [];
    group.push(match);
    groups.set(key, group);
  }
  return groups;
}

/** Nudge devices that share one reported point so each symbol stays visible. */
function shodanVisualPlacement(match, index, count) {
  if (count < 2) {
    return {
      longitude: match.longitude,
      latitude: match.latitude,
      offsetMeters: 0,
    };
  }
  const radiusMeters = 120;
  const angle = (2 * Math.PI * index) / count;
  const latRad = (match.latitude * Math.PI) / 180;
  const metersPerDegLat = 111_320;
  const metersPerDegLon = Math.max(1, metersPerDegLat * Math.cos(latRad));
  return {
    longitude:
      match.longitude + (Math.cos(angle) * radiusMeters) / metersPerDegLon,
    latitude:
      match.latitude + (Math.sin(angle) * radiusMeters) / metersPerDegLat,
    offsetMeters: radiusMeters,
  };
}

function arcSamples(origin, target) {
  let deltaLongitude = target.longitude - origin.longitude;
  if (deltaLongitude > 180) deltaLongitude -= 360;
  if (deltaLongitude < -180) deltaLongitude += 360;
  const samples = 32;
  return Array.from({ length: samples + 1 }, (_, index) => {
    const fraction = index / samples;
    const longitude = origin.longitude + deltaLongitude * fraction;
    const latitude =
      origin.latitude + (target.latitude - origin.latitude) * fraction;
    const height =
      fraction === 0 || fraction === 1
        ? 0
        : Math.sin(Math.PI * fraction) * 1_250_000;
    return { longitude, latitude, height, fraction };
  });
}

function groundPosition(longitude, latitude, height = 0) {
  return fromDegrees(longitude, latitude, height);
}

/** Provider-neutral Cyber layer with country aggregates and threat context. */
export function createCyberLayer({
  source,
  input = null,
  updateInterval = 15 * 60_000,
} = {}) {
  if (
    typeof source?.getRadarSnapshot !== 'function' ||
    typeof source?.getDshieldSnapshot !== 'function' ||
    typeof source?.getKevSnapshot !== 'function' ||
    typeof source?.getIodaSnapshot !== 'function'
  )
    throw new TypeError(
      'Cyber requires Radar, DShield, CISA KEV, and IODA sources',
    );

  let viewer = null;
  let markers = null;
  let flows = null;
  let shodanMarkers = null;
  let shodanLinks = null;
  let iodaMarkers = null;
  let investigateMarker = null;
  let caseMarkers = null;
  let newsMarkers = null;
  let drawn = { countries: 0, flows: 0, shodan: 0, ioda: 0 };
  let enabled = false;
  let radarEnabled = true;
  let dshieldEnabled = true;
  let iodaEnabled = true;
  let loading = false;
  let request = null;
  let radar = null;
  let dshield = null;
  let kev = null;
  let iodaSnapshot = null;
  let bulletins = null;
  let bulletinsError = null;
  let radarError = null;
  let dshieldError = null;
  let kevError = null;
  let iodaError = null;
  const kevByCve = new Map();
  const kevScores = new Map();
  let threatIntelListener = null;
  let removeClick = null;
  let selectedRadar = null;
  let selectedIoda = null;
  let selectedShodan = null;
  let shodanGroups = new Map();
  let shodanPlacements = new Map();
  let panelHandle = null;
  const enrichmentResults = new Map();
  const enrichmentPending = new Set();
  const otxResults = new Map();
  const otxPending = new Set();
  const enrichmentRequests = new Set();
  let enrichmentGeneration = 0;
  let shodanSearch = null;
  let shodanAreaSearch = null;
  let selectedOtxKey = null;
  let enrichmentMessage = '';

  function getPopupPosition(position) {
    return Number.isFinite(position?.x) && Number.isFinite(position?.y)
      ? { x: position.x, y: position.y }
      : null;
  }

  function cacheOtxResult(key, result) {
    otxResults.delete(key);
    otxResults.set(key, result);
    while (otxResults.size > 20)
      otxResults.delete(otxResults.keys().next().value);
  }

  const notify = () => panelHandle?.invalidate?.();
  function cacheEnrichmentResult(key, value) {
    enrichmentResults.delete(key);
    enrichmentResults.set(key, value);
    while (enrichmentResults.size > 50)
      enrichmentResults.delete(enrichmentResults.keys().next().value);
  }
  const records = () => [
    ...(radarEnabled ? radar?.observations || [] : []),
    ...(dshieldEnabled ? dshield?.observations || [] : []),
  ];

  function renderNews() {
    const stories = bulletins?.stories || [];
    const counts = new Map();
    const icons = [];
    for (const story of stories) {
      const place = story?.place;
      if (!place || !Number.isFinite(place.lat) || !Number.isFinite(place.lon))
        continue;
      const key = `${place.lat.toFixed(2)},${place.lon.toFixed(2)}`;
      const n = counts.get(key) || 0;
      counts.set(key, n + 1);
      const spin = n * 1.2;
      const ring = n === 0 ? 0 : 0.12;
      icons.push({
        id: `cyber:news:${story.id}`,
        pos: groundPosition(
          place.lon + Math.sin(spin) * ring,
          place.lat + Math.cos(spin) * ring,
        ),
        image: createCyberMarkerImage('news', '#c9a227'),
        size: [26, 26],
        height: 'clampGround',
        pickable: false,
      });
    }
    newsMarkers?.set(icons);
    if (newsMarkers) newsMarkers.show = enabled && icons.length > 0;
  }

  function renderRadar() {
    const observations = radarEnabled ? radar?.observations || [] : [];
    const flowRows = radarEnabled ? radar?.flows || [] : [];
    const lineItems = [];
    for (const flow of flowRows) {
      const samples = arcSamples(flow.origin, flow.target);
      lineItems.push({
        id: `cyber-flow:${flow.id}`,
        positions: samples.map((sample) =>
          groundPosition(sample.longitude, sample.latitude, sample.height),
        ),
        widthPx: 4,
        mode: '3d',
        style: { kind: 'solid', color: flowColor(1) },
        segmentColors: samples
          .slice(0, -1)
          .map((_, index) =>
            flowColor(samples.length < 3 ? 1 : index / (samples.length - 2)),
          ),
        meta: { heights: samples.map((sample) => sample.height) },
        pickable: true,
      });
    }
    const observationsByCountry = new Map();
    for (const observation of observations) {
      if (
        !Number.isFinite(observation.latitude) ||
        !Number.isFinite(observation.longitude) ||
        observation.geographicPrecision !== 'country'
      )
        continue;
      const country = observationsByCountry.get(observation.locationCode) || [];
      country.push(observation);
      observationsByCountry.set(observation.locationCode, country);
    }
    const flowRolesByCountry = new Map();
    for (const flow of flowRows) {
      for (const [role, endpoint] of [
        ['origin', flow.origin],
        ['target', flow.target],
      ]) {
        const countryFlows = flowRolesByCountry.get(endpoint.code) || [];
        countryFlows.push({ role, endpoint, flow });
        flowRolesByCountry.set(endpoint.code, countryFlows);
      }
    }
    const iconItems = [];
    for (const countryCode of new Set([
      ...observationsByCountry.keys(),
      ...flowRolesByCountry.keys(),
    ])) {
      const roles = observationsByCountry.get(countryCode) || [];
      const flowRoles = flowRolesByCountry.get(countryCode) || [];
      const observation =
        roles.find((row) => row.category.endsWith('-origin')) ||
        roles[0] ||
        flowRoles[0]?.endpoint;
      if (!observation) continue;
      const origin = Boolean(
        roles.some((row) => row.category.endsWith('-origin')) ||
        flowRoles.some((row) => row.role === 'origin'),
      );
      const target = Boolean(
        roles.some((row) => row.category.endsWith('-target')) ||
        flowRoles.some((row) => row.role === 'target'),
      );
      const markerKind =
        origin && target ? 'both' : origin ? 'origin' : 'target';
      const markerColor =
        origin && target ? '#9370db' : origin ? '#ff4500' : '#00bfff';
      const share = Math.max(
        ...roles.map((row) => (Number.isFinite(row.share) ? row.share : 0)),
        0,
      );
      const markerSize = Math.max(
        24,
        Math.min(34, 24 + Math.sqrt(share) * 1.2),
      );
      iconItems.push({
        id: `cyber:location:${countryCode}`,
        pos: groundPosition(observation.longitude, observation.latitude),
        image: createCyberMarkerImage(markerKind, markerColor),
        size: [markerSize, markerSize],
        height: 'clampGround',
        pickable: true,
      });
    }
    drawn.countries = iconItems.length;
    drawn.flows = lineItems.length;
    markers?.set(iconItems);
    flows?.set(lineItems);
    if (markers) markers.show = enabled && radarEnabled;
    if (flows) flows.show = enabled && radarEnabled;
    renderShodan();
    renderIoda();
  }

  function renderShodan() {
    const matches = shodanAreaSearch?.matches || [];
    shodanGroups = new Map();
    shodanPlacements = new Map();
    const icons = [];
    const links = [];
    for (const [, group] of groupShodanByCoordinate(matches)) {
      group.sort((left, right) => left.ip.localeCompare(right.ip));
      if (group.length > 1) {
        shodanGroups.set(
          `cyber-shodan-group:${encodeURIComponent(`${group[0].latitude.toFixed(5)}:${group[0].longitude.toFixed(5)}`)}`,
          group,
        );
      }
      group.forEach((match, index) => {
        const placement = shodanVisualPlacement(match, index, group.length);
        shodanPlacements.set(match.ip, placement);
        icons.push({
          id: `cyber-shodan:${match.ip}`,
          pos: groundPosition(placement.longitude, placement.latitude),
          image: createCyberMarkerImage(
            'shodan',
            group.length > 1 ? '#ff42c8' : '#ffd34e',
          ),
          size: group.length > 1 ? [22, 22] : [20, 20],
          height: 'clampGround',
          disableDepthTest: SHODAN_MARKER_DEPTH_BYPASS_METERS,
          meta: {
            longitude: placement.longitude,
            latitude: placement.latitude,
          },
          pickable: true,
        });
        if (placement.offsetMeters > 0) {
          links.push({
            id: `cyber-shodan-link:${match.ip}`,
            positions: [
              groundPosition(match.longitude, match.latitude),
              groundPosition(placement.longitude, placement.latitude),
            ],
            widthPx: 1,
            mode: 'geodesic',
            clampTo: 'both',
            style: { kind: 'solid', color: '#ffd34e' },
            pickable: false,
          });
        }
      });
    }
    drawn.shodan = icons.length;
    shodanMarkers?.set(icons);
    shodanLinks?.set(links);
    if (shodanMarkers) shodanMarkers.show = enabled;
    if (shodanLinks) shodanLinks.show = enabled;
  }

  function renderIoda() {
    const icons = [];
    for (const country of iodaEnabled ? iodaSnapshot?.countries || [] : []) {
      const markerSize = Math.max(27, Math.min(36, 27 + country.eventCount));
      icons.push({
        id: `cyber-ioda:${country.countryCode}`,
        pos: groundPosition(country.longitude, country.latitude),
        image: createCyberMarkerImage('ioda', '#00d9e8'),
        size: [markerSize, markerSize],
        height: 'clampGround',
        meta: { geographicPrecision: country.geographicPrecision },
        pickable: true,
      });
    }
    drawn.ioda = icons.length;
    iodaMarkers?.set(icons);
    if (iodaMarkers) iodaMarkers.show = enabled && iodaEnabled;
  }

  function findRadarSelection(entityId) {
    if (!radarEnabled || typeof entityId !== 'string') return null;
    if (entityId.startsWith('cyber-flow:')) {
      const id = entityId
        .slice('cyber-flow:'.length)
        .replace(/:gradient:\d+$/, '');
      const flow = radar?.flows?.find((item) => item.id === id);
      return flow ? { type: 'flow', ...flow } : null;
    }
    if (entityId.startsWith('cyber:')) {
      const code = entityId.slice('cyber:location:'.length);
      const observations =
        radar?.observations?.filter((item) => item.locationCode === code) || [];
      const flows =
        radar?.flows?.filter(
          (flow) => flow.origin.code === code || flow.target.code === code,
        ) || [];
      if (!observations.length && !flows.length) return null;
      const roles = new Map();
      for (const item of observations) {
        const role = item.category.endsWith('-origin') ? 'origin' : 'target';
        roles.set(role, {
          role,
          share: item.share,
          rank: item.rank,
          source: 'country aggregate',
          flowCount: 0,
        });
      }
      const flowRoles = [];
      for (const flow of flows) {
        for (const [role, endpoint] of [
          ['origin', flow.origin],
          ['target', flow.target],
        ]) {
          if (endpoint.code !== code) continue;
          flowRoles.push({
            role,
            flowId: flow.id,
            flowName: `${flow.origin.name} → ${flow.target.name}`,
            share: flow.share,
            rank: flow.rank,
          });
          const existing = roles.get(role);
          if (existing) existing.flowCount += 1;
          else
            roles.set(role, {
              role,
              share: null,
              rank: null,
              source: 'country-pair flow',
              flowCount: 1,
            });
        }
      }
      const anchor =
        observations[0] ||
        (flows[0]?.origin.code === code ? flows[0].origin : flows[0]?.target);
      const roleList = [...roles.values()];
      return {
        type: 'location',
        entityId: `cyber:location:${code}`,
        ...(observations[0] || {}),
        provider: 'cloudflare-radar',
        category:
          roleList.length > 1
            ? 'layer7-attack-origin-target'
            : roleList[0]?.role === 'origin'
              ? 'layer7-attack-origin'
              : 'layer7-attack-target',
        locationName: observations[0]?.locationName || anchor.name,
        locationCode: code,
        latitude: observations[0]?.latitude ?? anchor.latitude,
        longitude: observations[0]?.longitude ?? anchor.longitude,
        geographicPrecision: 'country',
        geographicMethod:
          observations[0]?.geographicMethod ||
          'Cloudflare Radar country reference coordinates',
        geographicProvenance:
          observations[0]?.geographicProvenance ||
          'Cloudflare Radar country-level origin/target pair; country reference anchor.',
        windowStart: observations[0]?.windowStart || flows[0]?.windowStart,
        windowEnd: observations[0]?.windowEnd || flows[0]?.windowEnd,
        attribution: 'Cloudflare Radar',
        roles: roleList,
        flowRoles,
      };
    }
    return null;
  }

  function findShodanSelection(entityId) {
    if (!entityId?.startsWith?.('cyber-shodan:')) return null;
    const ip = entityId.slice('cyber-shodan:'.length);
    const match =
      shodanAreaSearch?.matches?.find((item) => item.ip === ip) || null;
    if (!match) return null;
    const reportedCves = new Set(
      (match.services || [])
        .flatMap((service) => service.vulnerabilities || [])
        .filter((cve) => /^CVE-\d{4}-\d{4,}$/i.test(cve)),
    );
    return {
      ...match,
      kevCatalogAvailable: Boolean(kev),
      reportedCves: [...reportedCves],
      kevMatches: [...reportedCves]
        .map((cve) => kevByCve.get(cve.toUpperCase()))
        .filter(Boolean),
      visualOffsetMeters: shodanPlacements.get(match.ip)?.offsetMeters || 0,
    };
  }

  function findShodanGroupSelection(entityId) {
    if (!entityId?.startsWith?.('cyber-shodan-group:')) return null;
    const devices = shodanGroups.get(entityId);
    if (!devices?.length) return null;
    const devicesWithKevMatches = devices.map((device) => {
      const reportedCves = new Set(
        (device.services || [])
          .flatMap((service) => service.vulnerabilities || [])
          .filter((cve) => /^CVE-\d{4}-\d{4,}$/i.test(cve)),
      );
      return {
        ...device,
        reportedCves: [...reportedCves],
        kevCatalogAvailable: Boolean(kev),
        kevMatches: [...reportedCves]
          .map((cve) => kevByCve.get(cve.toUpperCase()))
          .filter(Boolean),
      };
    });
    return {
      type: 'shodan-group',
      devices: devicesWithKevMatches,
      latitude: devicesWithKevMatches[0].latitude,
      longitude: devicesWithKevMatches[0].longitude,
      city: devicesWithKevMatches[0].city,
      region: devicesWithKevMatches[0].region,
      country: devicesWithKevMatches[0].country,
      geographicProvenance: devicesWithKevMatches[0].geographicProvenance,
      attribution: 'Shodan InternetDB / host intelligence',
      fetchedAt: devicesWithKevMatches[0].fetchedAt,
    };
  }

  function findIodaSelection(entityId) {
    if (!iodaEnabled || !entityId?.startsWith?.('cyber-ioda:')) return null;
    const countryCode = entityId.slice('cyber-ioda:'.length);
    const country = iodaSnapshot?.countries?.find(
      (row) => row.countryCode === countryCode,
    );
    if (!country) return null;
    return {
      type: 'ioda-country',
      ...country,
      events: iodaSnapshot.events.filter(
        (event) => event.countryCode === countryCode,
      ),
      attribution: iodaSnapshot.attribution,
      fetchedAt: iodaSnapshot.fetchedAt,
    };
  }

  function viewportArea() {
    const rectangle = findCamera(viewer)?.viewRectangle?.() ?? null;
    if (
      !rectangle ||
      ![rectangle.south, rectangle.north, rectangle.west, rectangle.east].every(
        Number.isFinite,
      )
    )
      return null;
    const toRad = (degrees) => (degrees * Math.PI) / 180;
    const center = {
      latitude: toRad((rectangle.south + rectangle.north) / 2),
      longitude: toRad((rectangle.west + rectangle.east) / 2),
    };
    const radius = (lat, lon) => {
      const dLat = lat - center.latitude;
      let dLon = lon - center.longitude;
      if (dLon > Math.PI) dLon -= Math.PI * 2;
      if (dLon < -Math.PI) dLon += Math.PI * 2;
      const a =
        Math.sin(dLat / 2) ** 2 +
        Math.cos(center.latitude) * Math.cos(lat) * Math.sin(dLon / 2) ** 2;
      return 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    };
    const corners = [
      [toRad(rectangle.south), toRad(rectangle.west)],
      [toRad(rectangle.south), toRad(rectangle.east)],
      [toRad(rectangle.north), toRad(rectangle.west)],
      [toRad(rectangle.north), toRad(rectangle.east)],
    ];
    const radiusKm = Math.ceil(
      Math.max(...corners.map(([lat, lon]) => radius(lat, lon))),
    );
    return {
      latitude: (rectangle.south + rectangle.north) / 2,
      longitude: (rectangle.west + rectangle.east) / 2,
      radiusKm,
    };
  }

  function applyPick(entityId, position) {
    selectedShodan =
      findShodanGroupSelection(entityId) || findShodanSelection(entityId);
    if (selectedShodan)
      selectedShodan = {
        ...selectedShodan,
        popupPosition: getPopupPosition(position),
      };
    selectedRadar = selectedShodan ? null : findRadarSelection(entityId);
    if (selectedRadar)
      selectedRadar = {
        ...selectedRadar,
        popupPosition: getPopupPosition(position),
      };
    selectedIoda =
      selectedShodan || selectedRadar ? null : findIodaSelection(entityId);
    if (selectedIoda)
      selectedIoda = {
        ...selectedIoda,
        popupPosition: getPopupPosition(position),
      };
    notifyThreatIntel();
  }

  function installClick() {
    removeClick?.();
    removeClick = null;
    let clicks = null;
    try {
      clicks = typeof input === 'function' ? input(viewer) : inputFor(viewer);
    } catch {
      clicks = null;
    }
    if (typeof clicks?.onClick !== 'function') return;
    removeClick = clicks.onClick((click) => {
      if (!enabled) return;
      const hit = click?.topHit;
      const entityId = typeof hit === 'string' ? hit : hit?.id || null;
      applyPick(entityId, click?.position);
    });
  }

  function showSets(on) {
    if (markers) markers.show = on && radarEnabled;
    if (flows) flows.show = on && radarEnabled;
    if (shodanMarkers) shodanMarkers.show = on;
    if (shodanLinks) shodanLinks.show = on;
    if (iodaMarkers) iodaMarkers.show = on && iodaEnabled;
    if (investigateMarker)
      investigateMarker.show = on && investigateMarker.show;
    if (caseMarkers) caseMarkers.show = on && caseMarkers.show;
  }

  function showCasePlaces(places, index = 0) {
    if (!caseMarkers) return;
    const rows = (Array.isArray(places) ? places : []).filter((place) => {
      const latitude = Number(place?.latitude);
      const longitude = Number(place?.longitude);
      return (
        Number.isFinite(latitude) &&
        latitude >= -90 &&
        latitude <= 90 &&
        Number.isFinite(longitude) &&
        longitude >= -180 &&
        longitude <= 180
      );
    });
    caseMarkers.set(
      rows.map((place, placeIndex) => ({
        id: `cyber:case:${placeIndex}`,
        pos: groundPosition(Number(place.longitude), Number(place.latitude)),
        image: createCyberMarkerImage(
          'shodan',
          placeIndex === index ? '#7ee0ff' : '#9ecbff',
        ),
        size: [26, 26],
        height: 'clampGround',
        pickable: false,
      })),
    );
    caseMarkers.show = enabled && rows.length > 0;
    const focus = rows[index] || rows[0];
    if (!focus) return;
    findCamera(viewer)?.flyTo?.(
      {
        lon: Number(focus.longitude),
        lat: Number(focus.latitude),
        height:
          rows.length > 1
            ? 2_500_000
            : focus.precision === 'country'
              ? 4_000_000
              : 800_000,
      },
      { durationS: 1.6 },
    );
  }

  function showInvestigatePlace(place) {
    if (!investigateMarker || !place) return;
    const latitude = Number(place.latitude);
    const longitude = Number(place.longitude);
    if (
      !Number.isFinite(latitude) ||
      latitude < -90 ||
      latitude > 90 ||
      !Number.isFinite(longitude) ||
      longitude < -180 ||
      longitude > 180
    )
      return;
    investigateMarker.set([
      {
        id: 'cyber:investigate:place',
        pos: groundPosition(longitude, latitude),
        image: createCyberMarkerImage('shodan', '#7ee0ff'),
        size: [28, 28],
        height: 'clampGround',
        pickable: false,
      },
    ]);
    investigateMarker.show = enabled;
    const height = place.precision === 'country' ? 4_000_000 : 800_000;
    findCamera(viewer)?.flyTo?.(
      { lon: longitude, lat: latitude, height },
      { durationS: 1.6 },
    );
  }

  function notifyThreatIntel() {
    threatIntelListener?.(layer.getThreatIntelState());
  }

  async function enrichIp(provider, ip) {
    if (!enabled || !['shodan', 'greynoise'].includes(provider)) return;
    const key = `${provider}:${ip}`;
    if (enrichmentPending.has(key)) return;
    const operation =
      provider === 'shodan' ? source.lookupShodanHost : source.lookupGreyNoise;
    if (typeof operation !== 'function') {
      enrichmentMessage =
        'This provider is unavailable in the current session.';
      notifyThreatIntel();
      return;
    }
    enrichmentPending.add(key);
    const generation = enrichmentGeneration;
    const controller = new AbortController();
    enrichmentRequests.add(controller);
    enrichmentMessage = '';
    notifyThreatIntel();
    try {
      const result = await operation(ip, { signal: controller.signal });
      if (enabled && generation === enrichmentGeneration)
        cacheEnrichmentResult(key, result);
    } catch (error) {
      if (enabled && generation === enrichmentGeneration)
        cacheEnrichmentResult(key, {
          error: error?.message || 'Provider request failed.',
        });
    } finally {
      enrichmentRequests.delete(controller);
      if (generation === enrichmentGeneration) {
        enrichmentPending.delete(key);
        notifyThreatIntel();
      }
    }
  }

  async function lookupOtxIndicator(indicator, type = 'auto') {
    const value = String(indicator || '').trim();
    if (!enabled || !value || typeof source.lookupOtxIndicator !== 'function')
      return;
    const key = `${type}:${value.toLowerCase()}`;
    selectedOtxKey = key;
    if (
      (otxResults.has(key) && !otxResults.get(key)?.error) ||
      otxPending.has(key)
    ) {
      notifyThreatIntel();
      return;
    }
    otxResults.delete(key);
    otxPending.add(key);
    const generation = enrichmentGeneration;
    const controller = new AbortController();
    enrichmentRequests.add(controller);
    notifyThreatIntel();
    try {
      const result = await source.lookupOtxIndicator(value, type, {
        signal: controller.signal,
      });
      if (enabled && generation === enrichmentGeneration)
        cacheOtxResult(key, result);
    } catch (error) {
      if (enabled && generation === enrichmentGeneration)
        cacheOtxResult(key, {
          indicator: value,
          type,
          error: error?.message || 'AlienVault OTX lookup failed.',
        });
    } finally {
      enrichmentRequests.delete(controller);
      if (generation === enrichmentGeneration) {
        otxPending.delete(key);
        notifyThreatIntel();
      }
    }
  }

  async function runShodanSearch(query, page = 1) {
    if (!enabled || typeof source.searchShodan !== 'function') return;
    const generation = enrichmentGeneration;
    const controller = new AbortController();
    enrichmentRequests.add(controller);
    enrichmentMessage = '';
    shodanSearch = { query, page, loading: true };
    notifyThreatIntel();
    try {
      const result = await source.searchShodan(query, page, {
        signal: controller.signal,
      });
      if (enabled && generation === enrichmentGeneration) shodanSearch = result;
    } catch (error) {
      if (enabled && generation === enrichmentGeneration)
        shodanSearch = {
          query,
          page,
          error: error?.message || 'Shodan search failed.',
        };
    } finally {
      enrichmentRequests.delete(controller);
    }
    if (enabled && generation === enrichmentGeneration) notifyThreatIntel();
  }

  async function runShodanAreaSearch(query = '', page = 1) {
    if (!enabled || typeof source.searchShodanArea !== 'function') return;
    let area;
    let priorMatches = [];
    if (page > 1) {
      const prior = shodanAreaSearch;
      if (
        !prior ||
        prior.loading ||
        prior.error ||
        page > (prior.pageLimit || 1) ||
        page <= (prior.page || 1)
      )
        return;
      area = {
        latitude: prior.latitude,
        longitude: prior.longitude,
        radiusKm: prior.radiusKm,
      };
      query = prior.userQuery || '';
      priorMatches = prior.matches || [];
    } else {
      area = viewportArea();
      if (!area || area.radiusKm < 1 || area.radiusKm > 1000) {
        shodanAreaSearch = {
          error:
            'Zoom in to an area with a radius of 1,000 km or less to search Shodan.',
        };
        selectedShodan = null;
        selectedRadar = null;
        renderRadar();
        notifyThreatIntel();
        return;
      }
    }
    const generation = enrichmentGeneration;
    const controller = new AbortController();
    enrichmentRequests.add(controller);
    enrichmentMessage = '';
    selectedShodan = null;
    selectedRadar = null;
    shodanAreaSearch = {
      ...(page > 1 ? shodanAreaSearch : {}),
      ...area,
      userQuery: query,
      loading: true,
      error: null,
    };
    renderRadar();
    notifyThreatIntel();
    try {
      const result = await source.searchShodanArea(area, {
        signal: controller.signal,
        query,
        page,
      });
      if (enabled && generation === enrichmentGeneration)
        shodanAreaSearch = {
          ...result,
          ...area,
          userQuery: query,
          loading: false,
          matches: [
            ...new Map(
              [...priorMatches, ...(result.matches || [])].map((match) => [
                match.ip,
                match,
              ]),
            ).values(),
          ],
        };
    } catch (error) {
      if (enabled && generation === enrichmentGeneration)
        shodanAreaSearch = {
          ...shodanAreaSearch,
          ...area,
          matches: priorMatches,
          loading: false,
          error: error?.message || 'Shodan area search failed.',
        };
    } finally {
      enrichmentRequests.delete(controller);
    }
    if (enabled && generation === enrichmentGeneration) {
      renderRadar();
      notifyThreatIntel();
    }
  }

  function setParams(params = {}) {
    let changed = false;
    if (
      typeof params.radarEnabled === 'boolean' &&
      params.radarEnabled !== radarEnabled
    ) {
      radarEnabled = params.radarEnabled;
      changed = true;
      if (!radarEnabled) {
        radar = null;
        radarError = null;
        selectedRadar = null;
      }
    }
    if (
      typeof params.dshieldEnabled === 'boolean' &&
      params.dshieldEnabled !== dshieldEnabled
    ) {
      dshieldEnabled = params.dshieldEnabled;
      changed = true;
      if (!dshieldEnabled) {
        dshield = null;
        dshieldError = null;
      }
    }
    if (
      typeof params.iodaEnabled === 'boolean' &&
      params.iodaEnabled !== iodaEnabled
    ) {
      iodaEnabled = params.iodaEnabled;
      changed = true;
      if (!iodaEnabled) {
        iodaSnapshot = null;
        iodaError = null;
        selectedIoda = null;
      }
    }
    if (!changed) return;
    request?.abort();
    request = null;
    loading = false;
    renderRadar();
    notify();
    notifyThreatIntel();
    if (enabled) queueMicrotask(() => void layer.update(viewer));
  }

  function friendlyWhen(value) {
    const time = Date.parse(value);
    if (!Number.isFinite(time)) return '';
    const minutes = Math.round((Date.now() - time) / 60_000);
    let relative = 'just now';
    if (minutes >= 1 && minutes < 60) relative = `${minutes} min ago`;
    else if (minutes >= 60 && minutes < 60 * 24)
      relative = `${Math.round(minutes / 60)} hr ago`;
    else if (minutes >= 60 * 24)
      relative = `${Math.round(minutes / 1440)} days ago`;
    else if (minutes <= -1) relative = `in ${Math.abs(minutes)} min`;
    let clock = '';
    try {
      clock = new Intl.DateTimeFormat(undefined, {
        month: 'short',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
      }).format(time);
    } catch {
      clock = '';
    }
    return clock ? `${relative} · ${clock}` : relative;
  }

  function sourceStatus(name, snapshot, error) {
    if (!snapshot) {
      const text = String(error || '');
      if (/abort|without reason|failed to fetch/i.test(text))
        return 'did not finish loading';
      return error || (loading ? 'loading' : 'waiting for data');
    }
    const when = friendlyWhen(snapshot.fetchedAt);
    return `${snapshot.stale ? 'cached / stale' : 'updated'}${when ? ` ${when}` : ''}`;
  }

  const layer = {
    id: 'cyber',
    name: 'Cyber Activity',
    icon: '⬡',
    source: 'Cloudflare Radar · SANS ISC / DShield',
    requiresKeyId: 'cloudflare-radar',
    updateInterval,

    init(mapViewer, context = {}) {
      if (viewer) throw new Error('Cyber layer is already initialized');
      viewer = mapViewer;
      panelHandle = context?.panel || null;
      try {
        const draw = drawOf(viewer);
        const order = spriteDrawOrder('cyber');
        markers = draw.icons({
          id: 'cyber:markers',
          show: false,
          drawOrder: order,
        });
        flows = draw.lines({
          id: 'cyber:flows',
          show: false,
          drawOrder: order - 1,
        });
        shodanMarkers = draw.icons({
          id: 'cyber:shodan',
          show: false,
          drawOrder: order,
        });
        shodanLinks = draw.lines({
          id: 'cyber:shodan-links',
          show: false,
          drawOrder: order - 1,
        });
        iodaMarkers = draw.icons({
          id: 'cyber:ioda',
          show: false,
          drawOrder: order,
        });
        investigateMarker = draw.icons({
          id: 'cyber:investigate',
          show: false,
          drawOrder: order + 1,
        });
        caseMarkers = draw.icons({
          id: 'cyber:case',
          show: false,
          drawOrder: order + 1,
        });
        newsMarkers = draw.icons({
          id: 'cyber:news',
          show: false,
          drawOrder: order,
        });
      } catch {
        markers = null;
        flows = null;
        shodanMarkers = null;
        shodanLinks = null;
        iodaMarkers = null;
        investigateMarker = null;
        caseMarkers = null;
        newsMarkers = null;
      }
      installClick();
    },

    enable() {
      enabled = true;
      showSets(true);
      installClick();
    },

    disable() {
      enrichmentGeneration++;
      for (const controller of enrichmentRequests) controller.abort();
      enrichmentRequests.clear();
      request?.abort();
      request = null;
      enabled = false;
      loading = false;
      radar = null;
      dshield = null;
      kev = null;
      iodaSnapshot = null;
      kevByCve.clear();
      enrichmentResults.clear();
      enrichmentPending.clear();
      otxResults.clear();
      otxPending.clear();
      selectedOtxKey = null;
      shodanSearch = null;
      shodanAreaSearch = null;
      selectedShodan = null;
      radarError = null;
      dshieldError = null;
      kevError = null;
      iodaError = null;
      markers?.set([]);
      flows?.set([]);
      shodanMarkers?.set([]);
      shodanLinks?.set([]);
      iodaMarkers?.set([]);
      newsMarkers?.set([]);
      if (newsMarkers) newsMarkers.show = false;
      bulletins = null;
      bulletinsError = null;
      drawn = { countries: 0, flows: 0, shodan: 0, ioda: 0 };
      showSets(false);
      selectedRadar = null;
      selectedIoda = null;
      notify();
      notifyThreatIntel();
    },

    async update() {
      if (!enabled) return false;
      request?.abort();
      const controller = new AbortController();
      request = controller;
      loading = true;
      notify();
      const tasks = [];
      if (radarEnabled)
        tasks.push(
          source.getRadarSnapshot({ signal: controller.signal }).then(
            (value) => ({ provider: RADAR_SOURCE, value }),
            (error) => ({ provider: RADAR_SOURCE, error }),
          ),
        );
      if (dshieldEnabled)
        tasks.push(
          source.getDshieldSnapshot({ signal: controller.signal }).then(
            (value) => ({ provider: DSHIELD_SOURCE, value }),
            (error) => ({ provider: DSHIELD_SOURCE, error }),
          ),
        );
      if (iodaEnabled)
        tasks.push(
          source.getIodaSnapshot({ signal: controller.signal }).then(
            (value) => ({ provider: IODA_SOURCE, value }),
            (error) => ({ provider: IODA_SOURCE, error }),
          ),
        );
      if (typeof source.getBulletins === 'function')
        tasks.push(
          source.getBulletins({ signal: controller.signal }).then(
            (value) => ({ provider: 'bulletins', value }),
            (error) => ({ provider: 'bulletins', error }),
          ),
        );
      tasks.push(
        source.getKevSnapshot({ signal: controller.signal }).then(
          (value) => ({ provider: KEV_SOURCE, value }),
          (error) => ({ provider: KEV_SOURCE, error }),
        ),
      );
      try {
        const outcomes = await Promise.all(tasks);
        if (controller.signal.aborted || request !== controller || !enabled)
          return false;
        for (const outcome of outcomes) {
          if (outcome.error) {
            if (outcome.provider === RADAR_SOURCE)
              radarError = outcome.error.message;
            else if (outcome.provider === DSHIELD_SOURCE)
              dshieldError = outcome.error.message;
            else if (outcome.provider === IODA_SOURCE)
              iodaError = outcome.error.message;
            else if (outcome.provider === 'bulletins')
              bulletinsError = outcome.error.message;
            else kevError = outcome.error.message;
            continue;
          }
          if (outcome.provider === RADAR_SOURCE) {
            radar = outcome.value;
            radarError = null;
          } else if (outcome.provider === DSHIELD_SOURCE) {
            dshield = outcome.value;
            dshieldError = null;
          } else if (outcome.provider === IODA_SOURCE) {
            iodaSnapshot = outcome.value;
            iodaError = null;
          } else if (outcome.provider === 'bulletins') {
            bulletins = outcome.value;
            bulletinsError = null;
          } else {
            kev = outcome.value;
            kevError = null;
            kevByCve.clear();
            for (const vulnerability of kev.vulnerabilities || [])
              kevByCve.set(vulnerability.cveId, vulnerability);
            if (typeof source.getKevScores === 'function') {
              const ids = rankKev(kev.vulnerabilities, kevScores, 'severity')
                .slice(0, 20)
                .map((row) => row.cveId);
              try {
                const scored = await source.getKevScores(ids, {
                  signal: controller.signal,
                });
                if (
                  controller.signal.aborted ||
                  request !== controller ||
                  !enabled
                )
                  return false;
                for (const [id, score] of Object.entries(scored?.scores || {}))
                  kevScores.set(id, score);
              } catch {
                // Scores are extra. The catalog still shows.
              }
            }
          }
        }
        renderRadar();
        renderNews();
        if (selectedRadar) {
          const popupPosition = selectedRadar.popupPosition;
          const refreshed = findRadarSelection(
            selectedRadar.type === 'flow'
              ? `cyber-flow:${selectedRadar.id}`
              : selectedRadar.entityId,
          );
          selectedRadar = refreshed ? { ...refreshed, popupPosition } : null;
        }
        if (selectedIoda) {
          const popupPosition = selectedIoda.popupPosition;
          const refreshed = findIodaSelection(
            `cyber-ioda:${selectedIoda.countryCode}`,
          );
          selectedIoda = refreshed ? { ...refreshed, popupPosition } : null;
        }
        notifyThreatIntel();
        // A feed that is down or waiting on a key still counts as an update.
        // Returning false would refuse to turn the layer on.
        return true;
      } finally {
        if (request === controller) {
          request = null;
          loading = false;
          notify();
        }
      }
    },

    setParams,
    getParams() {
      return { radarEnabled, dshieldEnabled, iodaEnabled };
    },
    // The dedicated panel owns the details. A context card must not title
    // itself with a raw entity id such as "cyber:location:US".
    recordIdForPick() {
      return null;
    },
    getRowControls() {
      const chips = [
        {
          id: 'cyber-radar',
          label: 'Cloudflare Radar', // i18n-ignore
          active: radarEnabled,
          params: { radarEnabled: !radarEnabled },
          title: radarEnabled // i18n-ignore
            ? 'Hide Radar aggregates'
            : 'Show Radar aggregates',
        },
        {
          id: 'cyber-dshield',
          label: 'DShield', // i18n-ignore
          active: dshieldEnabled,
          params: { dshieldEnabled: !dshieldEnabled },
          title: dshieldEnabled // i18n-ignore
            ? 'Hide DShield observations'
            : 'Show DShield observations',
        },
        {
          id: 'cyber-ioda',
          label: 'IODA Connectivity', // i18n-ignore
          active: iodaEnabled,
          params: { iodaEnabled: !iodaEnabled },
          title: iodaEnabled ? 'Hide IODA events' : 'Show IODA events', // i18n-ignore
        },
      ];
      const items = [];
      if (radarEnabled && radar) {
        for (const observation of radar.observations) {
          items.push({
            id: observation.id,
            lead: `Radar ${observation.category.endsWith('-origin') ? 'origin' : 'target'} · ${observation.rank}`,
            text: `${observation.locationName} · ${formatShare(observation.share)} · country aggregate`,
            disabled: true,
          });
        }
      }
      if (dshieldEnabled && dshield) {
        for (const observation of dshield.observations) {
          items.push({
            id: observation.id,
            lead: `DShield IP · ${observation.rank}`,
            text: `${observation.indicator?.value || 'Unavailable'}${observation.hostname ? ` · ${observation.hostname}` : ''} · no geographic data`,
            disabled: true,
          });
        }
        for (const port of dshield.ports) {
          items.push({
            id: `dshield-port-${port.port}`,
            lead: `DShield port · ${port.rank}`,
            text: `${port.port}/${port.protocol} · ${port.label}`,
            disabled: true,
          });
        }
      }
      if (iodaEnabled && iodaSnapshot)
        for (const country of iodaSnapshot.countries)
          items.push({
            id: country.id,
            lead: `IODA country event · ${country.eventCount}`,
            text: `${country.countryName} · country reference point`,
            disabled: true,
          });
      const infos = [];
      if (radarEnabled) {
        infos.push(
          `Cloudflare Radar · ${sourceStatus(RADAR_SOURCE, radar, radarError)}${radar?.stale ? ' · cached data' : ''}`,
        );
      }
      if (dshieldEnabled) {
        infos.push(
          `SANS ISC / DShield · ${sourceStatus(DSHIELD_SOURCE, dshield, dshieldError)}${dshield?.stale ? ' · cached data' : ''}`,
        );
        if (dshield) infos.push(dshield.notice);
      }
      if (iodaEnabled)
        infos.push(
          `IODA · ${sourceStatus(IODA_SOURCE, iodaSnapshot, iodaError)}${iodaSnapshot?.stale ? ' · cached data' : ''}`,
        );
      return {
        chips,
        list: {
          ariaLabel: 'Cyber provider observations', // i18n-ignore
          items: items.slice(0, 40),
        },
        info: infos.join('\n'),
        infoTitle:
          'Orange-red person symbols mark origin countries; blue crosshairs mark target countries; purple sword-and-shield symbols mark countries in both roles. Red-to-blue arrows show only Cloudflare-reported top origin-target country pairs (up to 10), with red at the origin and blue at the target; an unconnected marker has no pair in that displayed set. Cyan outage-globe symbols mark IODA country-level events at reference points, not precise outage sites. Gold server symbols mark optional Shodan devices from an operator-triggered area search and show approximate IP network positions. When devices share one location, their symbols are individually offset for visibility and connected to their common anchor; offsets are not measured locations. Arrows are aggregate associations, not physical routes. DShield observations appear in Cyber Threat Intel and may include false positives.',
      };
    },
    setThreatIntelListener(listener) {
      threatIntelListener = typeof listener === 'function' ? listener : null;
      notifyThreatIntel();
    },
    clearShodanSelection() {
      selectedShodan = null;
      notifyThreatIntel();
    },
    clearShodanAreaSearch() {
      shodanAreaSearch = null;
      selectedShodan = null;
      renderRadar();
      notifyThreatIntel();
    },
    clearMapSelection() {
      selectedShodan = null;
      selectedRadar = null;
      selectedIoda = null;
      notifyThreatIntel();
    },
    getThreatIntelState() {
      return {
        enabled,
        selectedRadar: selectedRadar ? { ...selectedRadar } : null,
        selectedIoda: selectedIoda ? { ...selectedIoda } : null,
        kevSnapshot: kev,
        kevScores: Object.fromEntries(kevScores),
        onLocateCve: async (cveId, { fly = false } = {}) => {
          try {
            const sitesResponse = await fetch(
              '/api/ot-sites?west=-180&south=-60&east=180&north=75',
            );
            const sitesPayload = sitesResponse.ok
              ? await sitesResponse.json()
              : {};
            const place = cveMapPlace(cveId, {
              advisories: sitesPayload.advisories,
              sites: sitesPayload.sites,
            });
            if (!place) return null;
            if (fly)
              findCamera(viewer)?.flyTo?.(
                {
                  lon: place.longitude,
                  lat: place.latitude,
                  height: 80_000,
                },
                { durationS: 1.6 },
              );
            return place;
          } catch {
            return null;
          }
        },
        kevError,
        kevLoading: loading,
        enrichmentResults: Object.fromEntries(enrichmentResults),
        enrichmentPending: [...enrichmentPending],
        shodanSearch,
        enrichmentMessage,
        otxResults: Object.fromEntries(otxResults),
        otxPending: [...otxPending],
        selectedOtxKey,
        onOtxLookup: lookupOtxIndicator,
        onInvestigate: (query) =>
          typeof source.investigate === 'function'
            ? source.investigate(query)
            : Promise.reject(new Error('Investigation is not available.')),
        onFlyToInvestigate: (place) => showInvestigatePlace(place),
        onShowCase: (places, index) => showCasePlaces(places, index),
        stories: bulletins?.stories || [],
        threatFeeds: bulletins?.feeds || null,
        bulletinsError,
        radarWatch: (radar?.observations || []).slice(0, 30).map((row) => ({
          id: row.id,
          title: row.locationName,
          country: row.locationCode,
          countryName: row.locationName,
          text: row.locationName,
        })),
        onEnrichIp: enrichIp,
        onShodanSearch: runShodanSearch,
        shodanAreaSearch,
        selectedShodan,
        onClearShodanSelection: () => layer.clearShodanSelection(),
        onClearMapSelection: () => layer.clearMapSelection(),
        onShodanAreaSearch: runShodanAreaSearch,
        onClearShodanAreaSearch: () => layer.clearShodanAreaSearch(),
        nonGeographicProviders: [
          ...(dshieldEnabled
            ? [
                {
                  id: DSHIELD_SOURCE,
                  label: 'SANS ISC / DShield', // i18n-ignore
                  status: sourceStatus(DSHIELD_SOURCE, dshield, dshieldError),
                  fetchedAt: dshield?.fetchedAt || null,
                  stale: dshield?.stale === true,
                  attribution:
                    dshield?.attribution ||
                    'SANS Internet Storm Center / DShield',
                  notice:
                    dshield?.notice ||
                    'Reported source data; it may include false positives and is not a blocklist.',
                  observations: dshield?.observations || [],
                  ports: dshield?.ports || [],
                  enrichmentResults: Object.fromEntries(enrichmentResults),
                  enrichmentPending: [...enrichmentPending],
                  otxResults: Object.fromEntries(otxResults),
                  otxPending: [...otxPending],
                  selectedOtxKey,
                  onOtxLookup: lookupOtxIndicator,
                  shodanSearch,
                  onEnrichIp: enrichIp,
                  onShodanSearch: runShodanSearch,
                  shodanAreaSearch,
                  selectedShodan,
                  onShodanAreaSearch: runShodanAreaSearch,
                  error: dshieldError,
                  kevSnapshot: kev,
                },
              ]
            : []),
          ...(iodaEnabled
            ? [
                {
                  id: IODA_SOURCE,
                  label: 'IODA Internet Disruptions', // i18n-ignore
                  status: sourceStatus(IODA_SOURCE, iodaSnapshot, iodaError),
                  fetchedAt: iodaSnapshot?.fetchedAt || null,
                  stale: iodaSnapshot?.stale === true,
                  attribution:
                    iodaSnapshot?.attribution ||
                    'IODA · Georgia Tech Internet Intelligence Lab',
                  error: iodaError,
                  events: iodaSnapshot?.events || [],
                  countries: iodaSnapshot?.countries || [],
                },
              ]
            : []),
        ],
      };
    },
    getAnalystRecords(maxCount = 100) {
      const limit = Number.isInteger(maxCount)
        ? Math.max(1, Math.min(maxCount, 100))
        : 100;
      return records()
        .slice(0, limit)
        .map((record) => ({ ...record }));
    },
    getStats() {
      const issues = [radarError, dshieldError, kevError, iodaError].filter(
        Boolean,
      );
      const countryCount = drawn.countries;
      const flowCount = drawn.flows;
      const shodanCount = drawn.shodan;
      const iodaCount = drawn.ioda;
      const hasProviderData = Boolean(
        (radarEnabled && radar) ||
        (dshieldEnabled && dshield) ||
        (iodaEnabled && iodaSnapshot),
      );
      const radarNeedsKey =
        radarEnabled && radarError?.includes('needs a token') === true;
      return {
        count: countryCount + flowCount + shodanCount + iodaCount,
        // i18n-ignore
        countLabel:
          countryCount || flowCount || shodanCount || iodaCount
            ? t(
                '{countries} Radar countries · {flows} flows · {shodan} Shodan · {ioda} IODA countries',
                {
                  countries: countryCount,
                  flows: flowCount,
                  shodan: shodanCount,
                  ioda: iodaCount,
                },
              )
            : t('Provider observations'),
        loading,
        keyRequired: radarNeedsKey,
        stale: Boolean(
          radar?.stale || dshield?.stale || kev?.stale || iodaSnapshot?.stale,
        ),
        error: issues.length && !hasProviderData ? issues.join(' · ') : null,
        radarCount: radarEnabled ? radar?.observations.length || 0 : 0,
        dshieldCount: dshieldEnabled ? dshield?.observations.length || 0 : 0,
        iodaEventCount: iodaEnabled ? iodaSnapshot?.events.length || 0 : 0,
        source: 'Cloudflare Radar · SANS ISC / DShield · IODA',
      };
    },
    destroy() {
      layer.disable();
      enrichmentResults.clear();
      enrichmentPending.clear();
      shodanSearch = null;
      shodanAreaSearch = null;
      removeClick?.();
      removeClick = null;
      panelHandle = null;
      threatIntelListener = null;
      markers = null;
      flows = null;
      shodanMarkers = null;
      shodanLinks = null;
      iodaMarkers = null;
      investigateMarker = null;
      caseMarkers = null;
      viewer = null;
    },
  };
  return layer;
}
