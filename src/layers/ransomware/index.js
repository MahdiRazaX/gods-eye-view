import { formatNumber, getLocale, msg, t, tn } from '../../i18n/index.js';
import { spriteDrawOrder } from '../../data/spriteOrder.js';
import { fromDegrees } from '../../geo/ellipsoid.js';
import { drawOf, findFrame } from '../../render/rendererOf.js';
import { inputFor } from '../../input/dispatcher.js';
import {
  DEFAULT_RANSOM_WINDOW,
  RANSOM_WINDOWS,
  normalizeRansomSector,
  ransomMarkerPixelSize,
  summarizeRansomClaims,
} from './records.js';

export {
  DEFAULT_RANSOM_WINDOW,
  RANSOM_WINDOWS,
  ransomMarkerPixelSize,
} from './records.js';
export { createRansomwareVictimsSource } from './source.js';

const LAYER_ID = 'ransomware-victims';
const PICK_PREFIX = 'ransom:';
const SET_ID = 'ransomware-victims:dots';
const UNAVAILABLE = msg('Ransomware claims are unavailable right now');
const CAVEAT = msg(
  "These are unverified claims posted by criminal groups. Some are false. Each dot is only the victim's country. Data: ransomware.live",
);

const DOT =
  '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">' +
  '<circle cx="32" cy="32" r="18" fill="#c73e3a"/>' +
  '<circle cx="32" cy="32" r="28" fill="#c73e3a" fill-opacity="0.35"/>' +
  '</svg>';
const DOT_ON =
  '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">' +
  '<circle cx="32" cy="32" r="18" fill="#c73e3a"/>' +
  '<circle cx="32" cy="32" r="28" fill="none" stroke="#f0c14a" stroke-width="4"/>' +
  '</svg>';

const WINDOW_LABELS = Object.freeze({
  '24h': msg('24h'),
  '72h': msg('72h'),
  '7d': msg('7 days'),
});

function defaultSchedule(fn) {
  if (typeof globalThis.requestAnimationFrame === 'function') {
    const id = globalThis.requestAnimationFrame(fn);
    return () => globalThis.cancelAnimationFrame?.(id);
  }
  const id = setTimeout(fn, 48);
  id.unref?.();
  return () => clearTimeout(id);
}

function countryLabel(code) {
  try {
    const name = new Intl.DisplayNames([getLocale()], { type: 'region' }).of(
      code,
    );
    return name && name !== code ? name : code;
  } catch {
    return code;
  }
}

function postedLabel(ms) {
  try {
    const text = new Intl.DateTimeFormat(getLocale(), {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZone: 'UTC',
      hourCycle: 'h23',
    }).format(ms);
    return `${text} UTC`;
  } catch {
    return `${new Date(ms).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  }
}

/**
 * Ransomware victim claims as one pulsing dot per country. The dot's size is
 * how many claims were posted in the selected window. A country's list shows
 * the date, sector, country and group; the organisation name stays hidden
 * until that row is opened.
 */
export function createRansomwareVictimsLayer({
  source,
  picking = null,
  pointer = null,
  input = (viewer) => inputFor(viewer),
  now = () => Date.now(),
  scheduleFrame = defaultSchedule,
} = {}) {
  if (typeof source?.getSnapshot !== 'function')
    throw new TypeError('Ransomware victims require a snapshot source');

  let _viewer = null;
  let _enabled = false;
  let _markers = null;
  let _request = null;
  let _panel = null;
  let _clickHandler = null;
  let _claims = [];
  let _unplaced = 0;
  let _fetchedAt = null;
  let _stale = false;
  let _partial = false;
  let _unavailable = false;
  let _lastError = null;
  let _loading = false;
  let _window = DEFAULT_RANSOM_WINDOW;
  let _sector = 'all';
  let _country = '';
  let _reveal = '';
  let _signature = '';
  let _pulse = 1;
  let _stopPulse = null;

  const notify = () => _panel?.invalidate();
  const render = () => {
    if (_viewer) findFrame(_viewer)?.requestRender('ransomware-victims');
  };
  const summary = () =>
    summarizeRansomClaims(_claims, {
      windowId: _window,
      sector: _sector,
      now: now(),
    });

  function stopPulse() {
    _stopPulse?.();
    _stopPulse = null;
  }

  function startPulse() {
    stopPulse();
    if (!_enabled) return;
    const tick = () => {
      _stopPulse = null;
      if (!_enabled || !_markers) return;
      const next =
        Math.round(
          (1 + 0.16 * Math.sin(((now() % 1800) / 1800) * Math.PI * 2)) * 50,
        ) / 50;
      if (next !== _pulse && _markers) {
        _pulse = next;
        const items = [];
        for (const [id, item] of _markerItems())
          items.push({ ...item, scale: _pulse });
        if (items.length) _markers.upsert(items);
        render();
      }
      _stopPulse = scheduleFrame(tick);
    };
    _stopPulse = scheduleFrame(tick);
  }

  function _markerItems() {
    const view = summary();
    const items = new Map();
    for (const row of view.countries) {
      const size = ransomMarkerPixelSize(row.count);
      const selected = row.country === _country;
      items.set(`${PICK_PREFIX}${row.country}`, {
        id: `${PICK_PREFIX}${row.country}`,
        pos: fromDegrees(row.lon, row.lat),
        image: { svg: selected ? DOT_ON : DOT },
        size: [size, size],
        scale: _pulse,
        height: 'absolute',
        disableDepthTest: Number.POSITIVE_INFINITY,
        show: true,
      });
    }
    return items;
  }

  function paint() {
    if (!_markers) return;
    const items = _markerItems();
    const signature =
      [...items.keys()].join(',') +
      `|${_window}|${_sector}|${_country}|${_pulse}`;
    if (signature === _signature) return;
    _signature = signature;
    _markers.set([...items.values()]);
    render();
  }

  function pickedCountry(pickId) {
    if (typeof pickId !== 'string' || !pickId.startsWith(PICK_PREFIX))
      return '';
    const code = pickId.slice(PICK_PREFIX.length);
    return summary().countries.some((row) => row.country === code) ? code : '';
  }

  function installClick() {
    if (!picking || _clickHandler || !_viewer) return;
    picking.registerPickOwner(
      LAYER_ID,
      (pickedId) =>
        typeof pickedId === 'string' && pickedId.startsWith(PICK_PREFIX),
    );
    let clicks = null;
    try {
      clicks = input(_viewer) ?? null;
    } catch {
      clicks = null;
    }
    if (!clicks) return;
    _clickHandler = clicks.onClick((click) => {
      if (pointer && !pointer.isPointerFree()) return;
      const picked = click.topHit;
      const pickId = picked ? (picking.resolvePickId(picked) ?? null) : null;
      const code = pickedCountry(pickId);
      if (code) {
        _country = _country === code ? '' : code;
        _reveal = '';
        _signature = '';
        paint();
        notify();
        return;
      }
      if (pickId && picking.isOwnedByOtherLayer(LAYER_ID, pickId)) return;
      if (_country) {
        _country = '';
        _reveal = '';
        _signature = '';
        paint();
        notify();
      }
    });
  }

  function removeClick() {
    _clickHandler?.();
    _clickHandler = null;
    picking?.unregisterPickOwner(LAYER_ID);
  }

  const layer = {
    id: LAYER_ID,
    name: 'Ransomware Victims',
    icon: '●',
    source: 'ransomware.live',
    // The proxy refreshes about every 15 minutes. This only notices that.
    updateInterval: 5 * 60 * 1000,

    init(viewer, { panel = null } = {}) {
      if (_viewer)
        throw new Error('Ransomware victims layer is already initialized');
      _viewer = viewer;
      _panel = panel;
      _markers = drawOf(viewer).icons({
        id: SET_ID,
        blend: 'translucent',
        drawOrder: spriteDrawOrder(LAYER_ID),
        show: false,
      });
    },

    enable() {
      _enabled = true;
      if (_markers) _markers.show = true;
      installClick();
      paint();
      startPulse();
    },

    disable() {
      _enabled = false;
      _request?.abort();
      _request = null;
      if (_markers) _markers.show = false;
      removeClick();
      stopPulse();
      render();
    },

    async update(_viewer, { signal } = {}) {
      if (!_enabled || !_markers) return false;
      _request?.abort();
      const request = new AbortController();
      _request = request;
      const onAbort = () => request.abort();
      if (signal?.aborted) request.abort();
      else signal?.addEventListener?.('abort', onAbort, { once: true });
      _loading = _claims.length === 0;
      notify();
      try {
        const snapshot = await source.getSnapshot({ signal: request.signal });
        if (request.signal.aborted || _request !== request || !_enabled)
          return false;
        _claims = snapshot.claims;
        _unplaced = snapshot.unplaced;
        _fetchedAt = snapshot.fetchedAt;
        _stale = snapshot.stale === true;
        _partial = snapshot.partial === true;
        _unavailable = snapshot.unavailable === true && _claims.length === 0;
        _lastError = _unavailable ? UNAVAILABLE : null;
        if (
          _country &&
          !summary().countries.some((row) => row.country === _country)
        ) {
          _country = '';
          _reveal = '';
        }
        _signature = '';
        _loading = false;
        paint();
        notify();
        return true;
      } catch (error) {
        if (request.signal.aborted || _request !== request || !_enabled)
          return false;
        console.warn('[Data:Ransomware] Fetch error:', error);
        _loading = false;
        if (_claims.length) _stale = true;
        else {
          _unavailable = true;
          _lastError = UNAVAILABLE;
        }
        notify();
        return false;
      } finally {
        signal?.removeEventListener?.('abort', onAbort);
        if (_request === request) _request = null;
      }
    },

    destroy() {
      layer.disable();
      if (_markers) {
        _markers.dispose();
        _markers = null;
      }
      _claims = [];
      _viewer = null;
      _panel = null;
    },

    /**
     * The dot's pick id is only a country code. Context would title a card
     * with that id, so the country list in the layer row is the record.
     */
    recordIdForPick() {
      return null;
    },

    getParams() {
      return { window: _window, sector: _sector };
    },

    setParams(params = {}) {
      if (Object.hasOwn(params, 'window') && RANSOM_WINDOWS[params.window])
        _window = params.window;
      if (Object.hasOwn(params, 'sector')) {
        const sector = normalizeRansomSector(params.sector);
        if (sector) _sector = sector;
      }
      if (Object.hasOwn(params, 'country')) {
        const country = String(params.country || '').toUpperCase();
        _country = /^[A-Z]{2}$/.test(country) ? country : '';
        _reveal = '';
      }
      if (Object.hasOwn(params, 'reveal')) {
        const id = typeof params.reveal === 'string' ? params.reveal : '';
        _reveal = _reveal === id ? '' : id;
      }
      const visible = new Set(summary().claims.map((claim) => claim.id));
      if (_reveal && !visible.has(_reveal)) _reveal = '';
      _signature = '';
      paint();
      notify();
      return true;
    },

    getMapSwatch() {
      return [{ color: '#c73e3a', labelKey: msg('Victim claims') }];
    },

    getRowControls() {
      const view = summary();
      const here = _country
        ? view.claims.filter((claim) => claim.country === _country)
        : [];
      const sectors = view.sectors.slice(0, 12);
      if (_sector !== 'all' && !sectors.some((row) => row.slug === _sector)) {
        sectors.push({ slug: _sector, label: _sector, count: 0 });
      }
      const chips = [
        ...Object.keys(RANSOM_WINDOWS).map((id) => ({
          id: `window-${id}`,
          label: t(WINDOW_LABELS[id]),
          active: _window === id,
          params: { window: id },
        })),
        {
          id: 'sector-all',
          label: t('All sectors'),
          active: _sector === 'all',
          params: { sector: 'all' },
        },
        ...sectors.map((row) => ({
          id: `sector-${row.slug}`,
          label: row.label,
          count: row.count,
          active: _sector === row.slug,
          params: { sector: row.slug },
        })),
      ];
      if (_country) {
        chips.push({
          id: 'clear-country',
          label: t('All countries'),
          active: false,
          title: t("Leave this country's list"),
          params: { country: '' },
        });
      }
      let status = t('Tap a country to see the claims posted there.');
      if (_loading && !_claims.length) status = t('Loading claims…');
      else if (_unavailable) status = t(UNAVAILABLE);
      else if (!view.claims.length) status = t('No claims in this window.');
      else if (_country) {
        const name = countryLabel(_country);
        status = tn(
          here.length,
          '{country}: {count} claim. Tap a row to show the organisation.',
          '{country}: {count} claims. Tap a row to show the organisation.',
          { country: name, count: formatNumber(here.length) },
        );
      }
      const notes = [status, t(CAVEAT)];
      if (_stale && _claims.length)
        notes.push(t('Showing saved claims. The live feed did not answer.'));
      if (_partial)
        notes.push(
          t('Part of the feed did not answer, so this window can be short.'),
        );
      if (_unplaced > 0)
        notes.push(
          t('Some claims had no country, so they are not on the globe.'),
        );
      const items = here.slice(0, 40).map((claim) => {
        const open = _reveal === claim.id && claim.victim;
        return {
          id: claim.id,
          lead: postedLabel(claim.postedAt),
          text: `${claim.sector} · ${countryLabel(claim.country)} · ${claim.group}`,
          note: open ? claim.victim : t('Show name'),
          title: open
            ? claim.victim
            : t('Show the organisation named in this claim'),
          active: Boolean(open),
          params: { reveal: claim.id },
        };
      });
      return {
        chips,
        info: notes.join(' '),
        infoTitle: t(CAVEAT),
        list: items.length
          ? {
              ariaLabel: _country
                ? t('Claims in {country}', { country: countryLabel(_country) })
                : t('Recent claims'),
              items,
            }
          : null,
      };
    },

    getStats() {
      const view = summary();
      return {
        count: view.claims.length,
        lastUpdate: _fetchedAt,
        stale: _stale && _claims.length > 0,
        loading: _loading,
        error: _lastError,
      };
    },
  };
  return layer;
}
