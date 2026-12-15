import { formatNumber, getLocale, msg, t, tn } from '../../i18n/index.js';
import { spriteDrawOrder } from '../../data/spriteOrder.js';
import { fromDegrees } from '../../geo/ellipsoid.js';
import { drawOf, findFrame } from '../../render/rendererOf.js';
import { inputFor } from '../../input/dispatcher.js';
import {
  DEFAULT_RANSOM_WINDOW,
  RANSOM_WINDOWS,
  normalizeRansomSector,
  claimPoint,
  ransomCountryCentre,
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
const PLACED = msg(
  'No city was published. This dot is spread inside the country so claims do not sit on one point.',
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
  let _card = null;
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

  function claimById(id) {
    return summary().claims.find((claim) => claim.id === id) || null;
  }

  function _markerItems() {
    const view = summary();
    const items = new Map();
    for (const claim of view.claims) {
      const point = claimPoint(claim.country, claim.id);
      if (!point) continue;
      const selected = claim.id === _reveal;
      const size = selected ? 28 : 18;
      items.set(`${PICK_PREFIX}${claim.id}`, {
        id: `${PICK_PREFIX}${claim.id}`,
        pos: fromDegrees(point.lon, point.lat),
        image: { svg: selected ? DOT_ON : DOT },
        size: [size, size],
        scale: _pulse,
        height: 'absolute',
        disableDepthTest: Number.POSITIVE_INFINITY,
        show: true,
        meta: { countryLevel: true },
      });
    }
    return items;
  }

  function showCard(id) {
    const doc = globalThis.document;
    if (!doc?.body) return;
    const view = summary();
    const claim = view.claims.find((item) => item.id === id) || null;
    if (!_enabled || !claim) {
      _card?.remove();
      _card = null;
      return;
    }
    const siblings = view.claims.filter(
      (item) => item.country === claim.country,
    );
    const index = Math.max(
      0,
      siblings.findIndex((item) => item.id === claim.id),
    );
    if (!_card) {
      _card = doc.createElement('div');
      _card.id = 'ransom-victim-card';
      _card.setAttribute('role', 'dialog');
      doc.body.append(_card);
    }
    const narrow = (globalThis.innerWidth || 1200) < 760;
    _card.style.cssText = [
      'position:fixed',
      'z-index:40',
      narrow ? 'left:12px' : 'left:400px',
      narrow ? 'right:12px' : 'right:auto',
      narrow ? 'top:56px' : 'top:72px',
      narrow ? 'width:auto' : 'width:min(360px,calc(100vw - 24px))',
      'max-height:min(72vh,540px)',
      'overflow:auto',
      'padding:14px 16px',
      'border-radius:12px',
      'border:1px solid rgba(199,62,58,.85)',
      'background:rgba(8,14,24,.94)',
      'color:#e7eef8',
      'font:13px/1.45 system-ui,sans-serif',
    ].join(';');
    _card.replaceChildren();
    const title = doc.createElement('strong');
    title.textContent = claim.victim || t('Unnamed organisation');
    _card.append(title);
    const investigateRow = doc.createElement('div');
    const addInvestigate = (kind, value) => {
      if (!value) return;
      const control = doc.createElement('div');
      control.setAttribute('role', 'button');
      control.tabIndex = 0;
      control.textContent =
        kind === 'domain' ? 'Investigate website' : 'Investigate'; // i18n-ignore
      control.style.cssText =
        'display:inline-block;margin:6px 8px 6px 0;padding:4px 8px;border-radius:8px;background:rgba(255,255,255,.08);cursor:pointer';
      const go = () => {
        doc.dispatchEvent(
          new CustomEvent('gev-investigate', { detail: { kind, value } }),
        );
      };
      control.addEventListener('click', go);
      investigateRow.append(control);
    };
    addInvestigate('organisation', claim.victim);
    addInvestigate('domain', claim.domain);
    const addCase = doc.createElement('div');
    addCase.setAttribute('role', 'button');
    addCase.tabIndex = 0;
    addCase.textContent = 'Add to case'; // i18n-ignore
    addCase.style.cssText =
      'display:inline-block;margin:6px 8px 6px 0;padding:4px 8px;border-radius:8px;background:rgba(255,255,255,.08);cursor:pointer';
    addCase.addEventListener('click', () => {
      doc.dispatchEvent(
        new CustomEvent('gev-add-case', {
          detail: {
            kind: 'ransomware',
            title: claim.victim || claim.domain || 'Ransomware claim', // i18n-ignore
            source: 'ransomware.live',
            sourceUrl: 'https://www.ransomware.live/',
            caveat:
              'These are unverified claims posted by criminal groups. Some are false.',
            lines: [
              claim.sector ? `Sector: ${claim.sector}` : '',
              claim.group ? `Group: ${claim.group}` : '',
              claim.country ? `Country: ${claim.country}` : '',
              claim.domain ? `Website: ${claim.domain}` : '',
            ].filter(Boolean),
          },
        }),
      );
    });
    investigateRow.append(addCase);
    _card.append(investigateRow);
    const lines = [
      `${t('Sector')}: ${claim.sector}`,
      `${t('Date claimed')}: ${postedLabel(claim.postedAt)}`,
      `${t('Group')}: ${claim.group}`,
      `${t('Country')}: ${countryLabel(claim.country)}`,
    ];
    if (claim.domain) lines.push(`${t('Website')}: ${claim.domain}`);
    for (const text of lines) {
      const row = doc.createElement('p');
      row.style.margin = '0 0 6px';
      row.textContent = text;
      _card.append(row);
    }
    const placed = doc.createElement('p');
    placed.style.margin = '0 0 6px';
    placed.textContent = t(PLACED);
    _card.append(placed);
    const caveat = doc.createElement('p');
    caveat.style.margin = '0 0 8px';
    caveat.textContent = t(CAVEAT);
    _card.append(caveat);
    if (siblings.length > 1) {
      const step = doc.createElement('p');
      step.style.margin = '0 0 8px';
      step.textContent = t('{n} of {total} in {country}', {
        n: String(index + 1),
        total: String(siblings.length),
        country: countryLabel(claim.country),
      });
      _card.append(step);
      const controls = doc.createElement('div');
      for (const [label, delta] of [
        [t('Previous claim'), -1],
        [t('Next claim'), 1],
      ]) {
        const control = doc.createElement('div');
        control.setAttribute('role', 'button');
        control.tabIndex = 0;
        control.textContent = label;
        control.style.cssText =
          'display:inline-block;margin:0 8px 0 0;padding:4px 8px;border-radius:8px;background:rgba(255,255,255,.08);cursor:pointer';
        const go = () => {
          const next =
            siblings[(index + delta + siblings.length) % siblings.length];
          _reveal = next.id;
          _country = next.country;
          _signature = '';
          paint();
          showCard(next.id);
          notify();
        };
        control.addEventListener('click', go);
        control.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' || event.key === ' ') go();
        });
        controls.append(control);
      }
      _card.append(controls);
    }
    const link = doc.createElement('a');
    link.href = 'https://www.ransomware.live/';
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = t('Open ransomware.live');
    link.style.display = 'block';
    link.style.marginTop = '8px';
    _card.append(link);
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

  function pickedClaim(pickId) {
    if (typeof pickId !== 'string' || !pickId.startsWith(PICK_PREFIX))
      return null;
    return claimById(pickId.slice(PICK_PREFIX.length));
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
      const claim = pickedClaim(pickId);
      if (claim) {
        const same = _reveal === claim.id;
        _reveal = same ? '' : claim.id;
        _country = same ? '' : claim.country;
        _signature = '';
        paint();
        showCard(_reveal);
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
      _card?.remove();
      _card = null;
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
        globalThis.document?.dispatchEvent?.(
          new CustomEvent('gev-cyber-feed', {
            detail: {
              source: 'ransomware.live',
              records: _claims.slice(0, 80).map((claim) => ({
                id: claim.id,
                title: claim.victim || claim.domain || claim.country,
                country: claim.country,
                countryName: countryLabel(claim.country),
                sector: claim.sector,
                domain: claim.domain,
                org: claim.victim,
                text: `${claim.victim || ''} ${claim.group || ''} ${claim.sector || ''}`,
                location: ransomCountryCentre(claim.country),
              })),
            },
          }),
        );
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
        const claim = claimById(_reveal);
        if (claim) _country = claim.country;
      }
      const visible = new Set(summary().claims.map((claim) => claim.id));
      if (_reveal && !visible.has(_reveal)) _reveal = '';
      _signature = '';
      paint();
      showCard(_reveal);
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
