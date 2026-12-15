import { msg, t } from '../../i18n/index.js';
import { fromDegrees } from '../../geo/ellipsoid.js';
import { inputFor } from '../../input/dispatcher.js';
import { spriteDrawOrder } from '../../data/spriteOrder.js';
import { drawOf, findCamera } from '../../render/rendererOf.js';
import { addressFact, OT_KINDS } from './records.js';

const LAYER_ID = 'ot-infrastructure';
const SET_ID = 'ot-infrastructure:sites';
const PICK_PREFIX = 'ot:';

const HONESTY = msg(
  'A red site is a reported attack on an organisation with a similar name in that country. It is not proof that this plant was compromised.',
);
const RANGE = msg(
  'Natural Resources Canada lists renewable plants from 1 MW and all-fuel plants from 100 MW. There is no single open file of every Canadian plant from 1 MW.',
);
const NO_ADDRESS = msg('No address was published.');
const WSER_ADDRESS = msg(
  'No street address was published. The Canadian wastewater file gives a city and postal code only: {place}.',
);
const PLACE_ADDRESS = msg(
  'No street address was published. Place on file: {place}.',
);
const ZOOM = msg(
  'Zoom in to load treatment plants, substations, dams and refineries for this area.',
);
const ADVISORY = msg(
  'Industrial control advisories name products, not places.',
);

const ICONS = Object.freeze({
  power:
    '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="7" fill="#e0a100"/></svg>',
  water:
    '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="7" fill="#3d7ec4"/></svg>',
  other:
    '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="6" fill="#8aa0b8"/></svg>',
  claim:
    '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="8" fill="#c73e3a"/></svg>',
});

const KIND_LABEL = Object.freeze({
  power: msg('Power plants'),
  water: msg('Water and wastewater'),
  other: msg('Other sites'),
});

function viewBox(viewer) {
  const rectangle = findCamera(viewer)?.viewRectangle?.() ?? null;
  if (!rectangle) return { west: -180, south: -90, east: 180, north: 90 };
  return rectangle;
}

function formatPoint(site) {
  return `${site.latitude.toFixed(4)}, ${site.longitude.toFixed(4)}`;
}

function isLit(site) {
  return Boolean(site?.claimId || site?.advisoryTitle);
}

function addressText(site) {
  const fact = addressFact(site);
  if (fact.kind === 'street') return fact.text;
  if (fact.kind === 'wser') return t(WSER_ADDRESS, { place: fact.place });
  if (fact.kind === 'place')
    return `${t(PLACE_ADDRESS, { place: fact.place })} ${formatPoint(site)}`;
  return `${t(NO_ADDRESS)} ${formatPoint(site)}`;
}

function safeUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:'
      ? url.href
      : '';
  } catch {
    return '';
  }
}

function line(doc, text) {
  const node = doc.createElement('p');
  node.style.margin = '0 0 6px';
  node.textContent = text;
  return node;
}

/**
 * Power plants, water and wastewater plants, and other critical sites.
 * A card shows a street only when the source published one.
 */
export function createOtLayer({
  source,
  input = (viewer) => inputFor(viewer),
} = {}) {
  if (typeof source?.getSnapshot !== 'function')
    throw new TypeError('OT infrastructure requires a snapshot source');

  let viewer = null;
  let markers = null;
  let enabled = false;
  let request = null;
  let panel = null;
  let clickOff = null;
  let sites = [];
  let counts = {};
  let advisories = [];
  let note = '';
  let closeWater = true;
  let loading = false;
  let error = null;
  let selected = '';
  let card = null;
  const kinds = { power: true, water: true, other: true };

  function hostDocument() {
    return globalThis.document || null;
  }

  function showCard() {
    const doc = hostDocument();
    if (!doc?.body) return;
    const site = visible().find((item) => item.id === selected) || null;
    if (!enabled || !site) {
      card?.remove();
      card = null;
      return;
    }
    if (!card) {
      card = doc.createElement('div');
      card.id = 'ot-site-card';
      card.setAttribute('role', 'dialog');
      card.style.cssText =
        'position:fixed;z-index:40;top:76px;left:430px;width:min(340px,calc(100vw - 24px));padding:14px 16px;border-radius:12px;background:rgba(8,14,24,.94);color:#e7eef8;font:13px/1.45 system-ui,sans-serif';
      doc.body.append(card);
    }
    card.style.border = isLit(site)
      ? '2px solid #c73e3a'
      : '1px solid rgba(255,255,255,.16)';
    card.replaceChildren();
    const title = doc.createElement('strong');
    title.textContent = site.name;
    card.append(title);
    card.append(line(doc, `${t('Site type')}: ${t(KIND_LABEL[site.kind])}`));
    if (site.capacityMw != null)
      card.append(
        line(doc, t('Capacity {mw} MW', { mw: String(site.capacityMw) })),
      );
    if (site.operator)
      card.append(line(doc, t('Operator {name}', { name: site.operator })));
    if (site.detail) card.append(line(doc, site.detail));
    card.append(line(doc, addressText(site)));
    if (site.claimId) {
      card.append(
        line(
          doc,
          t(
            'Reported attack on {victim} ({sector}). This is not proof the plant itself was compromised.',
            {
              victim: site.name,
              sector: site.claimSector || t('critical infrastructure'),
            },
          ),
        ),
      );
      const claimLink = doc.createElement('a');
      claimLink.href = safeUrl('https://www.ransomware.live/');
      claimLink.target = '_blank';
      claimLink.rel = 'noopener noreferrer';
      claimLink.textContent = t('Open the ransomware.live source');
      card.append(claimLink);
    }
    if (site.advisoryTitle) {
      card.append(
        line(
          doc,
          t(
            'An industrial-control advisory mentions this operator or plant. It names a product, not a confirmed incident at this site.',
          ),
        ),
      );
      card.append(line(doc, site.advisoryTitle));
      if (safeUrl(site.advisoryUrl)) {
        const advisoryLink = doc.createElement('a');
        advisoryLink.href = safeUrl(site.advisoryUrl);
        advisoryLink.target = '_blank';
        advisoryLink.rel = 'noopener noreferrer';
        advisoryLink.textContent = t('Open the advisory');
        card.append(advisoryLink);
      }
    }
    const addCase = doc.createElement('div');
    addCase.setAttribute('role', 'button');
    addCase.tabIndex = 0;
    addCase.textContent = 'Add to case'; // i18n-ignore
    addCase.style.cssText =
      'display:inline-block;margin-top:8px;padding:4px 8px;border-radius:8px;background:rgba(255,255,255,.08);cursor:pointer';
    addCase.addEventListener('click', () => {
      doc.dispatchEvent(
        new CustomEvent('gev-add-case', {
          detail: {
            kind: 'ot',
            title: site.name,
            source: 'OT / Critical Infrastructure',
            caveat: isLit(site)
              ? 'A red site is a reported attack on an organisation with a similar name. It is not proof this plant was compromised.'
              : '',
            location: {
              latitude: site.latitude,
              longitude: site.longitude,
              label: site.name,
              approximate: !site.address,
              note: addressText(site),
            },
            lines: [
              site.operator ? `Operator: ${site.operator}` : '',
              site.kind ? `Type: ${site.kind}` : '',
              addressText(site),
            ].filter(Boolean),
          },
        }),
      );
    });
    card.append(addCase);
    if (safeUrl(site.sourceUrl)) {
      const sourceLink = doc.createElement('a');
      sourceLink.href = safeUrl(site.sourceUrl);
      sourceLink.target = '_blank';
      sourceLink.rel = 'noopener noreferrer';
      sourceLink.textContent = t('Open the data source');
      sourceLink.style.display = 'block';
      sourceLink.style.marginTop = '8px';
      card.append(sourceLink);
    }
  }

  function visible() {
    return sites.filter((site) => kinds[site.kind] !== false);
  }

  function notify() {
    panel?.invalidate?.();
  }

  function render() {
    if (!markers) return;
    const rows = enabled ? visible() : [];
    showCard();
    markers.set(
      rows.map((site) => ({
        id: `${PICK_PREFIX}${site.id}`,
        pos: fromDegrees(site.longitude, site.latitude, 0),
        image: { svg: isLit(site) ? ICONS.claim : ICONS[site.kind] },
        size: [18, 18],
        height: 'clampGround',
        pickable: true,
        meta: { id: site.id },
      })),
    );
  }

  function installClick() {
    if (clickOff || !viewer) return;
    let clicks = null;
    try {
      clicks = input(viewer);
    } catch {
      clicks = null;
    }
    if (!clicks?.onClick) return;
    clickOff = clicks.onClick((click) => {
      const id = click?.topHit?.id;
      if (typeof id !== 'string' || !id.startsWith(PICK_PREFIX)) return;
      const siteId = id.slice(PICK_PREFIX.length);
      selected = selected === siteId ? '' : siteId;
      showCard();
      notify();
    });
  }

  const layer = {
    id: LAYER_ID,
    name: 'OT / Critical Infrastructure',
    icon: '⬡',
    source: 'NRCan · EIA · EPA · WRI · OSM',
    updateInterval: 10 * 60 * 1000,

    init(next, { panel: nextPanel = null } = {}) {
      if (viewer)
        throw new Error('OT infrastructure layer is already initialized');
      viewer = next;
      panel = nextPanel;
      markers = drawOf(next).icons({
        id: SET_ID,
        blend: 'translucent',
        drawOrder: spriteDrawOrder(LAYER_ID),
        show: false,
      });
    },

    enable() {
      enabled = true;
      if (markers) markers.show = true;
      installClick();
      render();
    },

    disable() {
      enabled = false;
      request?.abort();
      request = null;
      if (markers) markers.show = false;
      clickOff?.();
      clickOff = null;
      selected = '';
      card?.remove();
      card = null;
      render();
    },

    async update() {
      if (!enabled) return false;
      request?.abort();
      const controller = new AbortController();
      request = controller;
      loading = sites.length === 0;
      notify();
      try {
        const box = viewBox(viewer);
        const snapshot = await source.getSnapshot({
          ...box,
          signal: controller.signal,
        });
        if (controller.signal.aborted || request !== controller || !enabled)
          return false;
        sites = Array.isArray(snapshot?.sites) ? snapshot.sites : [];
        const lit = sites.filter(isLit).slice(0, 40);
        globalThis.document?.dispatchEvent?.(
          new CustomEvent('gev-cyber-feed', {
            detail: {
              source: 'OT plants',
              records: lit.map((site) => ({
                id: site.id,
                title: site.name,
                country: site.country,
                sector: site.claimSector || site.kind,
                org: site.operator || site.name,
                text: `${site.name} ${site.operator || ''} ${site.claimSector || ''}`,
              })),
            },
          }),
        );
        counts = snapshot?.counts || {};
        advisories = Array.isArray(snapshot?.advisories)
          ? snapshot.advisories
          : [];
        note = snapshot?.note || '';
        closeWater = snapshot?.closeWater !== false;
        error = null;
        if (selected && !sites.some((site) => site.id === selected))
          selected = '';
        render();
        return true;
      } catch (cause) {
        if (controller.signal.aborted || request !== controller) return false;
        error = cause?.message || 'unavailable';
        render();
        return true;
      } finally {
        if (request === controller) {
          request = null;
          loading = false;
          notify();
        }
      }
    },

    destroy() {
      layer.disable();
      markers = null;
      viewer = null;
      panel = null;
    },

    getStats() {
      return {
        count: visible().length,
        loading,
        error,
      };
    },

    getParams() {
      return { ...kinds };
    },

    setParams(params = {}) {
      for (const kind of OT_KINDS) {
        if (typeof params[kind] === 'boolean') kinds[kind] = params[kind];
      }
      render();
      notify();
      return true;
    },

    recordIdForPick() {
      return null;
    },

    getRowControls() {
      const shown = visible();
      const picked = shown.find((site) => site.id === selected) || null;
      const chips = OT_KINDS.map((kind) => ({
        id: `ot-kind-${kind}`,
        label: t(KIND_LABEL[kind]),
        active: kinds[kind],
        params: { [kind]: !kinds[kind] },
      }));
      const countLine = Object.entries(counts)
        .filter(([, count]) => count)
        .map(([source, count]) => `${source} ${count}`)
        .join(' · ');
      const lines = [];
      if (loading && !sites.length) lines.push(t('Loading sites…'));
      else if (error && !sites.length)
        lines.push(t('Sites are unavailable right now.'));
      else lines.push(t('Tap a site to see its address.'));
      if (picked) {
        const bits = [picked.name, t(KIND_LABEL[picked.kind])];
        if (picked.capacityMw != null)
          bits.push(t('Capacity {mw} MW', { mw: String(picked.capacityMw) }));
        if (picked.operator)
          bits.push(t('Operator {name}', { name: picked.operator }));
        bits.push(addressText(picked));
        lines.push(bits.join('. ') + '.');
        if (picked.claimId)
          lines.push(
            t(
              'Reported attack on {victim} ({sector}). This is not proof the plant itself was compromised.',
              {
                victim: picked.name,
                sector: picked.claimSector || t('critical infrastructure'),
              },
            ),
          );
      }
      lines.push(t(HONESTY));
      lines.push(t(RANGE));
      if (!closeWater) lines.push(t(ZOOM));
      if (countLine) lines.push(countLine);
      if (note) lines.push(note);
      const items = [];
      for (const site of shown.filter((site) => isLit(site)).slice(0, 8)) {
        items.push({
          id: site.id,
          lead: t(KIND_LABEL[site.kind]),
          text: site.name,
          note: site.address || t(NO_ADDRESS),
          active: site.id === selected,
          params: { select: site.id },
        });
      }
      for (const advisory of advisories.slice(0, 6)) {
        items.push({
          id: `advisory:${advisory.url || advisory.title}`,
          lead: t(ADVISORY),
          text: advisory.title,
          note: advisory.date || '',
        });
      }
      return {
        chips,
        info: lines.join(' '),
        infoTitle: t(HONESTY),
        list: items.length
          ? { ariaLabel: t('Critical infrastructure'), items }
          : null,
      };
    },
  };

  const baseSetParams = layer.setParams;
  layer.setParams = (params = {}) => {
    if (typeof params.select === 'string') {
      selected = selected === params.select ? '' : params.select;
      showCard();
      notify();
    }
    return baseSetParams(params);
  };

  return layer;
}
