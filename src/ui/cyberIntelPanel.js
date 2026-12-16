import { createCyberMarkerImage } from '../layers/cyber/markers.js';
import { rankKev, severityColor } from '../layers/cyber/kevRank.js';
import { vendorAdvisoryUrl } from '../layers/cyber/cvePlace.js';
import { t } from '../i18n/index.js';
import {
  activeCase,
  addWatch,
  caseMarkdown,
  caseReportHtml,
  createCase,
  exportCaseJson,
  feedsFromCyberState,
  importCaseJson,
  loadCaseStore,
  markMatchSeen,
  pinItem,
  saveCaseStore,
  setCaseNotes,
  unseenMatches,
} from './cyberCases.js';

/** Turn a bare year-number into a CVE id, and trim the rest. */
export function normalizeLookup(raw) {
  const text = String(raw ?? '')
    .trim()
    .replace(/\s+/g, '');
  if (!text) return null;
  if (/^cve-\d{4}-\d{4,}$/i.test(text))
    return { value: text.toUpperCase(), kind: 'CVE' };
  if (/^\d{4}-\d{4,}$/.test(text)) return { value: `CVE-${text}`, kind: 'CVE' };
  if (/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(text))
    return { value: text.toLowerCase(), kind: 'hash' };
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text) || text.includes(':'))
    return { value: text, kind: 'ip' };
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(text))
    return { value: text.toLowerCase(), kind: 'domain' };
  return { value: text, kind: 'text' };
}

/** One decimal at most, so 22.690995% does not fill the card. */
export function formatShare(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  return String(Math.round(number * 10) / 10);
}

/** A short local date and time, using the viewer's timezone. */
export function formatClock(value) {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return '';
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
    }).format(time);
  } catch {
    return '';
  }
}

/** Relative time plus a short local date, using the viewer's timezone. */
export function formatWhen(value, now = Date.now()) {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return '';
  const minutes = Math.round((now - time) / 60_000);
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

function torontoTime(value) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return '';
  try {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: 'America/Toronto',
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      timeZoneName: 'short',
    }).format(date);
  } catch {
    return '';
  }
}

const element = (documentRef, tag, className, text) => {
  const node = documentRef.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = String(text);
  return node;
};

function plainError(error) {
  const text = String(error || '');
  if (/abort|without reason|failed to fetch|networkerror/i.test(text))
    return 'That feed did not finish loading.';
  return text;
}

function kevMatchesForRecord(record, snapshot) {
  const byCve = new Map(
    (snapshot?.vulnerabilities || []).map((item) => [item.cveId, item]),
  );
  const ids = new Set(
    (record?.services || [])
      .flatMap((service) => service.vulnerabilities || [])
      .filter((cve) => /^CVE-\d{4}-\d{4,}$/i.test(cve)),
  );
  return [...ids].map((cve) => byCve.get(cve.toUpperCase())).filter(Boolean);
}

/** Create the panel hosts the running app did not ship with this layer. */
export function ensureCyberIntelDom(documentRef = globalThis.document) {
  if (
    !documentRef?.getElementById ||
    !documentRef.createElement ||
    documentRef.getElementById('cyber-intel-panel')
  )
    return;
  const style = documentRef.createElement('style');
  style.id = 'cyber-intel-style';
  style.textContent =
    '#cyber-intel-panel{position:fixed;z-index:24;box-sizing:border-box;top:var(--left-stack-safe-top, 72px);bottom:calc(150px + var(--world-timeline-lift, 0px));left:var(--left-stack-x, 100px);right:auto;width:300px;height:auto;max-height:none;overflow:hidden;display:flex;flex-direction:column;padding:6px 8px;border:1px solid var(--glass-border, rgba(255,255,255,.1));border-radius:var(--panel-radius, 16px);background:var(--glass-bg, rgba(14,16,22,.72));backdrop-filter:var(--glass-backdrop, blur(22px) saturate(1.6));-webkit-backdrop-filter:var(--glass-backdrop, blur(22px) saturate(1.6));box-shadow:var(--glass-elevation, 0 10px 30px rgba(0,0,0,.42));color:var(--text-primary, #e8eaed);font:12px/1.35 var(--font-sans, Inter, system-ui, sans-serif)}body:has(#data-panel.active:not(.collapsed)) #cyber-intel-panel:not(.cyber-panel-hidden){left:calc(var(--left-stack-x, 100px) + 296px);width:min(300px, calc(50vw - var(--left-stack-x, 100px) - 312px))}#cyber-intel-panel[hidden],#cyber-intel-panel.cyber-panel-dormant{display:none !important}#cyber-intel-panel.cyber-panel-hidden{width:40px;padding:8px 4px}#cyber-intel-panel.cyber-panel-hidden #cyber-intel-body{display:none}#cyber-intel-chrome{display:flex;align-items:center;gap:8px;min-width:0}#cyber-intel-panel.cyber-panel-hidden #cyber-intel-chrome{justify-content:center}#cyber-intel-body{overflow:auto;min-height:0;flex:1;padding-top:8px}#cyber-threat-summary-panel,#cyber-intel-legend-panel{position:static;width:auto;max-height:none;margin:0;padding:0;background:transparent;color:inherit}#cyber-intel-panel h3{margin:8px 0;font-size:13px}#cyber-intel-panel button{margin:0 0 4px;padding:8px 10px;border:1px solid var(--glass-border, rgba(255,255,255,.1));border-radius:10px;background:var(--glass-well, rgba(255,255,255,.05));color:var(--text-primary, #e8eaed);font:12px/1.2 var(--font-sans, Inter, system-ui, sans-serif);cursor:pointer;text-align:left}#cyber-intel-panel button:hover{background:var(--glass-well-hover, rgba(255,255,255,.09));border-color:var(--glass-border-hover, rgba(255,255,255,.18))}#cyber-intel-panel .cyber-acc-head{display:flex;width:100%;justify-content:space-between}#cyber-intel-panel .cyber-acc-head[aria-expanded="true"]{border-color:var(--accent, #00d4ff);color:var(--accent, #00d4ff);background:var(--accent-dim, rgba(0,212,255,.15))}#cyber-intel-panel .cyber-panel-toggle{width:100%;text-align:center;margin-bottom:6px}#cyber-intel-panel.cyber-panel-hidden .cyber-panel-toggle{width:28px;min-height:72px;padding:8px 2px}#cyber-intel-panel input,#cyber-intel-panel textarea,#cyber-intel-panel select{margin:0 0 6px;padding:7px 10px;width:100%;box-sizing:border-box;border:1px solid var(--glass-border, rgba(255,255,255,.1));border-radius:var(--btn-radius, 10px);background:var(--glass-well, rgba(255,255,255,.05));color:var(--text-primary, #e8eaed);font:13px/1.3 var(--font-sans, Inter, system-ui, sans-serif)}#cyber-intel-panel input::placeholder,#cyber-intel-panel textarea::placeholder{color:var(--text-dim, rgba(232,234,237,.3))}#cyber-intel-panel input:focus,#cyber-intel-panel textarea:focus,#cyber-intel-panel select:focus{outline:none;border-color:var(--glass-border-focus, rgba(170,232,255,.55));box-shadow:var(--glass-focus-ring, 0 0 0 3px rgba(150,225,255,.14))}#cyber-intel-panel .cyber-intel-search-form{display:flex;flex-wrap:wrap;gap:6px;align-items:center}#cyber-intel-panel .cyber-intel-search-form input{flex:1 1 120px;width:auto;min-width:0;margin:0}#cyber-intel-panel .cyber-intel-search-form button{width:auto;margin:0}#cyber-intel-panel a{color:#9ecbff}.cyber-about{margin:6px 0}.cyber-about summary{cursor:pointer;color:#9ecbff}.cyber-intel-detail-row{margin:2px 0}#cyber-intel-legend-panel.cyber-legend-collapsed #cyber-intel-map-legend-content{display:none}#cyber-intel-panel [data-cyber-section]{display:none}#cyber-intel-panel[data-cyber-tab="overview"] [data-cyber-section="overview"],#cyber-intel-panel[data-cyber-tab="vulnerabilities"] [data-cyber-section="vulnerabilities"],#cyber-intel-panel[data-cyber-tab="outages"] [data-cyber-section="outages"],#cyber-intel-panel[data-cyber-tab="attacks"] [data-cyber-section="attacks"],#cyber-intel-panel[data-cyber-tab="lookups"] [data-cyber-section="lookups"],#cyber-intel-panel[data-cyber-tab="investigate"] [data-cyber-section="investigate"],#cyber-intel-panel[data-cyber-tab="layers"] [data-cyber-section="layers"],#cyber-intel-panel[data-cyber-tab="key"] [data-cyber-section="key"],#cyber-intel-panel[data-cyber-tab="news"] [data-cyber-section="news"],#cyber-intel-panel[data-cyber-tab="feeds"] [data-cyber-section="feeds"],#cyber-intel-panel[data-cyber-tab="cases"] [data-cyber-section="cases"]{display:block}#cyber-intel-panel:not([data-cyber-tab="attacks"]) #cyber-threat-summary-panel,#cyber-intel-panel:not([data-cyber-tab="key"]) #cyber-intel-legend-panel{display:none}.cyber-kev-severity{display:inline-block;margin-right:6px;padding:0 6px;border-radius:999px;font-weight:700;background:rgba(255,255,255,.08)}.cyber-device-popup{position:fixed;z-index:25;width:min(340px,calc(100vw - 24px));max-height:40vh;overflow:auto;padding:12px 14px;border:1px solid var(--glass-border, rgba(255,255,255,.1));border-radius:var(--panel-radius, 16px);background:var(--glass-bg, rgba(14,16,22,.78));backdrop-filter:var(--glass-backdrop, blur(22px) saturate(1.6));-webkit-backdrop-filter:var(--glass-backdrop, blur(22px) saturate(1.6));color:var(--text-primary, #e8eaed);font:13px/1.4 var(--font-sans, Inter, system-ui, sans-serif)}@media (max-width:760px){  #cyber-intel-panel,body:has(#data-panel.active:not(.collapsed)) #cyber-intel-panel:not(.cyber-panel-hidden){left:8px;width:min(340px, calc(100vw - 16px));top:52px;bottom:calc(148px + var(--world-timeline-lift, 0px))}  #cyber-intel-panel.cyber-panel-hidden{width:40px}}';
  documentRef.head?.append?.(style);
  const section = (id) => {
    const node = documentRef.createElement('section');
    node.id = id;
    node.hidden = true;
    return node;
  };
  const panel = section('cyber-intel-panel');
  panel.classList.add('cyber-panel-dormant');
  const chrome = documentRef.createElement('div');
  chrome.id = 'cyber-intel-chrome';
  const body = documentRef.createElement('div');
  body.id = 'cyber-intel-body';
  panel.append(chrome, body);
  const legend = section('cyber-intel-legend-panel');
  legend.classList.add('cyber-legend-collapsed');
  const legendButton = documentRef.createElement('div');
  legendButton.type = 'button';
  legendButton.dataset.cyberLegendCollapse = 'true';
  legendButton.textContent = '⌃';
  legendButton.setAttribute('aria-expanded', 'false');
  legendButton.setAttribute('aria-label', 'Map key'); // i18n-ignore
  const legendContent = documentRef.createElement('div');
  legendContent.id = 'cyber-intel-map-legend-content';
  legend.append(legendButton, legendContent);
  const summary = section('cyber-threat-summary-panel');
  const summaryButton = documentRef.createElement('div');
  summaryButton.type = 'button';
  summaryButton.dataset.cyberThreatSummaryCollapse = 'true';
  summaryButton.textContent = '⌄';
  const summaryContent = documentRef.createElement('div');
  summaryContent.id = 'cyber-threat-summary-content';
  summary.append(summaryButton, summaryContent);
  panel.append(legend, summary);
  documentRef.body?.append?.(panel);
}

/** Dedicated, provenance-first view for Cyber records without map geometry. */
export class CyberIntelPanel {
  constructor({ documentRef = globalThis.document } = {}) {
    this.document = documentRef;
    this.panel = documentRef?.getElementById?.('cyber-intel-panel') || null;
    this.chrome = documentRef?.getElementById?.('cyber-intel-chrome') || null;
    this.body = documentRef?.getElementById?.('cyber-intel-body') || null;
    this.legendPanel =
      documentRef?.getElementById?.('cyber-intel-legend-panel') || null;
    this.legendContent =
      documentRef?.getElementById?.('cyber-intel-map-legend-content') || null;
    this.threatSummaryPanel =
      documentRef?.getElementById?.('cyber-threat-summary-panel') || null;
    this.threatSummaryContent =
      documentRef?.getElementById?.('cyber-threat-summary-content') || null;
    this.devicePopup =
      typeof documentRef?.createElement === 'function'
        ? element(documentRef, 'div', 'cyber-device-popup')
        : null;
    if (this.devicePopup) {
      this.devicePopup.hidden = true;
      this.devicePopup.setAttribute('role', 'dialog');
      this.devicePopup.setAttribute('aria-label', 'Cyber map details'); // i18n-ignore
    }
    if (this.devicePopup) documentRef?.body?.append?.(this.devicePopup);
    this._wasEnabled = false;
    this._kevFilter = '';
    this._kevSort = 'severity';
    this._openCve = '';
    this._cvePlace = null;
    this._kevVisibleCount = 25;
    this._kevResultsOpen = false;
    this._shodanResultsOpen = true;
    this._shodanQueryDraft = '';
    this._otxResultsOpen = false;
    this._lastState = null;
    this._cyberTab = '';
    this._panelOpen = true;
    // Stay invisible until Cyber Activity is actually on. A saved "open"
    // panel or the old bottom drawer must not leave an empty glass box up.
    if (this.panel) {
      this.panel.hidden = true;
      this.panel.classList?.add('cyber-panel-dormant');
    }
    try {
      globalThis.localStorage?.removeItem('gev:cyber-drawer:v1');
      const savedPanel = globalThis.localStorage?.getItem('gev:cyber-panel:v1');
      if (savedPanel === 'closed') this._panelOpen = false;
      if (savedPanel === 'open') this._panelOpen = true;
      const savedSection = globalThis.localStorage?.getItem(
        'gev:cyber-section:v1',
      );
      if (typeof savedSection === 'string') this._cyberTab = savedSection;
    } catch {
      this._panelOpen = true;
      this._cyberTab = '';
    }
    this._investigateTrail = [];
    this._investigateIndex = -1;
    this._investigateCache = new Map();
    this._investigateResult = null;
    this._investigatePending = false;
    this._investigateError = '';
    this._caseStorage = null;
    try {
      this._caseStorage = globalThis.localStorage;
    } catch {
      this._caseStorage = null;
    }
    this._cases = loadCaseStore(this._caseStorage);
    this._extraFeeds = [];
    this._matches = [];
    this._caseFocus = 0;
    this._caseNotice = '';
  }

  mount(layer) {
    this.layer = layer;
    if (
      !this.panel ||
      !this.body ||
      typeof layer?.setThreatIntelListener !== 'function'
    )
      return;
    layer.setThreatIntelListener((state) => this.render(state));
    this._onBodyClick = (event) => {
      const drawer = event.target?.closest?.('[data-cyber-panel-toggle]');
      if (drawer) {
        this._setPanelOpen(!this._panelOpen);
        return;
      }
      if (this._handleCaseClick(event)) return;
      if (this._handleInvestigateClick(event)) return;
      const tab = event.target?.closest?.('[data-cyber-tab]');
      if (tab?.dataset?.cyberTab && !tab.dataset.cveId) {
        const id = tab.dataset.cyberTab;
        this._setSection(this._cyberTab === id ? '' : id);
        return;
      }
      const cveClose = event.target?.closest?.('[data-cve-close]');
      if (cveClose) {
        this._openCve = '';
        this._cvePlace = null;
        this._cveCard?.remove();
        this._cveCard = null;
        return;
      }
      const cveFly = event.target?.closest?.('[data-cve-fly]');
      if (cveFly) {
        const item = this._cveItem(this._openCve);
        void this.layer
          ?.getThreatIntelState?.()
          .onLocateCve?.(item?.cveId, { fly: true })
          .then((place) => {
            this._cvePlace = place || null;
            this._renderCveCard();
          });
        return;
      }
      const kevEntry = event.target?.closest?.('[data-cve-id]');
      if (kevEntry && !event.target?.closest?.('button, a, summary, input')) {
        this._openCve = kevEntry.dataset.cveId || '';
        this._cvePlace = undefined;
        this.layer?.getThreatIntelState?.().onClearMapSelection?.();
        this._renderCveCard();
        void this.layer
          ?.getThreatIntelState?.()
          .onLocateCve?.(this._openCve)
          .then((place) => {
            if (this._openCve !== kevEntry.dataset.cveId) return;
            this._cvePlace = place || null;
            this._renderCveCard();
          });
        return;
      }
      const kevSort = event.target?.closest?.('[data-kev-sort]');
      if (kevSort) {
        const sort = kevSort.dataset.kevSort;
        if (sort === 'severity' || sort === 'exploit' || sort === 'newest') {
          this._kevSort = sort;
          this.render(this._lastState);
        }
        return;
      }
      const exportShodan = event.target?.closest?.('[data-shodan-export]');
      if (exportShodan) {
        const area = this._lastState?.shodanAreaSearch;
        const bridge =
          this.document.defaultView?.odinDesktop || globalThis.odinDesktop;
        if (
          !area?.matches?.length ||
          typeof bridge?.saveShodanExport !== 'function'
        )
          return;
        const snapshot = {
          provider: 'shodan',
          query: area.userQuery || area.query || '',
          page: area.page || 1,
          pageLimit: area.pageLimit || 3,
          pageSize: area.pageSize || 100,
          total: Number.isSafeInteger(area.total) ? area.total : null,
          fetchedAt: area.fetchedAt,
          attribution:
            area.attribution || 'Shodan InternetDB / host intelligence',
          matches: area.matches.slice(-100),
        };
        void bridge
          .saveShodanExport(snapshot)
          .then((result) => {
            if (!result?.canceled)
              globalThis.alert?.(
                `Saved ${result.count} Shodan observations. Import this JSON file from the PenTest Intelligence tab.`,
              );
          })
          .catch((error) =>
            globalThis.alert?.(
              error?.message || 'Could not save the Shodan export.',
            ),
          );
        return;
      }
      const clearShodan = event.target?.closest?.('[data-shodan-clear]');
      if (clearShodan) {
        this._shodanQueryDraft =
          this.body.querySelector('input[name="query"]')?.value || '';
        layer.getThreatIntelState().onClearShodanAreaSearch?.();
        return;
      }
      if (event.target?.closest?.('[data-kev-more]')) {
        this._kevVisibleCount += 25;
        this.render(this._lastState);
        return;
      }
      const button = event.target?.closest?.('[data-cyber-enrich]');
      if (button) {
        void layer
          .getThreatIntelState()
          .onEnrichIp?.(button.dataset.provider, button.dataset.ip);
        return;
      }
      const otxButton = event.target?.closest?.('[data-otx-lookup]');
      if (otxButton) {
        void layer
          .getThreatIntelState()
          .onOtxLookup?.(otxButton.dataset.indicator, 'auto');
        return;
      }
      const more = event.target?.closest?.('[data-shodan-page]');
      if (more) {
        const page = Number(more.dataset.shodanPage);
        if (
          page > 1 &&
          !globalThis.confirm?.(
            'Shodan result pages after the first may use query credits. Continue?',
          )
        )
          return;
        const query = more.dataset.query;
        void layer.getThreatIntelState().onShodanSearch?.(query, page);
        return;
      }
      const moreArea = event.target?.closest?.('[data-shodan-area-page]');
      if (moreArea) {
        if (
          !globalThis.confirm?.(
            'Loading another 100 Shodan results sends another search request and may use one query credit. Continue?',
          )
        )
          return;
        const page = Number(moreArea.dataset.shodanAreaPage);
        const query = moreArea.dataset.query || '';
        void layer.getThreatIntelState().onShodanAreaSearch?.(query, page);
        return;
      }
    };
    this._onPanelClick = (event) => {
      const button = event.target?.closest?.('[data-cyber-intel-expand]');
      if (!button) return;
      const expanded = !this.panel.classList.contains('cyber-intel-expanded');
      this.panel.classList.toggle('cyber-intel-expanded', expanded);
      button.setAttribute('aria-pressed', String(expanded));
      button.setAttribute(
        'aria-label',
        `${expanded ? 'Restore' : 'Expand'} Cyber Threat Intel panel size`, // i18n-ignore
      );
      button.title = `${expanded ? 'Restore' : 'Expand'} Cyber Threat Intel panel size`; // i18n-ignore
    };
    this._onLegendClick = (event) => {
      const button = event.target?.closest?.('[data-cyber-legend-collapse]');
      if (!button) return;
      const collapsed = !this.legendPanel.classList.contains(
        'cyber-legend-collapsed',
      );
      this.legendPanel.classList.toggle('cyber-legend-collapsed', collapsed);
      button.setAttribute('aria-expanded', String(!collapsed));
      button.setAttribute(
        'aria-label',
        `${collapsed ? 'Expand' : 'Collapse'} Cyber Intel Map Legend`, // i18n-ignore
      );
      button.title = `${collapsed ? 'Expand' : 'Collapse'} Cyber Intel Map Legend`; // i18n-ignore
      button.textContent = collapsed ? '⌃' : '⌄';
    };
    this._onThreatSummaryClick = (event) => {
      const button = event.target?.closest?.(
        '[data-cyber-threat-summary-collapse]',
      );
      if (!button) return;
      const collapsed = !this.threatSummaryPanel.classList.contains(
        'cyber-threat-summary-collapsed',
      );
      this.threatSummaryPanel.classList.toggle(
        'cyber-threat-summary-collapsed',
        collapsed,
      );
      button.setAttribute('aria-expanded', String(!collapsed));
      button.setAttribute(
        'aria-label',
        `${collapsed ? 'Expand' : 'Collapse'} Top Attackers & Target Ports`, // i18n-ignore
      );
      button.title = `${collapsed ? 'Expand' : 'Collapse'} Top Attackers & Target Ports`; // i18n-ignore
      button.textContent = collapsed ? '⌃' : '⌄';
    };
    this._onBodySubmit = (event) => {
      const kevForm = event.target?.closest?.('[data-kev-search]');
      if (kevForm) {
        event.preventDefault();
        this._kevFilter =
          kevForm.querySelector('input[name="kev-query"]')?.value?.trim() || '';
        this._kevVisibleCount = 25;
        this.render(this._lastState);
        return;
      }
      const form = event.target?.closest?.('[data-shodan-search]');
      if (form) {
        event.preventDefault();
        const query = form.querySelector('input[name="query"]')?.value?.trim();
        this._shodanQueryDraft = query || '';
        void layer.getThreatIntelState().onShodanAreaSearch?.(query || '');
        return;
      }
      const caseCreate = event.target?.closest?.('[data-case-create]');
      if (caseCreate) {
        event.preventDefault();
        const title = caseCreate.querySelector(
          'input[name="case-name"]',
        )?.value;
        createCase(this._cases, title);
        this._persistCases();
        this._caseNotice = 'Case created.';
        this._cyberTab = 'cases';
        this.render(this._lastState);
        return;
      }
      const watchAdd = event.target?.closest?.('[data-watch-add]');
      if (watchAdd) {
        event.preventDefault();
        const term = watchAdd.querySelector('input[name="watch-query"]')?.value;
        const kind = watchAdd.querySelector('select[name="watch-kind"]')?.value;
        const saved = addWatch(this._cases, term, kind);
        if (saved) {
          this._persistCases();
          this._caseNotice = `Watching ${saved.label}.`;
        }
        this.render(this._lastState);
        return;
      }
      const caseImport = event.target?.closest?.('[data-case-import]');
      if (caseImport) {
        event.preventDefault();
        const file = caseImport.querySelector('input[name="case-file"]')
          ?.files?.[0];
        if (!file || typeof file.text !== 'function') return;
        void file.text().then((text) => {
          const imported = importCaseJson(this._cases, text);
          this._caseNotice = imported
            ? `Imported ${imported.name}.`
            : 'That file is not a case.';
          if (imported) {
            this._persistCases();
            this._showCaseOnGlobe();
          }
          this.render(this._lastState);
        });
        return;
      }
      const investigateForm = event.target?.closest?.(
        '[data-investigate-search]',
      );
      if (investigateForm) {
        event.preventDefault();
        const raw = investigateForm.querySelector(
          'input[name="investigate-query"]',
        )?.value;
        const parsed = normalizeLookup(raw);
        if (!parsed) return;
        const field = investigateForm.querySelector(
          'input[name="investigate-query"]',
        );
        if (field) field.value = parsed.value;
        this._openInvestigate(
          parsed.kind === 'text' ? 'auto' : parsed.kind,
          parsed.value,
        );
        return;
      }
      const otxForm = event.target?.closest?.('[data-otx-search]');
      if (!otxForm) return;
      event.preventDefault();
      const raw = otxForm.querySelector('input[name="otx-indicator"]')?.value;
      const parsed = normalizeLookup(raw);
      if (!parsed) return;
      const field = otxForm.querySelector('input[name="otx-indicator"]');
      if (field) field.value = parsed.value;
      void layer.getThreatIntelState().onOtxLookup?.(parsed.value, 'auto');
    };
    this._onDevicePopupClick = (event) => {
      if (this._handleCaseClick(event)) return;
      if (this._handleInvestigateClick(event)) return;
      const otxButton = event.target?.closest?.('[data-otx-lookup]');
      if (otxButton) {
        void layer
          .getThreatIntelState()
          .onOtxLookup?.(otxButton.dataset.indicator, 'auto');
        return;
      }
      if (!event.target?.closest?.('[data-close-cyber-popup]')) return;
      layer.getThreatIntelState().onClearMapSelection?.();
    };
    this.devicePopup?.addEventListener('click', this._onDevicePopupClick);
    this.body.addEventListener('click', this._onBodyClick);
    this.chrome?.addEventListener('click', this._onBodyClick);
    this.threatSummaryPanel?.addEventListener('click', this._onBodyClick);
    this.body.addEventListener('submit', this._onBodySubmit);
    this._onInvestigateEvent = (event) => {
      const detail = event?.detail || {};
      this._openInvestigate(detail.kind, detail.value);
    };
    this.document.addEventListener?.(
      'gev-investigate',
      this._onInvestigateEvent,
    );
    this._onCaseFeed = (event) => {
      const detail = event?.detail;
      if (!detail?.source || !Array.isArray(detail.records)) return;
      this._extraFeeds = [
        { source: detail.source, records: detail.records },
        ...this._extraFeeds.filter((feed) => feed.source !== detail.source),
      ].slice(0, 8);
      if (this._lastState) this.render(this._lastState);
    };
    this._onAddCase = (event) => {
      const draft = event?.detail;
      if (!draft?.title) return;
      this._pinDraft(draft);
    };
    this.document.addEventListener?.('gev-cyber-feed', this._onCaseFeed);
    this.document.addEventListener?.('gev-add-case', this._onAddCase);
    this.panel.addEventListener('click', this._onPanelClick);
    this.legendPanel?.addEventListener('click', this._onLegendClick);
    this.threatSummaryPanel?.addEventListener(
      'click',
      this._onThreatSummaryClick,
    );
    this.render(layer.getThreatIntelState());
  }

  _renderEnrichment(result, provider, pending = false, kevSnapshot = null) {
    const section = element(
      this.document,
      'section',
      'cyber-intel-enrichment-result',
    );
    section.append(
      element(
        this.document,
        'h4',
        '',
        provider === 'shodan'
          ? 'Shodan host intelligence'
          : 'GreyNoise IP context',
      ),
    );
    if (pending) {
      section.append(
        element(this.document, 'p', 'cyber-intel-empty', 'Looking up this IP…'),
      );
      return section;
    }
    if (!result || result.error) {
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          result?.error || 'No result yet.',
        ),
      );
      return section;
    }
    const rows =
      provider === 'shodan'
        ? [
            ['IP', result.ip],
            ['Organization', result.organization],
            ['ISP', result.isp],
            [
              'Location',
              [result.city, result.region, result.country]
                .filter(Boolean)
                .join(', ') || 'Unavailable',
            ],
            [
              'Services',
              (result.services || [])
                .map(
                  (service) =>
                    `${service.port ?? '?'}${service.transport ? `/${service.transport}` : ''}${service.product ? ` · ${service.product}` : ''}${service.version ? ` ${service.version}` : ''}`,
                )
                .join('; ') || 'None reported',
            ],
            [
              'Domains',
              [...(result.hostnames || []), ...(result.domains || [])].join(
                ', ',
              ) || 'None reported',
            ],
            [
              'Geography',
              result.geographicPrecision
                ? 'Approximate IP network location; not a device or person location.'
                : 'Unavailable',
            ],
          ]
        : [
            ['IP', result.ip],
            ['Classification', result.classification || 'Unknown'],
            [
              'Noise',
              result.noise == null ? 'Unknown' : result.noise ? 'Yes' : 'No',
            ],
            [
              'RIOT',
              result.riot == null ? 'Unknown' : result.riot ? 'Yes' : 'No',
            ],
            ['Organization', result.organization],
            ['Last seen', formatClock(result.lastSeen) || result.lastSeen],
            ['Details', result.message],
          ];
    for (const [label, value] of rows) {
      const row = element(this.document, 'p', 'cyber-intel-detail-row');
      row.append(element(this.document, 'strong', '', `${label}: `));
      row.append(this.document.createTextNode(String(value || 'Unavailable')));
      section.append(row);
    }
    if (provider === 'shodan' && !pending && result?.services?.length) {
      const matches = kevMatchesForRecord(result, kevSnapshot);
      section.append(
        element(
          this.document,
          'h4',
          '',
          `CISA KEV matches · ${matches.length}`,
        ),
      );
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-provenance',
          matches.length
            ? matches.map((item) => item.cveId).join(', ')
            : kevSnapshot
              ? 'No explicit Shodan-reported CVE matched the CISA KEV catalog. Product similarity alone is not treated as a match.'
              : 'CISA KEV is unavailable, so matches could not be checked.',
        ),
      );
    }
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-attribution',
        `${result.attribution || provider} · ${formatWhen(result.fetchedAt) || 'updated time unknown'}`,
      ),
    );
    return section;
  }

  _renderShodanSearch(state) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const areaSearch = state.shodanAreaSearch;
    section.append(
      element(this.document, 'h3', '', 'Shodan Exposed Device Search'),
    );
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance cyber-shodan-credit-note',
        'A search uses one query credit.',
      ),
    );
    const form = element(this.document, 'form', 'cyber-intel-search-form');
    form.dataset.shodanSearch = 'true';
    const input = element(this.document, 'input');
    input.name = 'query';
    input.type = 'search';
    input.maxLength = 120;
    input.placeholder = 'Port/Service/CVE'; // i18n-ignore
    input.setAttribute('aria-label', 'Shodan search query'); // i18n-ignore
    input.value = areaSearch?.userQuery ?? this._shodanQueryDraft;
    const submit = element(
      this.document,
      'button',
      'cyber-shodan-area-button',
      state.shodanAreaSearch?.loading
        ? 'Searching this area…'
        : 'Shodan Search',
    );
    submit.type = 'submit';
    submit.disabled = state.shodanAreaSearch?.loading === true;
    form.append(input, submit);
    section.append(form);
    section.append(
      this._about(
        'Searches the current globe view (up to a 1,000 km radius). Shows 100 results per page, up to 300. Each additional page may use another query credit. Missing coordinates may use approximate IP geolocation.',
      ),
    );
    if (areaSearch && !areaSearch.loading) {
      const clear = element(
        this.document,
        'button',
        'cyber-shodan-clear',
        'Clear results',
      );
      clear.type = 'button';
      clear.dataset.shodanClear = 'true';
      clear.setAttribute(
        'aria-label', // i18n-ignore
        'Clear Shodan search results and map markers',
      );
      section.append(clear);
    }
    if (areaSearch?.error)
      section.append(
        element(this.document, 'p', 'cyber-intel-empty', areaSearch.error),
      );
    const areaMatches = areaSearch?.matches || [];
    if (areaMatches.length) {
      const exportShodan = element(
        this.document,
        'button',
        'cyber-shodan-clear',
        'Save latest 100 for PenTest',
      );
      exportShodan.type = 'button';
      exportShodan.dataset.shodanExport = 'true';
      exportShodan.disabled =
        typeof (
          this.document.defaultView?.odinDesktop || globalThis.odinDesktop
        )?.saveShodanExport !== 'function';
      exportShodan.title =
        'Save the latest 100 normalized results as a JSON file for an engagement import.'; // i18n-ignore
      section.append(exportShodan);
      const results = element(this.document, 'details', 'cyber-search-results');
      results.dataset.shodanResults = 'true';
      results.open = this._shodanResultsOpen;
      results.addEventListener('toggle', () => {
        this._shodanResultsOpen = results.open;
      });
      results.append(
        element(
          this.document,
          'summary',
          '',
          `Shodan results · ${areaMatches.length} devices`,
        ),
      );
      const mappedCount = areaMatches.filter(
        (result) =>
          Number.isFinite(result.latitude) && Number.isFinite(result.longitude),
      ).length;
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-provenance',
          `${mappedCount}/${areaMatches.length} mapped. Identical locations share a pink group marker; unresolved IPs stay off-map.`,
        ),
      );
      for (const result of areaMatches) {
        const row = element(this.document, 'div', 'cyber-intel-search-result');
        row.append(element(this.document, 'strong', '', result.ip));
        const investigateResult = this._investigateChip('ip', result.ip);
        if (investigateResult) row.append(investigateResult);
        row.append(
          element(
            this.document,
            'span',
            '',
            [result.city, result.region, result.country, result.organization]
              .filter(Boolean)
              .join(' · ') || 'Location unavailable',
          ),
        );
        for (const provider of ['shodan', 'greynoise']) {
          const button = element(
            this.document,
            'button',
            '',
            provider === 'shodan' ? 'Host details' : 'GreyNoise',
          );
          button.type = 'button';
          button.dataset.cyberEnrich = 'true';
          button.dataset.provider = provider;
          button.dataset.ip = result.ip;
          row.append(button);
        }
        const kevMatches = kevMatchesForRecord(result, state.kevSnapshot);
        if (kevMatches.length)
          row.append(
            element(
              this.document,
              'span',
              'cyber-kev-match-count',
              `CISA KEV · ${kevMatches.length} explicit CVE match${kevMatches.length === 1 ? '' : 'es'}`,
            ),
          );
        results.append(row);
        const key = `shodan:${result.ip}`;
        const enrichment = state.enrichmentResults?.[key];
        const pending = state.enrichmentPending?.includes(key);
        if (enrichment || pending)
          results.append(
            this._renderEnrichment(
              enrichment,
              'shodan',
              pending,
              state.kevSnapshot,
            ),
          );
      }
      if (
        !areaSearch.loading &&
        !areaSearch.error &&
        areaSearch.page < areaSearch.pageLimit &&
        (areaSearch.total == null || areaMatches.length < areaSearch.total)
      ) {
        const more = element(
          this.document,
          'button',
          '',
          'Load next 100 results · 1 query credit',
        );
        more.type = 'button';
        more.dataset.shodanAreaPage = String(areaSearch.page + 1);
        more.dataset.query = areaSearch.userQuery || '';
        section.append(more);
      }
      section.append(results);
    }
    return section;
  }

  _cveItem(cveId) {
    const rows = this._lastState?.kevSnapshot?.vulnerabilities || [];
    const ranked = rankKev(
      rows,
      this._lastState?.kevScores || {},
      this._kevSort,
    );
    return ranked.find((item) => item.cveId === cveId) || null;
  }

  _renderCveCard() {
    const doc = this.document;
    const item = this._cveItem(this._openCve);
    if (!doc?.body || !item) {
      this._cveCard?.remove();
      this._cveCard = null;
      return;
    }
    if (!this._cveCard) {
      this._cveCard = doc.createElement('div');
      this._cveCard.id = 'cve-detail-card';
      this._cveCard.setAttribute('role', 'dialog');
      this._cveCard.addEventListener('click', (event) =>
        this._onBodyClick?.(event),
      );
      doc.body.append(this._cveCard);
    }
    const narrow = (globalThis.innerWidth || 1200) < 760;
    this._cveCard.style.cssText = [
      'position:fixed',
      'z-index:40',
      narrow ? 'left:12px' : 'left:400px',
      narrow ? 'right:12px' : 'right:auto',
      narrow ? 'top:56px' : 'top:72px',
      narrow ? 'width:auto' : 'width:min(380px,calc(100vw - 24px))',
      'max-height:min(72vh,560px)',
      'overflow:auto',
      'padding:14px 16px',
      'border-radius:12px',
      'border:1px solid rgba(255,255,255,.16)',
      'background:rgba(8,14,24,.94)',
      'color:#e7eef8',
      'font:13px/1.45 system-ui,sans-serif',
    ].join(';');
    const card = this._cveCard;
    card.replaceChildren();
    const close = doc.createElement('div');
    close.dataset.cveClose = 'true';
    close.setAttribute('role', 'button');
    close.tabIndex = 0;
    close.textContent = t('Close');
    close.style.cssText = 'float:right;cursor:pointer';
    card.append(close);
    if (item.severity) {
      const chip = doc.createElement('span');
      chip.textContent = item.severity;
      chip.style.color = severityColor(item.severity);
      chip.style.fontWeight = '700';
      card.append(chip);
    }
    const title = doc.createElement('strong');
    title.style.display = 'block';
    title.textContent = item.cveId;
    const investigateOpenCve = this._investigateChip('cve', item.cveId);
    if (investigateOpenCve) card.append(investigateOpenCve);
    const addCveCase = element(this.document, 'button', '', 'Add to case');
    addCveCase.type = 'button';
    addCveCase.dataset.addCase = 'cve';
    card.append(addCveCase);
    card.append(title);
    const product = doc.createElement('p');
    product.style.margin = '6px 0';
    product.textContent = `${item.vendor} · ${item.product}`;
    card.append(product);
    const description = doc.createElement('p');
    description.style.margin = '0 0 8px';
    description.textContent = item.shortDescription;
    card.append(description);
    const scores = doc.createElement('p');
    scores.style.margin = '0 0 6px';
    scores.textContent = [
      item.cvss != null
        ? t('CVSS {score}', { score: Number(item.cvss).toFixed(1) })
        : t('No CVSS score published yet'),
      item.epss != null
        ? `${t('Exploit odds')} ${(Number(item.epss) * 100).toFixed(1)}%`
        : '',
    ]
      .filter(Boolean)
      .join(' · ');
    card.append(scores);
    const dates = doc.createElement('p');
    dates.style.margin = '0 0 6px';
    dates.textContent = t('Added {added}. CISA due date {due}.', {
      added: item.dateAdded,
      due: item.dueDate,
    });
    card.append(dates);
    const ransom = doc.createElement('p');
    ransom.style.margin = '0 0 8px';
    ransom.textContent = t('Known ransomware use: {flag}', {
      flag: item.ransomware,
    });
    card.append(ransom);
    const nvd = doc.createElement('a');
    nvd.href = `https://nvd.nist.gov/vuln/detail/${item.cveId}`;
    nvd.target = '_blank';
    nvd.rel = 'noopener noreferrer';
    nvd.textContent = t('Open the NVD page');
    nvd.style.display = 'block';
    card.append(nvd);
    const vendor = vendorAdvisoryUrl(item);
    if (vendor) {
      const fix = doc.createElement('a');
      fix.href = vendor;
      fix.target = '_blank';
      fix.rel = 'noopener noreferrer';
      fix.textContent = t('Open the vendor advisory');
      fix.style.display = 'block';
      card.append(fix);
    } else {
      const missing = doc.createElement('p');
      missing.style.margin = '6px 0';
      missing.textContent = t(
        'CISA did not publish a separate link to the vendor fix.',
      );
      card.append(missing);
    }
    const placeNote = doc.createElement('p');
    placeNote.style.margin = '8px 0';
    if (this._cvePlace) {
      placeNote.textContent = t(
        'A CISA industrial-control advisory names this vulnerability and {name}. That is not proof the site was attacked.',
        { name: this._cvePlace.name },
      );
      card.append(placeNote);
      const fly = doc.createElement('div');
      fly.dataset.cveFly = 'true';
      fly.setAttribute('role', 'button');
      fly.tabIndex = 0;
      fly.textContent = t('Fly to on map');
      fly.style.cssText =
        'display:inline-block;margin-top:4px;padding:6px 10px;border-radius:8px;background:#c73e3a;cursor:pointer';
      card.append(fly);
    } else {
      placeNote.textContent =
        this._cvePlace === undefined
          ? t('Checking whether a published source gives this a place…')
          : t('This vulnerability has no published location.');
      card.append(placeNote);
    }
  }

  _renderKevCatalog(state) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const heading = element(
      this.document,
      'div',
      'cyber-intel-provider-heading',
    );
    heading.append(
      element(this.document, 'h3', '', 'CISA Known Exploited Vulnerabilities'),
    );
    const snapshot = state.kevSnapshot;
    heading.append(
      element(
        this.document,
        'span',
        snapshot?.stale ? 'is-stale' : 'is-current',
        snapshot
          ? snapshot.stale
            ? 'STALE CACHE'
            : formatWhen(snapshot.fetchedAt) || 'Updated'
          : state.kevLoading
            ? 'LOADING'
            : 'UNAVAILABLE',
      ),
    );
    section.append(heading);
    if (!snapshot) {
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          state.kevError || 'Loading the CISA KEV catalog…',
        ),
      );
      return section;
    }
    const sorts = element(this.document, 'div', 'cyber-kev-sorts');
    for (const [id, label] of [
      ['severity', t('Severity')],
      ['exploit', t('Exploit odds')],
      ['newest', t('Newest')],
    ]) {
      const chip = element(this.document, 'button', '', label);
      chip.type = 'button';
      chip.dataset.kevSort = id;
      chip.setAttribute('aria-pressed', String(this._kevSort === id));
      sorts.append(chip);
    }
    section.append(sorts);
    const form = element(this.document, 'form', 'cyber-intel-search-form');
    form.dataset.kevSearch = 'true';
    const input = element(this.document, 'input');
    input.type = 'search';
    input.name = 'kev-query';
    input.maxLength = 120;
    input.placeholder = 'CVE, vendor, or product'; // i18n-ignore
    input.setAttribute('aria-label', 'Search the CISA KEV catalog'); // i18n-ignore
    input.value = this._kevFilter;
    const submit = element(this.document, 'button', '', 'Search KEV');
    submit.type = 'submit';
    form.append(input, submit);
    section.append(form);
    const query = this._kevFilter.toLocaleLowerCase();
    const matches = snapshot.vulnerabilities.filter((item) =>
      [
        item.cveId,
        item.vendor,
        item.product,
        item.name,
        item.shortDescription,
      ].some((field) =>
        String(field || '')
          .toLocaleLowerCase()
          .includes(query),
      ),
    );
    const results = element(this.document, 'details', 'cyber-search-results');
    results.dataset.kevResults = 'true';
    results.open = this._kevResultsOpen;
    results.addEventListener('toggle', () => {
      this._kevResultsOpen = results.open;
    });
    results.append(
      element(
        this.document,
        'summary',
        '',
        `KEV results · ${matches.length} vulnerabilities`,
      ),
    );
    results.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        `Catalog ${snapshot.catalogVersion} · released ${snapshot.dateReleased.slice(0, 10)}`,
      ),
    );
    const ranked = rankKev(
      matches,
      state.kevScores || {},
      this._kevSort || 'severity',
    );
    for (const item of ranked.slice(0, this._kevVisibleCount)) {
      const card = element(this.document, 'article', 'cyber-kev-entry');
      card.dataset.cveId = item.cveId;
      const title = element(this.document, 'div', 'cyber-kev-entry-heading');
      if (item.severity) {
        const chip = element(
          this.document,
          'span',
          'cyber-kev-severity',
          item.severity,
        ); // i18n-ignore
        chip.style.color = severityColor(item.severity);
        title.append(chip);
      }
      title.append(element(this.document, 'strong', '', item.cveId));
      const investigateCve = this._investigateChip('cve', item.cveId);
      if (investigateCve) title.append(investigateCve);
      title.append(
        element(this.document, 'span', '', `${item.vendor} · ${item.product}`),
      );
      card.append(title);
      const otxButton = element(this.document, 'button', '', 'OTX context');
      otxButton.type = 'button';
      otxButton.dataset.otxLookup = 'true';
      otxButton.dataset.indicator = item.cveId;
      card.append(otxButton);
      card.append(element(this.document, 'h4', '', item.name));
      card.append(
        element(
          this.document,
          'p',
          'cyber-kev-description',
          item.shortDescription,
        ),
      );
      const dates = element(this.document, 'p', 'cyber-kev-meta');
      dates.textContent = `Added ${item.dateAdded} · CISA due date ${item.dueDate} · Ransomware use: ${item.ransomware}`; // i18n-ignore
      card.append(dates);
      const scoreLine = [
        item.cvss != null ? `CVSS ${Number(item.cvss).toFixed(1)}` : '',
        item.epss != null
          ? `${t('Exploit odds')} ${(Number(item.epss) * 100).toFixed(1)}%`
          : '',
        item.industrial ? t('Industrial control') : '',
      ]
        .filter(Boolean)
        .join(' · ');
      if (scoreLine)
        card.append(element(this.document, 'p', 'cyber-kev-meta', scoreLine));
      if (item.forensicTriage)
        card.append(
          element(
            this.document,
            'p',
            'cyber-kev-meta',
            'CISA forensic triage requirements apply.',
          ),
        );
      const action = element(this.document, 'details', 'cyber-kev-action');
      action.append(element(this.document, 'summary', '', 'Required action'));
      action.append(element(this.document, 'p', '', item.requiredAction));
      card.append(action);
      const link = element(
        this.document,
        'a',
        'cyber-kev-source-link',
        'CISA KEV catalog ↗',
      );
      link.href =
        'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      card.append(link);
      results.append(card);
    }
    if (matches.length > this._kevVisibleCount) {
      const more = element(
        this.document,
        'button',
        'cyber-kev-more',
        `Show next ${Math.min(25, matches.length - this._kevVisibleCount)} vulnerabilities`,
      );
      more.type = 'button';
      more.dataset.kevMore = 'true';
      results.append(more);
    }
    section.append(results);
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-attribution',
        `${snapshot.attribution} · ${formatWhen(snapshot.fetchedAt) || snapshot.fetchedAt}`,
      ),
    );
    return section;
  }

  _renderSelection(selection) {
    const section = element(this.document, 'section', 'cyber-intel-selection');
    section.setAttribute(
      'aria-label',
      selection.type === 'shodan-asset' // i18n-ignore
        ? 'Selected Shodan device'
        : selection.type === 'shodan-group'
          ? `Selected group of ${selection.devices.length} Shodan devices`
          : selection.type === 'ioda-country'
            ? 'Selected IODA connectivity events'
            : selection.type === 'location'
              ? 'Selected Radar location'
              : selection.type === 'flow'
                ? 'Selected Radar flow'
                : 'Selected Cloudflare Radar observation',
    );
    section.append(
      element(
        this.document,
        'h3',
        '',
        selection.type === 'shodan-asset'
          ? 'SELECTED SHODAN DEVICE'
          : selection.type === 'shodan-group'
            ? `SHODAN DEVICE GROUP · ${selection.devices.length} DEVICES`
            : selection.type === 'ioda-country'
              ? 'SELECTED IODA CONNECTIVITY EVENTS'
              : selection.type === 'flow'
                ? 'SELECTED RADAR FLOW'
                : 'SELECTED RADAR LOCATION',
      ),
    );
    if (selection.type === 'shodan-asset') {
      const otxButton = element(this.document, 'button', '', 'OTX context');
      otxButton.type = 'button';
      otxButton.dataset.otxLookup = 'true';
      otxButton.dataset.indicator = selection.ip;
      section.append(otxButton);
      const investigateIp = this._investigateChip('ip', selection.ip);
      if (investigateIp) section.append(investigateIp);
      const otxKey = `auto:${String(selection.ip || '').toLowerCase()}`;
      const otxResult = selection.otxResults?.[otxKey];
      if (selection.otxPending?.includes(otxKey))
        section.append(
          element(
            this.document,
            'p',
            'cyber-intel-provenance',
            'Looking up this device in AlienVault OTX…',
          ),
        );
      else if (otxResult?.error)
        section.append(
          element(this.document, 'p', 'cyber-intel-empty', otxResult.error),
        );
      else if (otxResult) {
        section.append(
          element(
            this.document,
            'h4',
            '',
            `OTX context · ${otxResult.pulseCount} associated pulse${otxResult.pulseCount === 1 ? '' : 's'}`,
          ),
        );
        for (const pulse of otxResult.pulses || []) {
          const item = element(this.document, 'p', 'cyber-intel-detail-row');
          item.append(this.document.createTextNode(pulse.name));
          const link = element(
            this.document,
            'a',
            'cyber-kev-source-link',
            'Open pulse ↗',
          );
          link.href = `https://otx.alienvault.com/pulse/${encodeURIComponent(pulse.id)}`;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          item.append(link);
          section.append(item);
        }
        if (!otxResult.pulses?.length)
          section.append(
            element(
              this.document,
              'p',
              'cyber-intel-provenance',
              'No subscribed OTX pulse associations were returned.',
            ),
          );
      }
    }
    if (
      selection.type === 'shodan-asset' ||
      selection.type === 'shodan-group' ||
      selection.type === 'ioda-country' ||
      selection.type === 'location' ||
      selection.type === 'flow'
    ) {
      const close = element(
        this.document,
        'button',
        'cyber-device-popup-close',
        '×',
      );
      close.type = 'button';
      close.setAttribute(
        'aria-label',
        selection.type === 'ioda-country' // i18n-ignore
          ? 'Close IODA outage details'
          : selection.type === 'shodan-group'
            ? 'Close Shodan device group details'
            : selection.type === 'location'
              ? 'Close Radar location details'
              : selection.type === 'flow'
                ? 'Close Radar flow details'
                : 'Close Shodan device details',
      );
      close.dataset.closeCyberPopup = 'true';
      section.append(close);
    }
    if (selection.type === 'shodan-group') {
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-provenance',
          `These ${selection.devices.length} devices share the same reported map point (coordinates rounded to five decimals). The group marker is placed at that point; IP geolocation remains approximate.`,
        ),
      );
      for (const device of selection.devices) {
        const card = element(
          this.document,
          'article',
          'cyber-shodan-group-device',
        );
        card.append(element(this.document, 'strong', '', device.ip));
        const investigateDevice = this._investigateChip('ip', device.ip);
        if (investigateDevice) card.append(investigateDevice);
        card.append(
          element(
            this.document,
            'p',
            'cyber-intel-detail-row',
            `Organization: ${device.organization || 'Unavailable'}`,
          ),
        );
        card.append(
          element(
            this.document,
            'p',
            'cyber-intel-detail-row',
            `Location: ${[device.city, device.region, device.country].filter(Boolean).join(', ') || 'Unavailable'}`,
          ),
        );
        card.append(
          element(
            this.document,
            'p',
            'cyber-intel-detail-row',
            `Services: ${
              (device.services || [])
                .slice(0, 5)
                .map(
                  (service) =>
                    `${service.port ?? '?'}${service.transport ? `/${service.transport}` : ''}${service.product ? ` · ${service.product}` : ''}`,
                )
                .join('; ') || 'None reported'
            }`,
          ),
        );
        card.append(
          element(
            this.document,
            'h4',
            '',
            `CISA KEV matches · ${device.kevMatches?.length || 0}`,
          ),
        );
        if (device.kevMatches?.length) {
          for (const match of device.kevMatches) {
            card.append(
              element(
                this.document,
                'p',
                'cyber-intel-detail-row',
                `${match.cveId} · ${match.vendor} ${match.product} · CISA due ${match.dueDate}`,
              ),
            );
          }
        } else {
          card.append(
            element(
              this.document,
              'p',
              'cyber-intel-provenance',
              !device.kevCatalogAvailable
                ? 'CISA KEV catalog is unavailable.'
                : device.reportedCves?.length
                  ? 'No Shodan-reported CVE matches the current CISA KEV catalog.'
                  : 'Shodan did not report CVE identifiers for this device.',
            ),
          );
        }
        const link = element(
          this.document,
          'a',
          'cyber-shodan-host-link',
          'Open this host on Shodan ↗',
        );
        link.href = `https://www.shodan.io/host/${encodeURIComponent(device.ip)}`;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        card.append(link);
        section.append(card);
      }
      return section;
    }
    const rows =
      selection.type === 'ioda-country'
        ? [
            ['Country', `${selection.countryName} (${selection.countryCode})`],
            ['Events', selection.eventCount],
            ['Latest event', selection.latestEventAt],
            ['Scope', 'Country-level outage event; cause is not established'],
            [
              'Map point',
              'Natural Earth country reference point, not the outage location',
            ],
            [
              'Data sources',
              (selection.datasources || []).join(', ') || 'Not reported',
            ],
            [
              'Source',
              `${selection.attribution} · ${formatWhen(selection.fetchedAt) || selection.fetchedAt}`,
            ],
          ]
        : selection.type === 'shodan-asset'
          ? [
              ['IP', selection.ip],
              ['Organization', selection.organization],
              [
                'Services',
                (selection.services || [])
                  .map(
                    (service) =>
                      `${service.port ?? '?'}${service.transport ? `/${service.transport}` : ''}${service.product ? ` · ${service.product}` : ''}`,
                  )
                  .join('; ') || 'None reported',
              ],
              [
                'Hostnames',
                [
                  ...(selection.hostnames || []),
                  ...(selection.domains || []),
                ].join(', ') || 'None reported',
              ],
              [
                'Location',
                [selection.city, selection.region, selection.country]
                  .filter(Boolean)
                  .join(', ') || 'Unavailable',
              ],
              ['Geography', selection.geographicProvenance || 'Unavailable'],
              ['Location method', selection.geographicMethod || 'Unavailable'],
              ...(Number.isFinite(selection.visualOffsetMeters) &&
              selection.visualOffsetMeters > 0
                ? [
                    [
                      'Marker offset',
                      `offset about ${Math.round(selection.visualOffsetMeters)} m`,
                    ],
                  ]
                : []),
              [
                'Source',
                `${selection.attribution} · ${formatWhen(selection.fetchedAt) || selection.fetchedAt}`,
              ],
            ]
          : selection.type === 'flow'
            ? [
                [
                  'Origin',
                  `${selection.origin.name} (${selection.origin.code})`,
                ],
                [
                  'Target',
                  `${selection.target.name} (${selection.target.code})`,
                ],
                [
                  'Share',
                  `${formatShare(selection.share) ?? 'Unavailable'}% of reported mitigated requests`,
                ],
                ['Rank', selection.rank],
                [
                  'Window',
                  `${formatClock(selection.windowStart) || '—'} to ${formatClock(selection.windowEnd) || '—'}`,
                ],
                [
                  'Location',
                  'Country reference coordinates; not a device or network path',
                ],
              ]
            : selection.type === 'location'
              ? [
                  [
                    'Country',
                    `${selection.locationName || 'Unknown'}${selection.locationCode ? ` (${selection.locationCode})` : ''}`,
                  ],
                  ...(selection.roles || []).map((row) => [
                    `${row.role === 'origin' ? 'Origin' : 'Target'} role`,
                    row.source === 'country aggregate'
                      ? `${formatShare(row.share) != null ? `${formatShare(row.share)}%` : 'Share unavailable'} · rank ${row.rank ?? '—'} in country list${row.flowCount ? `; also in ${row.flowCount} displayed pair(s)` : ''}`
                      : `${row.flowCount} displayed pair(s); no separate country aggregate share`,
                  ]),
                  ...(selection.flowRoles || []).map((row) => [
                    'Flow',
                    `${row.role === 'origin' ? 'From' : 'To'} ${row.flowName || row.flowId}`,
                  ]),
                  [
                    'Window',
                    `${formatClock(selection.windowStart) || '—'} to ${formatClock(selection.windowEnd) || '—'}`,
                  ],
                  [
                    'Location',
                    'Country reference coordinates; not a device location',
                  ],
                ]
              : selection.roles?.length > 1
                ? [
                    [
                      'Roles',
                      selection.roles.map((row) => row.role).join(' and '),
                    ],
                    [
                      'Country',
                      `${selection.locationName || 'Unknown'}${selection.locationCode ? ` (${selection.locationCode})` : ''}`,
                    ],
                    ...selection.roles.map((row) => [
                      `${row.role === 'origin' ? 'Origin' : 'Target'} share / rank`,
                      `${formatShare(row.share) ?? 'Unavailable'}% / ${row.rank ?? '—'}`,
                    ]),
                    [
                      'Window',
                      `${formatClock(selection.windowStart) || '—'} to ${formatClock(selection.windowEnd) || '—'}`,
                    ],
                    [
                      'Location',
                      'Country reference coordinates; not a device location',
                    ],
                  ]
                : [
                    [
                      'Role',
                      selection.category?.endsWith('-origin')
                        ? 'Origin country aggregate'
                        : 'Target country aggregate',
                    ],
                    [
                      'Country',
                      `${selection.locationName || 'Unknown'}${selection.locationCode ? ` (${selection.locationCode})` : ''}`,
                    ],
                    [
                      'Share',
                      `${formatShare(selection.share) ?? 'Unavailable'}% of reported mitigated requests`,
                    ],
                    ['Rank', selection.rank],
                    [
                      'Window',
                      `${formatClock(selection.windowStart) || '—'} to ${formatClock(selection.windowEnd) || '—'}`,
                    ],
                    [
                      'Location',
                      'Country reference coordinates; not a device location',
                    ],
                  ];
    for (const [label, value] of rows) {
      const row = element(this.document, 'p', 'cyber-intel-detail-row');
      row.append(element(this.document, 'strong', '', `${label}: `));
      row.append(this.document.createTextNode(String(value ?? '—')));
      section.append(row);
    }
    if (selection.type === 'shodan-asset') {
      const kevMatches = selection.kevMatches || [];
      section.append(
        element(
          this.document,
          'h4',
          '',
          `CISA KEV matches · ${kevMatches.length}`,
        ),
      );
      if (kevMatches.length) {
        for (const item of kevMatches) {
          const match = element(this.document, 'p', 'cyber-intel-detail-row');
          match.append(
            element(this.document, 'strong', '', `${item.cveId} · `),
          );
          match.append(
            this.document.createTextNode(
              `${item.vendor} ${item.product} · CISA due ${item.dueDate}`, // i18n-ignore
            ),
          );
          section.append(match);
        }
      } else {
        section.append(
          element(
            this.document,
            'p',
            'cyber-intel-provenance',
            !selection.kevCatalogAvailable
              ? 'CISA KEV is unavailable, so matches could not be checked.'
              : selection.reportedCves?.length
                ? 'Shodan reported CVE identifiers, but none match the current CISA KEV catalog.'
                : 'Shodan did not report CVE identifiers for this device.',
          ),
        );
      }
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-provenance',
          'Matches use explicit CVE identifiers reported by Shodan banners. They do not confirm the device remains vulnerable.',
        ),
      );
      const link = element(
        this.document,
        'a',
        'cyber-shodan-host-link',
        'Open this host on Shodan ↗',
      );
      link.href = `https://www.shodan.io/host/${encodeURIComponent(selection.ip)}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      section.append(link);
    }
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        [selection.detail, selection.geographicProvenance]
          .filter(Boolean)
          .join(' '),
      ),
    );
    return section;
  }

  _renderProvider(provider) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const heading = element(
      this.document,
      'div',
      'cyber-intel-provider-heading',
    );
    heading.append(element(this.document, 'h3', '', provider.label));
    heading.append(
      element(
        this.document,
        'span',
        provider.stale ? 'is-stale' : 'is-current',
        provider.stale ? 'STALE CACHE' : provider.status,
      ),
    );
    section.append(heading);
    if (provider.id === 'ioda') {
      if (provider.error) {
        section.append(
          element(
            this.document,
            'p',
            'cyber-intel-empty',
            plainError(provider.error),
          ),
        );
      } else if (!provider.events?.length) {
        section.append(
          element(
            this.document,
            'p',
            'cyber-intel-empty',
            provider.fetchedAt
              ? 'No country-level outage events were reported in the last 24 hours.'
              : 'Waiting for the IODA feed update.',
          ),
        );
      }
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-provenance',
          'Country reference points, not the outage site.',
        ),
      );
      section.append(
        this._about(
          'IODA detects Internet connectivity disruptions. Events do not establish cause. Globe markers use country reference points, not precise outage locations.',
        ),
      );
      if (provider.events?.length) {
        const groups = new Map();
        for (const event of provider.events) {
          const list = groups.get(event.countryCode) || [];
          list.push(event);
          groups.set(event.countryCode, list);
        }
        const results = element(
          this.document,
          'details',
          'cyber-search-results',
        );
        results.dataset.iodaResults = 'true';
        results.open = false;
        results.append(
          element(
            this.document,
            'summary',
            '',
            `IODA events · ${provider.events.length} in the last 24 hours`,
          ),
        );
        for (const events of groups.values()) {
          const country = events[0];
          const card = element(this.document, 'article', 'cyber-kev-entry');
          card.append(
            element(
              this.document,
              'h4',
              '',
              `${country.country_name || country.countryName} · ${events.length} event${events.length === 1 ? '' : 's'}`,
            ),
          );
          for (const event of events.slice(0, 10)) {
            const duration =
              event.durationSeconds <= 0
                ? 'duration not reported'
                : event.durationSeconds >= 3600
                  ? `${(event.durationSeconds / 3600).toFixed(1)} hours`
                  : `${Math.max(1, Math.ceil(event.durationSeconds / 60))} minutes`;
            card.append(
              element(
                this.document,
                'p',
                'cyber-kev-meta',
                `${event.datasource} · ${event.method} · started ${formatClock(event.startedAt) || event.startedAt} · ${duration}`,
              ),
            );
          }
          results.append(card);
        }
        section.append(results);
      }
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-attribution',
          `${provider.attribution}${provider.fetchedAt ? ` · ${formatWhen(provider.fetchedAt)}` : ''}`,
        ),
      );
      return section;
    }
    if (provider.id === 'dshield')
      section.append(
        this._about(
          'GreyNoise lookups use your Community API allowance. Eligible free accounts currently allow up to 50 weekly searches combined with Visualizer use; limits and eligibility can change.',
        ),
      );
    if (provider.error)
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          plainError(provider.error),
        ),
      );
    else if (!provider.observations?.length && !provider.ports?.length)
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          'Waiting for the first feed update.',
        ),
      );

    if (provider.observations?.length) {
      section.append(
        element(this.document, 'h4', '', 'Current Top 10 malicious sources'),
      );
      const table = element(this.document, 'table', 'cyber-intel-source-table');
      const head = element(this.document, 'thead');
      const headerRow = element(this.document, 'tr');
      for (const label of ['IP Address', 'Domain Name'])
        headerRow.append(element(this.document, 'th', '', label));
      head.append(headerRow);
      table.append(head);
      const body = element(this.document, 'tbody');
      for (const record of provider.observations.slice(0, 10)) {
        const row = element(this.document, 'tr');
        const ipCell = element(
          this.document,
          'td',
          '',
          record.indicator?.value || 'Unknown IP',
        );
        const investigateSource = this._investigateChip(
          record.indicator?.type === 'ipv6' ? 'ip' : 'ip',
          record.indicator?.value,
        );
        if (investigateSource) ipCell.append(investigateSource);
        row.append(ipCell);
        const nameCell = element(
          this.document,
          'td',
          '',
          record.hostname || 'Unavailable',
        );
        if (record.hostname) {
          const investigateName = this._investigateChip(
            'domain',
            record.hostname,
          );
          if (investigateName) nameCell.append(investigateName);
        }
        row.append(nameCell);
        const actions = element(this.document, 'div', 'cyber-intel-actions');
        for (const source of ['shodan', 'greynoise']) {
          const ip = record.indicator?.value;
          if (!ip || record.indicator?.type !== 'ipv4') continue;
          const button = element(
            this.document,
            'button',
            '',
            source === 'shodan' ? 'Shodan lookup' : 'GreyNoise lookup',
          );
          button.type = 'button';
          button.dataset.cyberEnrich = 'true';
          button.dataset.provider = source;
          button.dataset.ip = ip;
          actions.append(button);
        }
        const otxButton = element(this.document, 'button', '', 'OTX context');
        otxButton.type = 'button';
        otxButton.dataset.otxLookup = 'true';
        otxButton.dataset.indicator = record.indicator?.value || '';
        if (
          record.indicator?.type === 'ipv4' ||
          record.indicator?.type === 'ipv6'
        )
          actions.append(otxButton);
        body.append(row);
        if (actions.children.length) {
          const actionRow = element(this.document, 'tr');
          const actionCell = element(this.document, 'td');
          actionCell.setAttribute('colspan', '2');
          actionCell.append(actions);
          actionRow.append(actionCell);
          body.append(actionRow);
        }
        for (const source of ['shodan', 'greynoise']) {
          const key = `${source}:${record.indicator?.value}`;
          const value = provider.enrichmentResults?.[key];
          const pending = provider.enrichmentPending?.includes(key);
          if (value || pending) {
            const result = this._renderEnrichment(
              value,
              source,
              pending,
              provider.kevSnapshot,
            );
            const resultRow = element(this.document, 'tr');
            const cell = element(this.document, 'td');
            cell.setAttribute('colspan', '2');
            cell.append(result);
            resultRow.append(cell);
            body.append(resultRow);
          }
        }
      }
      table.append(body);
      section.append(table);
    }
    if (provider.ports?.length) {
      section.append(
        element(this.document, 'h4', '', 'Current Top 10 Targeted Ports'),
      );
      const list = element(
        this.document,
        'ul',
        'cyber-intel-record-list cyber-intel-port-list',
      );
      for (const port of provider.ports.slice(0, 10)) {
        const item = element(this.document, 'li', '');
        item.append(
          element(this.document, 'strong', '', `${port.port}/${port.protocol}`),
        );
        item.append(
          element(
            this.document,
            'span',
            '',
            port.label || 'Unlabelled service',
          ),
        );
        list.append(item);
      }
      section.append(list);
    }
    if (provider.notice)
      section.append(
        element(this.document, 'p', 'cyber-intel-provenance', provider.notice),
      );
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-attribution',
        `${provider.attribution}${provider.fetchedAt ? ` · ${formatWhen(provider.fetchedAt)}` : ''}`,
      ),
    );
    return section;
  }

  _renderOtxLookup(state) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    section.append(element(this.document, 'h3', '', 'AlienVault OTX'));
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        'A match is context, not proof of compromise.',
      ),
    );
    section.append(
      this._about(
        'Look up an IP, domain, URL, file hash, or CVE. Each lookup sends that indicator to OTX. A match is threat-intelligence context, not proof of compromise; OTX indicators do not create map locations.',
      ),
    );
    const form = element(this.document, 'form', 'cyber-intel-search-form');
    form.dataset.otxSearch = 'true';
    const input = element(this.document, 'input');
    input.type = 'search';
    input.name = 'otx-indicator';
    input.maxLength = 2048;
    input.placeholder = 'IP, domain, URL, hash, or CVE'; // i18n-ignore
    input.setAttribute('aria-label', 'AlienVault OTX indicator'); // i18n-ignore
    const submit = element(
      this.document,
      'button',
      '',
      state.selectedOtxKey && state.otxPending?.includes(state.selectedOtxKey)
        ? 'Looking up…'
        : 'OTX Lookup',
    );
    submit.type = 'submit';
    submit.disabled =
      !!state.selectedOtxKey &&
      state.otxPending?.includes(state.selectedOtxKey);
    form.append(input, submit);
    section.append(form);
    const result = state.selectedOtxKey
      ? state.otxResults?.[state.selectedOtxKey]
      : null;
    const pending =
      state.selectedOtxKey && state.otxPending?.includes(state.selectedOtxKey);
    if (pending || result) {
      const results = element(this.document, 'details', 'cyber-search-results');
      results.dataset.otxResults = 'true';
      results.open = this._otxResultsOpen;
      results.addEventListener('toggle', () => {
        this._otxResultsOpen = results.open;
      });
      const resultLabel = pending
        ? 'lookup in progress'
        : result?.error
          ? 'Could not look that up'
          : `${result.pulseCount} associated pulse${result.pulseCount === 1 ? '' : 's'}`;
      results.append(
        element(
          this.document,
          'summary',
          '',
          `OTX results · ${result?.indicator || state.selectedOtxKey.replace(/^.*:/, '')} · ${resultLabel}`,
        ),
      );
      section.append(results);
      if (pending)
        results.append(
          element(
            this.document,
            'p',
            'cyber-intel-empty',
            'Querying AlienVault OTX…',
          ),
        );
      else if (result?.error)
        results.append(
          element(
            this.document,
            'p',
            'cyber-intel-empty',
            'That did not match. A CVE looks like CVE-2025-41688. An IP, a domain, or a file hash works too.',
          ),
        );
      else if (result) {
        results.append(
          element(
            this.document,
            'p',
            'cyber-intel-provenance',
            `${result.indicatorTypeLabel} · ${result.indicator} · ${result.pulseCount} associated pulse${result.pulseCount === 1 ? '' : 's'}${result.fetchedAt ? ` · ${formatWhen(result.fetchedAt) || result.fetchedAt}` : ''}`,
          ),
        );
        if (!result.pulses?.length)
          results.append(
            element(
              this.document,
              'p',
              'cyber-intel-empty',
              'No subscribed OTX pulse associations were returned.',
            ),
          );
        for (const pulse of result.pulses || []) {
          const card = element(this.document, 'article', 'cyber-kev-entry');
          card.append(element(this.document, 'h4', '', pulse.name));
          const metadata = [
            pulse.author,
            formatClock(pulse.modified) || pulse.modified,
            pulse.indicatorCount ? `${pulse.indicatorCount} indicators` : null,
            pulse.tlp,
          ]
            .filter(Boolean)
            .join(' · ');
          if (metadata)
            card.append(
              element(this.document, 'p', 'cyber-kev-meta', metadata),
            );
          if (pulse.description)
            card.append(
              element(
                this.document,
                'p',
                'cyber-kev-description',
                pulse.description,
              ),
            );
          if (pulse.tags?.length)
            card.append(
              element(
                this.document,
                'p',
                'cyber-kev-meta',
                `Tags: ${pulse.tags.join(', ')}`,
              ),
            );
          const link = element(
            this.document,
            'a',
            'cyber-kev-source-link',
            'Open OTX pulse ↗',
          );
          link.href = `https://otx.alienvault.com/pulse/${encodeURIComponent(pulse.id)}`;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          card.append(link);
          results.append(card);
        }
        const sourceLink = element(
          this.document,
          'a',
          'cyber-kev-source-link',
          'Open OTX indicator ↗',
        );
        sourceLink.href = result.link;
        sourceLink.target = '_blank';
        sourceLink.rel = 'noopener noreferrer';
        results.append(sourceLink);
        results.append(
          element(
            this.document,
            'p',
            'cyber-intel-attribution',
            result.attribution,
          ),
        );
      }
    }
    return section;
  }

  _renderLegend() {
    const legend = element(this.document, 'section', 'cyber-intel-legend');
    legend.setAttribute('aria-label', 'Cyber map legend'); // i18n-ignore
    legend.append(element(this.document, 'h3', '', 'CloudFlare Radar'));
    const setMarker = (node, kind, color) => {
      node.style.backgroundImage = `url("${createCyberMarkerImage(kind, color)}")`;
      node.style.backgroundSize = 'contain';
      node.style.backgroundRepeat = 'no-repeat';
      node.style.border = '0';
      node.style.borderRadius = '0';
    };
    const entries = [
      ['cyber-legend-origin', 'origin', '#ff4500', 'Person · reported origin'],
      [
        'cyber-legend-target',
        'target',
        '#00bfff',
        'Crosshair · reported target',
      ],
      [
        'cyber-legend-both',
        'both',
        '#9370db',
        'Sword and shield · origin and target',
      ],
    ];
    for (const [swatchClass, kind, color, label] of entries) {
      const row = element(this.document, 'p', 'cyber-intel-legend-row');
      const marker = element(this.document, 'span', swatchClass);
      setMarker(marker, kind, color);
      row.append(marker);
      row.append(this.document.createTextNode(label));
      legend.append(row);
    }
    const flowRow = element(this.document, 'p', 'cyber-intel-legend-row');
    flowRow.append(element(this.document, 'span', 'cyber-legend-flow'));
    flowRow.append(
      this.document.createTextNode(
        'Red-to-blue arrow · reported origin → target pair', // i18n-ignore
      ),
    );
    legend.append(flowRow);
    legend.append(
      this._renderLegendExplainer(
        'About CloudFlare Radar',
        'Radar positions are country reference anchors. Arrows show only the top 10 pairs Cloudflare reports; a dot without a line has no pair in that set. Arrows show aggregate associations, not network routes.',
      ),
    );
    legend.append(element(this.document, 'h3', '', 'Shodan'));
    const shodanRow = element(this.document, 'p', 'cyber-intel-legend-row');
    const shodanMarker = element(this.document, 'span', 'cyber-legend-shodan');
    setMarker(shodanMarker, 'shodan', '#ffd34e');
    shodanRow.append(shodanMarker);
    shodanRow.append(
      this.document.createTextNode('Server · searched Shodan device'), // i18n-ignore
    );
    legend.append(shodanRow);
    const shodanGroupRow = element(
      this.document,
      'p',
      'cyber-intel-legend-row',
    );
    const shodanGroupMarker = element(
      this.document,
      'span',
      'cyber-legend-shodan-group',
    );
    setMarker(shodanGroupMarker, 'shodan', '#ff42c8');
    shodanGroupRow.append(shodanGroupMarker);
    shodanGroupRow.append(
      this.document.createTextNode(
        'Pink server · devices at shared coordinates', // i18n-ignore
      ),
    );
    legend.append(shodanGroupRow);
    legend.append(
      this._renderLegendExplainer(
        'About Shodan',
        'Shodan devices appear after an area search; IP-based positions are approximate network locations.',
      ),
    );
    legend.append(element(this.document, 'h3', '', 'IODA Connectivity'));
    const iodaRow = element(this.document, 'p', 'cyber-intel-legend-row');
    const iodaMarker = element(this.document, 'span', 'cyber-legend-ioda');
    setMarker(iodaMarker, 'ioda', '#00d9e8');
    iodaRow.append(
      iodaMarker,
      this.document.createTextNode(
        'Internet disruption symbol · country reference point', // i18n-ignore
      ),
    );
    legend.append(iodaRow);
    legend.append(
      this._renderLegendExplainer(
        'About IODA',
        'IODA reports country-level Internet connectivity events. The marker is a Natural Earth country label point, not the outage site; region-level events are not mapped.',
      ),
    );
    return legend;
  }

  _renderLegendExplainer(summary, explanation) {
    const details = element(this.document, 'details', 'cyber-legend-explainer');
    details.append(element(this.document, 'summary', '', summary));
    details.append(
      element(this.document, 'p', 'cyber-intel-provenance', explanation),
    );
    return details;
  }

  _captureSearchInputState() {
    if (!this.body || !this.document.activeElement) return null;
    const active = this.document.activeElement;
    const inputs = [...(this.body.querySelectorAll?.('input, textarea') || [])];
    const focusedInput = inputs.includes(active) ? active : null;
    return {
      focusedName: focusedInput?.name || null,
      fields: inputs
        .filter((input) => input.name)
        .map((input) => ({
          name: input.name,
          value: input.value,
          selectionStart: input === focusedInput ? input.selectionStart : null,
          selectionEnd: input === focusedInput ? input.selectionEnd : null,
        })),
    };
  }

  _restoreSearchInputState(savedState) {
    if (!savedState || !this.body) return;
    const inputs = [...(this.body.querySelectorAll?.('input, textarea') || [])];
    for (const field of savedState.fields) {
      const input = inputs.find((candidate) => candidate.name === field.name);
      if (input) input.value = field.value;
    }
    if (!savedState.focusedName) return;
    const focused = inputs.find(
      (candidate) => candidate.name === savedState.focusedName,
    );
    if (!focused) return;
    focused.focus?.({ preventScroll: true });
    const focusedField = savedState.fields.find(
      (field) => field.name === savedState.focusedName,
    );
    if (
      Number.isInteger(focusedField?.selectionStart) &&
      typeof focused.setSelectionRange === 'function'
    ) {
      focused.setSelectionRange(
        focusedField.selectionStart,
        focusedField.selectionEnd,
      );
    }
  }

  _rememberPanel() {
    try {
      globalThis.localStorage?.setItem(
        'gev:cyber-panel:v1',
        this._panelOpen ? 'open' : 'closed',
      );
      globalThis.localStorage?.setItem(
        'gev:cyber-section:v1',
        this._cyberTab || '',
      );
    } catch {
      /* the panel still toggles for this visit */
    }
  }

  _setPanelOpen(open) {
    this._panelOpen = open === true;
    this._rememberPanel();
    if (this._lastState) this.render(this._lastState);
  }

  _setSection(id) {
    this._cyberTab = id || '';
    this._panelOpen = true;
    this._rememberPanel();
    if (this._lastState) this.render(this._lastState);
  }

  _persistCases() {
    saveCaseStore(this._caseStorage, this._cases);
  }

  _pinDraft(draft) {
    if (!this._lastState?.enabled) return;
    if (!activeCase(this._cases)) createCase(this._cases, 'Untitled case');
    pinItem(this._cases, draft);
    this._persistCases();
    this._caseNotice = `Added ${draft.title} to ${activeCase(this._cases)?.name || 'the case'}.`;
    this._cyberTab = 'cases';
    if (this.panel) this.panel.dataset.cyberTab = 'cases';
    this._showCaseOnGlobe();
    this.render(this._lastState);
  }

  _casePlaces() {
    return (activeCase(this._cases)?.items || [])
      .map((item) => item.location)
      .filter(Boolean);
  }

  _showCaseOnGlobe() {
    const places = this._casePlaces();
    if (!places.length) return;
    if (this._caseFocus >= places.length) this._caseFocus = 0;
    this.layer?.getThreatIntelState?.().onShowCase?.(places, this._caseFocus);
  }

  _mapSnapshot() {
    try {
      const canvas = this.document.querySelector?.('canvas');
      return canvas?.toDataURL?.('image/jpeg', 0.7) || '';
    } catch {
      return '';
    }
  }

  _openCaseReport() {
    const folder = activeCase(this._cases);
    if (!folder) return;
    const html = caseReportHtml(folder, this._mapSnapshot());
    const existing = this.document.getElementById?.('gev-case-report');
    existing?.remove();
    const frame = this.document.createElement('div');
    frame.id = 'gev-case-report';
    frame.style.cssText =
      'position:fixed;z-index:80;inset:16px;overflow:auto;background:#f4f7fb;color:#14202b;border-radius:12px;padding:12px';
    const bar = this.document.createElement('div');
    const print = element(this.document, 'button', '', 'Print or save as PDF');
    print.type = 'button';
    print.dataset.casePrint = 'true';
    const copy = element(this.document, 'button', '', 'Copy Markdown');
    copy.type = 'button';
    copy.dataset.caseMarkdown = 'true';
    const close = element(this.document, 'button', '', 'Close report');
    close.type = 'button';
    close.dataset.caseReportClose = 'true';
    bar.append(print, copy, close);
    const view = this.document.createElement('iframe');
    view.setAttribute('title', 'Case report'); // i18n-ignore
    view.style.cssText = 'width:100%;height:80vh;border:0;background:#fff';
    frame.append(bar, view);
    frame.addEventListener('click', (click) => this._handleCaseClick(click));
    this.document.body?.append?.(frame);
    view.srcdoc = html;
  }

  _downloadText(filename, text, type) {
    try {
      const blob = new Blob([text], { type });
      const url = globalThis.URL.createObjectURL(blob);
      const link = this.document.createElement('a');
      link.href = url;
      link.download = filename;
      this.document.body?.append?.(link);
      link.click();
      link.remove();
      globalThis.URL.revokeObjectURL(url);
    } catch {
      this._caseNotice = 'The file could not be saved from this browser.';
    }
  }

  _handleCaseClick(event) {
    const saveNotes = event.target?.closest?.('[data-case-save-notes]');
    if (saveNotes) {
      setCaseNotes(
        this._cases,
        this.body?.querySelector?.('textarea[name="case-notes"]')?.value,
      );
      this._persistCases();
      this._caseNotice = 'Notes saved.';
      this.render(this._lastState);
      return true;
    }
    const exported = event.target?.closest?.('[data-case-export]');
    if (exported) {
      const json = exportCaseJson(this._cases);
      if (json) this._downloadText('case.json', json, 'application/json');
      return true;
    }
    const report = event.target?.closest?.('[data-case-report]');
    if (report) {
      this._openCaseReport();
      return true;
    }
    const close = event.target?.closest?.('[data-case-report-close]');
    if (close) {
      this.document.getElementById?.('gev-case-report')?.remove();
      return true;
    }
    const print = event.target?.closest?.('[data-case-print]');
    if (print) {
      const frame = this.document.querySelector?.('#gev-case-report iframe');
      frame?.contentWindow?.focus?.();
      frame?.contentWindow?.print?.();
      return true;
    }
    const copy = event.target?.closest?.('[data-case-markdown]');
    if (copy) {
      const text = caseMarkdown(activeCase(this._cases));
      const write = globalThis.navigator?.clipboard?.writeText;
      if (typeof write === 'function')
        void write.call(globalThis.navigator.clipboard, text);
      this._caseNotice = 'Markdown is ready to copy.';
      this.render(this._lastState);
      return true;
    }
    const add = event.target?.closest?.('[data-add-case]');
    if (add) {
      this._pinFrom(add.dataset.addCase);
      return true;
    }
    const storyAdd = event.target?.closest?.('[data-story-case]');
    if (storyAdd) {
      const story = (this._lastState?.stories || []).find(
        (item) => item.id === storyAdd.dataset.storyCase,
      );
      if (story)
        this._pinDraft({
          kind: 'news',
          title: story.title,
          source: story.source,
          sourceUrl: story.url,
          lines: [
            story.place
              ? `${story.place.level}: ${story.place.label}`
              : 'No place named',
          ],
          location: story.place
            ? {
                latitude: story.place.lat,
                longitude: story.place.lon,
                approximate: story.place.level !== 'hq',
              }
            : null,
          caveat: story.place
            ? `Pinned at ${story.place.level} level, not the exact incident spot.`
            : 'This story names no place, so it is not on the map.',
        });
      return true;
    }
    const open = event.target?.closest?.('[data-case-open]');
    if (open) {
      this._cases.activeId = open.dataset.caseOpen;
      this._caseFocus = 0;
      this._persistCases();
      this._cyberTab = 'cases';
      this._showCaseOnGlobe();
      this.render(this._lastState);
      return true;
    }
    const fly = event.target?.closest?.('[data-case-fly]');
    if (fly) {
      this._caseFocus = Number(fly.dataset.caseFly) || 0;
      this._showCaseOnGlobe();
      return true;
    }
    const next = event.target?.closest?.('[data-case-next]');
    if (next) {
      const count = this._casePlaces().length;
      if (count) this._caseFocus = (this._caseFocus + 1) % count;
      this._showCaseOnGlobe();
      this.render(this._lastState);
      return true;
    }
    const match = event.target?.closest?.('[data-match-open]');
    if (match) {
      markMatchSeen(this._cases, match.dataset.matchOpen);
      this._persistCases();
      const title = match.dataset.matchTitle || '';
      if (match.dataset.matchInvestigate)
        this._openInvestigate('auto', match.dataset.matchInvestigate);
      else this.render(this._lastState);
      if (title && match.dataset.matchFly) this._showCaseOnGlobe();
      return true;
    }
    return false;
  }

  _pinFrom(which) {
    if (which === 'investigate' && this._investigateResult) {
      const result = this._investigateResult;
      this._pinDraft({
        kind: result.kind,
        title: result.query,
        source: 'Investigate',
        lines: (result.sections || [])
          .map((row) => row.verdict || row.unavailable)
          .filter(Boolean),
        location: result.location,
        caveat: result.location?.approximate ? 'Approximate location' : '',
      });
      return;
    }
    if (which === 'cve' && this._openCve) {
      const item = this._cveItem(this._openCve);
      this._pinDraft({
        kind: 'cve',
        title: this._openCve,
        source: 'CISA KEV',
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${this._openCve}`,
        lines: item
          ? [`${item.vendor} ${item.product}`, item.shortDescription]
          : [],
        location: this._cvePlace,
        caveat: this._cvePlace ? 'Approximate location' : '',
      });
      return;
    }
    const state = this._lastState || {};
    const selection =
      state.selectedShodan || state.selectedIoda || state.selectedRadar;
    if (which === 'selection' && selection) {
      const title =
        selection.ip ||
        selection.locationName ||
        selection.countryName ||
        selection.country_name ||
        'Selected item';
      this._pinDraft({
        kind: state.selectedIoda ? 'outage' : selection.ip ? 'ip' : 'radar',
        title,
        source: state.selectedIoda
          ? 'IODA'
          : selection.ip
            ? 'Shodan'
            : 'Cloudflare Radar',
        lines: [selection.organization, selection.detail]
          .filter(Boolean)
          .map(String),
        location:
          Number.isFinite(selection.latitude) &&
          Number.isFinite(selection.longitude)
            ? {
                latitude: selection.latitude,
                longitude: selection.longitude,
                label: selection.locationName || selection.countryName || '',
                approximate: true,
                note: selection.geographicProvenance || '',
              }
            : null,
        caveat: 'Approximate location',
      });
    }
  }

  _renderCases() {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const unseen = this._matches?.length || 0;
    section.append(
      element(
        this.document,
        'h3',
        '',
        unseen ? `Cases · ${unseen} new` : 'Cases',
      ),
    );
    if (this._caseNotice)
      section.append(
        element(this.document, 'p', 'cyber-intel-provenance', this._caseNotice),
      );
    const create = element(this.document, 'form', 'cyber-intel-search-form');
    create.dataset.caseCreate = 'true';
    const name = element(this.document, 'input');
    name.name = 'case-name';
    name.type = 'text';
    name.maxLength = 80;
    name.placeholder = 'New case name'; // i18n-ignore
    name.setAttribute('aria-label', 'New case name'); // i18n-ignore
    const make = element(this.document, 'button', '', 'Create case');
    make.type = 'submit';
    create.append(name, make);
    section.append(create);
    for (const folder of this._cases.cases) {
      const row = element(this.document, 'p', 'cyber-intel-detail-row');
      const open = element(this.document, 'button', '', folder.name);
      open.type = 'button';
      open.dataset.caseOpen = folder.id;
      if (folder.id === this._cases.activeId)
        open.setAttribute('aria-pressed', 'true');
      row.append(open);
      row.append(
        this.document.createTextNode(` ${folder.items.length} pinned`),
      );
      section.append(row);
    }
    const folder = activeCase(this._cases);
    if (folder) {
      const notes = element(this.document, 'textarea');
      notes.name = 'case-notes';
      notes.maxLength = 2000;
      notes.value = folder.notes || '';
      notes.placeholder = 'Notes'; // i18n-ignore
      notes.setAttribute('aria-label', 'Case notes'); // i18n-ignore
      section.append(notes);
      const saveNotes = element(this.document, 'button', '', 'Save notes');
      saveNotes.type = 'button';
      saveNotes.dataset.caseSaveNotes = 'true';
      section.append(saveNotes);
      if (this._casePlaces().length) {
        const next = element(
          this.document,
          'button',
          '',
          'Fly to next pinned place',
        );
        next.type = 'button';
        next.dataset.caseNext = 'true';
        section.append(next);
      }
      for (const [index, item] of folder.items.entries()) {
        const card = element(this.document, 'article', 'cyber-kev-entry');
        card.append(element(this.document, 'h4', '', item.title));
        card.append(
          element(
            this.document,
            'p',
            '',
            `${item.source || 'Source not recorded'} · ${item.addedAt}`,
          ),
        );
        for (const line of item.snapshot || [])
          card.append(element(this.document, 'p', '', line));
        if (item.caveat)
          card.append(
            element(this.document, 'p', 'cyber-intel-provenance', item.caveat),
          );
        if (item.location?.note)
          card.append(
            element(
              this.document,
              'p',
              'cyber-intel-provenance',
              item.location.note,
            ),
          );
        if (item.location) {
          const fly = element(this.document, 'button', '', 'Fly to on map');
          fly.type = 'button';
          fly.dataset.caseFly = String(index);
          card.append(fly);
        }
        section.append(card);
      }
      const fileRow = element(this.document, 'p', '');
      const exp = element(this.document, 'button', '', 'Export JSON');
      exp.type = 'button';
      exp.dataset.caseExport = 'true';
      const report = element(this.document, 'button', '', 'Open report');
      report.type = 'button';
      report.dataset.caseReport = 'true';
      fileRow.append(exp, report);
      section.append(fileRow);
      const importer = element(this.document, 'form');
      importer.dataset.caseImport = 'true';
      const file = element(this.document, 'input');
      file.type = 'file';
      file.name = 'case-file';
      file.accept = 'application/json';
      const load = element(this.document, 'button', '', 'Import JSON');
      load.type = 'submit';
      importer.append(file, load);
      section.append(importer);
    }
    section.append(element(this.document, 'h3', '', 'Watchlist'));
    const watch = element(this.document, 'form', 'cyber-intel-search-form');
    watch.dataset.watchAdd = 'true';
    const watchInput = element(this.document, 'input');
    watchInput.name = 'watch-query';
    watchInput.type = 'text';
    watchInput.maxLength = 120;
    watchInput.placeholder = 'Canada + energy, Hydro One, CVE-2025-41688'; // i18n-ignore
    watchInput.setAttribute('aria-label', 'Watchlist term'); // i18n-ignore
    const watchKind = element(this.document, 'select');
    watchKind.name = 'watch-kind';
    for (const [id, label] of [
      ['keyword', 'Keyword'],
      ['organisation', 'Organisation'],
      ['domain', 'Domain'],
      ['ip', 'IP'],
      ['asn', 'ASN'],
      ['cve', 'CVE'],
      ['country', 'Country'],
      ['sector', 'Sector'],
    ]) {
      const option = element(this.document, 'option', '', label);
      option.value = id;
      watchKind.append(option);
    }
    const watchSubmit = element(
      this.document,
      'button',
      '',
      'Add to watchlist',
    );
    watchSubmit.type = 'submit';
    watch.append(watchInput, watchKind, watchSubmit);
    section.append(watch);
    for (const rule of this._cases.watch)
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-detail-row',
          `${rule.label} · ${rule.kind}`,
        ),
      );
    section.append(
      element(
        this.document,
        'h3',
        '',
        unseen ? `New matches · ${unseen}` : 'New matches',
      ),
    );
    if (!unseen)
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          'No new matches. Alerts stay in this panel.',
        ),
      );
    for (const match of this._matches || []) {
      const card = element(this.document, 'article', 'cyber-kev-entry');
      card.append(element(this.document, 'h4', '', match.title));
      card.append(element(this.document, 'p', '', match.reason));
      const open = element(this.document, 'button', '', 'Open match');
      open.type = 'button';
      open.dataset.matchOpen = match.id;
      open.dataset.matchTitle = match.title;
      if (match.record?.cve || match.record?.ip || match.record?.domain)
        open.dataset.matchInvestigate =
          match.record.cve || match.record.ip || match.record.domain;
      card.append(open);
      section.append(card);
    }
    return section;
  }

  _investigateChip(kind, value) {
    const text = String(value || '').trim();
    if (!text) return null;
    const button = element(
      this.document,
      'button',
      'cyber-investigate-chip',
      'Investigate',
    );
    button.type = 'button';
    button.dataset.investigate = text;
    button.dataset.investigateKind = kind || 'auto';
    return button;
  }

  _handleInvestigateClick(event) {
    const fly = event.target?.closest?.('[data-investigate-fly]');
    if (fly) {
      this.layer
        ?.getThreatIntelState?.()
        .onFlyToInvestigate?.(this._investigateResult?.location);
      return true;
    }
    const back = event.target?.closest?.('[data-investigate-back]');
    if (back) {
      if (this._investigateIndex > 0)
        this._showInvestigateStep(this._investigateIndex - 1);
      return true;
    }
    const crumb = event.target?.closest?.('[data-investigate-crumb]');
    if (crumb) {
      const index = Number(crumb.dataset.investigateCrumb);
      if (Number.isInteger(index)) this._showInvestigateStep(index);
      return true;
    }
    const button = event.target?.closest?.('[data-investigate]');
    if (!button || button.dataset.investigateCrumb != null) return false;
    this._openInvestigate(
      button.dataset.investigateKind,
      button.dataset.investigate,
    );
    return true;
  }

  _showInvestigateStep(index) {
    const step = this._investigateTrail[index];
    if (!step) return;
    this._investigateIndex = index;
    this._cyberTab = 'investigate';
    if (this.panel) this.panel.dataset.cyberTab = 'investigate';
    const cached = this._investigateCache.get(
      `${step.kind}:${step.value.toLowerCase()}`,
    );
    this._investigatePending = !cached;
    this._investigateResult = cached || null;
    this._investigateError = '';
    this.render(this._lastState);
    if (!cached) this._loadInvestigate(step);
  }

  _openInvestigate(kind, value) {
    const text = String(value || '').trim();
    if (!text || !this._lastState?.enabled) return;
    const step = { kind: kind || 'auto', value: text };
    const base = (this._investigateTrail || []).slice(
      0,
      (this._investigateIndex ?? -1) + 1,
    );
    const last = base[base.length - 1];
    if (!last || last.value !== step.value) base.push(step);
    this._investigateTrail = base.slice(-12);
    this._investigateIndex = this._investigateTrail.length - 1;
    this._cyberTab = 'investigate';
    if (this.panel) this.panel.dataset.cyberTab = 'investigate';
    const cached = this._investigateCache.get(
      `${step.kind}:${step.value.toLowerCase()}`,
    );
    this._investigatePending = !cached;
    this._investigateResult = cached || null;
    this._investigateError = '';
    this.render(this._lastState);
    if (!cached) this._loadInvestigate(step);
  }

  _loadInvestigate(step) {
    const key = `${step.kind}:${step.value.toLowerCase()}`;
    void this.layer
      ?.getThreatIntelState?.()
      .onInvestigate?.(step.value)
      ?.then((result) => {
        if (
          this._investigateTrail[this._investigateIndex]?.value !== step.value
        )
          return;
        this._investigateCache.set(key, result);
        this._investigatePending = false;
        this._investigateResult = result;
        this._investigateError = '';
        this.render(this._lastState);
      })
      .catch((error) => {
        if (
          this._investigateTrail[this._investigateIndex]?.value !== step.value
        )
          return;
        this._investigatePending = false;
        this._investigateResult = null;
        this._investigateError =
          error?.message || 'That investigation did not finish.';
        this.render(this._lastState);
      });
  }

  _renderInvestigateSearch() {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    section.append(element(this.document, 'h3', '', 'Investigate'));
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        'Type an address, a name, a file hash, or a CVE. A bare number such as 2025-41688 is read as a CVE.',
      ),
    );
    const form = element(this.document, 'form', 'cyber-intel-search-form');
    form.dataset.investigateSearch = 'true';
    const input = element(this.document, 'input');
    input.type = 'search';
    input.name = 'investigate-query';
    input.maxLength = 200;
    input.placeholder = 'IP, domain, organisation, hash, or CVE'; // i18n-ignore
    input.setAttribute('aria-label', 'Investigate'); // i18n-ignore
    const submit = element(this.document, 'button', '', 'Investigate');
    submit.type = 'submit';
    form.append(input, submit);
    section.append(form);
    return section;
  }

  _renderInvestigateCard() {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    section.append(this._renderInvestigateSearch());
    const trail = this._investigateTrail || [];
    if (trail.length) {
      const crumbs = element(this.document, 'p', 'cyber-intel-provenance');
      if (this._investigateIndex > 0) {
        const back = element(this.document, 'button', '', 'Back');
        back.type = 'button';
        back.dataset.investigateBack = 'true';
        crumbs.append(back);
      }
      trail.forEach((step, index) => {
        const crumb = element(this.document, 'button', '', step.value);
        crumb.type = 'button';
        crumb.dataset.investigateCrumb = String(index);
        if (index === this._investigateIndex)
          crumb.setAttribute('aria-current', 'step');
        crumbs.append(crumb);
      });
      section.append(crumbs);
    }
    if (this._investigatePending)
      section.append(
        element(this.document, 'p', 'cyber-intel-empty', 'Looking that up…'),
      );
    if (this._investigateError)
      section.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          this._investigateError,
        ),
      );
    const result = this._investigateResult;
    if (result?.query) {
      section.append(
        element(
          this.document,
          'h3',
          '',
          `${{ ip: 'IP', domain: 'Domain', hash: 'File hash', cve: 'CVE', organisation: 'Organisation' }[result.kind] || 'Item'} · ${result.query}`,
        ),
      );
      const addCase = element(this.document, 'button', '', 'Add to case');
      addCase.type = 'button';
      addCase.dataset.addCase = 'investigate';
      section.append(addCase);
      if (result.location?.latitude != null) {
        const fly = element(this.document, 'button', '', 'Fly to on map');
        fly.type = 'button';
        fly.dataset.investigateFly = 'true';
        section.append(fly);
        if (result.location.note)
          section.append(
            element(
              this.document,
              'p',
              'cyber-intel-provenance',
              result.location.note,
            ),
          );
      }
      const grid = element(this.document, 'div', 'cyber-investigate-grid');
      for (const row of result.sections || []) {
        const block = element(this.document, 'article', 'cyber-kev-entry');
        block.append(element(this.document, 'h4', '', row.title || 'Source'));
        block.append(
          element(
            this.document,
            'p',
            '',
            row.unavailable || row.verdict || 'No note.',
          ),
        );
        if (row.href) {
          const link = element(
            this.document,
            'a',
            '',
            row.hrefLabel || 'Source',
          );
          link.href = row.href;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          block.append(link);
        }
        for (const pivot of row.pivots || []) {
          const chip = this._investigateChip(pivot.kind, pivot.value);
          if (chip) {
            chip.textContent = pivot.label || pivot.value;
            block.append(chip);
          }
        }
        grid.append(block);
      }
      section.append(grid);
    }
    return section;
  }

  _inTab(name, node) {
    const wrap = element(this.document, 'div', 'cyber-tab-panel');
    wrap.dataset.cyberTabPanel = name;
    wrap.dataset.cyberSection = name;
    wrap.append(node);
    return wrap;
  }

  _renderNews(state) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const stories = state?.stories || [];
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        'A pin is only the headquarters, city, or country the story names. A story that names no place stays in this list.',
      ),
    );
    if (!stories.length) {
      section.append(
        element(
          this.document,
          'p',
          '',
          state?.bulletinsError || 'No stories yet.',
        ),
      );
      return section;
    }
    for (const story of stories.slice(0, 12)) {
      const card = element(this.document, 'article', 'cyber-intel-detail-row');
      const title = element(this.document, 'p', '', story.title);
      card.append(title);
      const source = element(this.document, 'a', '', story.source);
      source.href = story.url;
      source.target = '_blank';
      source.rel = 'noopener noreferrer';
      card.append(source);
      const when = torontoTime(story.publishedAt);
      if (when) card.append(element(this.document, 'p', '', when));
      if (story.place)
        card.append(
          element(
            this.document,
            'p',
            '',
            `${story.place.level}: ${story.place.label}`,
          ),
        );
      else
        card.append(
          element(this.document, 'p', '', 'No place named. Not on the map.'),
        );
      const investigate = this._investigateChip('auto', story.title);
      if (investigate) card.append(investigate);
      const add = element(this.document, 'button', '', 'Add to case');
      add.type = 'button';
      add.dataset.storyCase = story.id;
      card.append(add);
      section.append(card);
    }
    return section;
  }

  _renderFeeds(state) {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    const feeds = state?.threatFeeds;
    if (!feeds) {
      section.append(element(this.document, 'p', '', 'No threat feeds yet.'));
      return section;
    }
    const labels = {
      feodo: 'Feodo Tracker',
      threatfox: 'ThreatFox',
      urlhaus: 'URLhaus',
      phishing: 'Phishing hosts',
      hijacks: 'Route hijacks',
      gps: 'GPS jamming',
      cccs: 'CCCS alerts',
    };
    for (const [id, feed] of Object.entries(feeds)) {
      const block = element(this.document, 'div', 'cyber-intel-detail-row');
      block.append(element(this.document, 'h3', '', labels[id] || id));
      if (feed.note) block.append(element(this.document, 'p', '', feed.note));
      for (const host of (feed.hosts || []).slice(0, 6)) {
        const line = [host.malware, host.ip || host.host].filter(Boolean).join(' · ');
        if (line) block.append(element(this.document, 'p', '', line));
      }
      for (const alert of (feed.alerts || []).slice(0, 4)) {
        const link = element(this.document, 'a', '', alert.title);
        link.href = alert.url;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        block.append(link);
      }
      section.append(block);
    }
    return section;
  }

  _appendSection(id, label, nodes) {
    const head = element(this.document, 'button', 'cyber-acc-head', label);
    head.type = 'button';
    head.dataset.cyberTab = id;
    const open = this._cyberTab === id;
    head.setAttribute('aria-expanded', String(open));
    const wrap = element(this.document, 'div', 'cyber-tab-panel');
    wrap.dataset.cyberTabPanel = id;
    wrap.dataset.cyberSection = id;
    for (const node of nodes || []) if (node) wrap.append(node);
    this.body.append(head, wrap);
    return wrap;
  }

  _about(text) {
    const details = element(this.document, 'details', 'cyber-about');
    details.append(element(this.document, 'summary', '', 'About this data'));
    details.append(element(this.document, 'p', 'cyber-intel-provenance', text));
    return details;
  }

  _renderOverview(state) {
    const section = element(
      this.document,
      'section',
      'cyber-intel-provider cyber-overview-grid',
    );
    section.append(element(this.document, 'h3', '', 'Overview'));
    const kev = state.kevSnapshot;
    const rows = [
      [
        'Vulnerabilities',
        kev?.count
          ? `${kev.count} known exploited${kev.fetchedAt ? ` · ${formatWhen(kev.fetchedAt)}` : ''}`
          : 'Open the Vulnerabilities tab',
      ],
    ];
    for (const provider of state.nonGeographicProviders || []) {
      const when = provider.fetchedAt ? formatWhen(provider.fetchedAt) : '';
      rows.push([
        provider.label,
        (provider.error ? plainError(provider.error) : '') ||
          when ||
          provider.status ||
          'Waiting for an update',
      ]);
    }
    if (!rows.some((row) => row[0] === 'IODA Internet Disruptions'))
      rows.push(['Outages', 'Open the Outages tab']);
    rows.push(
      ['Attacks', 'Sources and ports are in the Attacks tab'],
      ['Lookups', 'Shodan and OTX are in the Lookups tab'],
      ['Investigate', 'Open the Investigate tab to search'],
      ['Ransomware', 'Open those rows in the Cyber list'],
    );
    for (const [label, value] of rows) {
      const row = element(this.document, 'p', 'cyber-intel-detail-row');
      row.append(element(this.document, 'strong', '', `${label}: `));
      row.append(this.document.createTextNode(String(value)));
      section.append(row);
    }
    return section;
  }

  _renderLayerPointers() {
    const section = element(this.document, 'section', 'cyber-intel-provider');
    section.append(
      element(this.document, 'h3', '', 'Ransomware and infrastructure'),
    );
    section.append(
      element(
        this.document,
        'p',
        'cyber-intel-provenance',
        'Ransomware victims and critical infrastructure are the other rows in the Cyber list. Turn one on, then tap a dot for its card.',
      ),
    );
    return section;
  }

  render(state) {
    if (!this.panel || !this.body) return;
    const searchInputState = this._captureSearchInputState();
    const shodanResults = this.body.querySelector?.('[data-shodan-results]');
    const kevResults = this.body.querySelector?.('[data-kev-results]');
    const otxResults = this.body.querySelector?.('[data-otx-results]');
    if (shodanResults) this._shodanResultsOpen = shodanResults.open;
    if (kevResults) this._kevResultsOpen = kevResults.open;
    if (otxResults) this._otxResultsOpen = otxResults.open;
    this.threatSummaryContent?.replaceChildren();
    this._lastState = state;
    const isEnabled = state?.enabled === true;
    const becameEnabled = isEnabled && !this._wasEnabled;
    this._wasEnabled = isEnabled;
    this.panel.hidden = !isEnabled;
    this.panel.classList.toggle('cyber-panel-dormant', !isEnabled);
    this.panel.setAttribute('aria-hidden', String(!isEnabled));
    this.panel.inert = !isEnabled;
    if (this.legendPanel) {
      this.legendPanel.hidden = !isEnabled;
      this.legendPanel.inert = !isEnabled;
    }
    if (this.threatSummaryPanel) {
      this.threatSummaryPanel.hidden = !isEnabled;
      this.threatSummaryPanel.inert = !isEnabled;
    }
    this.legendContent?.replaceChildren();
    this.body.replaceChildren();
    this._matches = unseenMatches(this._cases, [
      ...feedsFromCyberState(state),
      ...(this._extraFeeds || []),
    ]);
    this.panel.dataset.cyberTab = this._cyberTab || 'none';
    this.panel.classList.toggle('cyber-panel-hidden', !this._panelOpen);
    if (!isEnabled) {
      if (this.devicePopup) this.devicePopup.hidden = true;
      return;
    }

    const isRadarSelection = Boolean(state.selectedRadar);
    const isRadarLocation = state.selectedRadar?.type === 'location';
    const isRadarFlow = state.selectedRadar?.type === 'flow';
    if (
      (state.selectedShodan || state.selectedIoda || isRadarSelection) &&
      this.devicePopup
    ) {
      this._openCve = '';
      this._cvePlace = null;
      this._cveCard?.remove();
      this._cveCard = null;
      const isIodaSelection = Boolean(state.selectedIoda);
      const mapSelection =
        state.selectedShodan || state.selectedIoda || state.selectedRadar;
      this.devicePopup.hidden = false;
      this.devicePopup.classList.toggle(
        'cyber-device-popup-ioda',
        isIodaSelection,
      );
      this.devicePopup.classList.toggle(
        'cyber-device-popup-radar',
        isRadarSelection,
      );
      this.devicePopup.classList.toggle(
        'cyber-device-popup-shodan-group',
        state.selectedShodan?.type === 'shodan-group',
      );
      this.devicePopup.setAttribute(
        'aria-label',
        isIodaSelection // i18n-ignore
          ? 'IODA outage details'
          : state.selectedShodan?.type === 'shodan-group'
            ? 'Shodan device group details'
            : isRadarLocation
              ? 'Radar location details'
              : isRadarFlow
                ? 'Radar flow details'
                : 'Shodan device details',
      );
      const addSelection = element(this.document, 'button', '', 'Add to case');
      addSelection.type = 'button';
      addSelection.dataset.addCase = 'selection';
      this.devicePopup.replaceChildren(
        addSelection,
        this._renderSelection(
          isIodaSelection
            ? { ...state.selectedIoda, type: 'ioda-country' }
            : isRadarSelection
              ? { ...state.selectedRadar }
              : state.selectedShodan?.type === 'shodan-group'
                ? state.selectedShodan
                : {
                    ...state.selectedShodan,
                    type: 'shodan-asset',
                    otxResults: state.otxResults,
                    otxPending: state.otxPending,
                  },
        ),
      );
      const point = mapSelection.popupPosition;
      const viewportWidth = globalThis.innerWidth || 1280;
      const viewportHeight = globalThis.innerHeight || 800;
      const narrow = viewportWidth < 760;
      const left = narrow
        ? 12
        : Math.min(
            Math.max(12, (point?.x ?? 80) + 14),
            Math.max(12, viewportWidth - 360),
          );
      const top = narrow
        ? 12
        : Math.min(
            Math.max(12, (point?.y ?? viewportHeight / 2) + 14),
            Math.max(12, viewportHeight - 300),
          );
      this.devicePopup.style.left = `${left}px`;
      this.devicePopup.style.top = `${top}px`;
    } else if (this.devicePopup) this.devicePopup.hidden = true;

    const toggle = element(
      this.document,
      'button',
      'cyber-panel-toggle',
      this._panelOpen ? 'Hide' : 'Cyber',
    );
    toggle.type = 'button';
    toggle.dataset.cyberPanelToggle = 'true';
    toggle.setAttribute('aria-expanded', String(this._panelOpen));
    toggle.setAttribute(
      'aria-label',
      this._panelOpen ? 'Hide cyber panel' : 'Show cyber panel', // i18n-ignore
    );
    if (this.chrome) this.chrome.replaceChildren(toggle);
    else this.body.append(toggle);
    const overviewNodes = [this._renderOverview(state)];
    const outageNodes = [];
    const lookupNodes = [
      this._renderShodanSearch(state),
      this._renderOtxLookup(state),
    ];
    this.legendContent?.append(this._renderLegend());

    if (!state.selectedShodan && !state.selectedIoda && !isRadarSelection) {
      this.legendContent?.append(
        element(
          this.document,
          'p',
          'cyber-intel-map-hint',
          'Select a Radar marker, flow arrow, Shodan device, or IODA marker on the globe to inspect its details.',
        ),
      );
    }
    for (const provider of state.nonGeographicProviders || []) {
      const rendered = this._renderProvider(provider);
      if (provider.id === 'dshield')
        this.threatSummaryContent?.append(rendered);
      else if (provider.id === 'ioda') outageNodes.push(rendered);
      else overviewNodes.push(rendered);
    }
    this._appendSection('overview', 'Overview', overviewNodes);
    this._appendSection('news', 'News', [this._renderNews(state)]);
    this._appendSection('feeds', 'Threat feeds', [this._renderFeeds(state)]);
    this._appendSection('vulnerabilities', 'Vulnerabilities', [
      this._renderKevCatalog(state),
    ]);
    this._appendSection('outages', 'Outages', outageNodes);
    const attacks = this._appendSection('attacks', 'Attacks', []);
    if (this.threatSummaryPanel) attacks.append(this.threatSummaryPanel);
    this._appendSection('lookups', 'Lookups', lookupNodes);
    this._appendSection('investigate', 'Investigate', [
      this._renderInvestigateCard(),
    ]);
    this._appendSection('layers', 'Ransomware', [this._renderLayerPointers()]);
    const key = this._appendSection('key', 'Key', []);
    if (this.legendPanel) key.append(this.legendPanel);
    this._appendSection(
      'cases',
      this._matches?.length ? `Cases ${this._matches.length}` : 'Cases',
      [this._renderCases()],
    );
    const hasThreatSummary = (state.nonGeographicProviders || []).some(
      (provider) => provider.id === 'dshield',
    );
    if (this.threatSummaryPanel) {
      this.threatSummaryPanel.hidden = !isEnabled || !hasThreatSummary;
      this.threatSummaryPanel.inert = !isEnabled || !hasThreatSummary;
    }
    if (state.enrichmentMessage)
      this.body.append(
        element(
          this.document,
          'p',
          'cyber-intel-empty',
          state.enrichmentMessage,
        ),
      );
    this._restoreSearchInputState(searchInputState);
    this._rememberPanel();
    if (becameEnabled && this.panel.classList.contains('collapsed'))
      this.panel
        .querySelector('[data-collapse-target="cyber-intel-panel"]')
        ?.click();
  }

  destroy() {
    if (this._onBodyClick)
      this.body?.removeEventListener('click', this._onBodyClick);
    if (this._onBodyClick)
      this.chrome?.removeEventListener('click', this._onBodyClick);
    if (this._onBodyClick)
      this.threatSummaryPanel?.removeEventListener('click', this._onBodyClick);
    if (this._onBodySubmit)
      this.body?.removeEventListener('submit', this._onBodySubmit);
    if (this._onPanelClick)
      this.panel?.removeEventListener('click', this._onPanelClick);
    if (this._onLegendClick)
      this.legendPanel?.removeEventListener('click', this._onLegendClick);
    if (this._onThreatSummaryClick)
      this.threatSummaryPanel?.removeEventListener(
        'click',
        this._onThreatSummaryClick,
      );
    if (this._onDevicePopupClick)
      this.devicePopup?.removeEventListener('click', this._onDevicePopupClick);
    this._onBodyClick = null;
    this._onBodySubmit = null;
    this._onPanelClick = null;
    this._onLegendClick = null;
    this._onThreatSummaryClick = null;
    this._onDevicePopupClick = null;
    this._cveCard?.remove();
    this._cveCard = null;
    this.document.removeEventListener?.(
      'gev-investigate',
      this._onInvestigateEvent,
    );
    this.document.removeEventListener?.('gev-cyber-feed', this._onCaseFeed);
    this.document.removeEventListener?.('gev-add-case', this._onAddCase);
    this.layer?.setThreatIntelListener?.(null);
    this.layer = null;
    this.body?.replaceChildren();
    this.threatSummaryContent?.replaceChildren();
    if (this.panel) {
      this.panel.hidden = true;
      this.panel.inert = true;
    }
    if (this.threatSummaryPanel) {
      this.threatSummaryPanel.hidden = true;
      this.threatSummaryPanel.inert = true;
    }
    this.devicePopup?.remove?.();
    this.devicePopup && (this.devicePopup.hidden = true);
    this._wasEnabled = false;
  }
}
