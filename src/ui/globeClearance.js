import { findCamera } from '../render/rendererOf.js';

/** Desktop widths where the Earth disc must sit clear of the side panels. */
export const GLOBE_CLEAR_WIDTHS = Object.freeze([1280, 1440, 1920]);

const MIN_DESKTOP = 1100;

/**
 * The rectangle the globe is allowed to occupy. Below laptop width the
 * panels may cover the view as a sheet, so the lane is the whole screen.
 * @param {{width: number, height: number}} viewport
 * @param {{left: number, top: number, right: number, bottom: number, width: number, height: number}[]} boxes
 */
export function clearanceLane(viewport, boxes) {
  const width = viewport.width;
  const height = viewport.height;
  if (!(width >= MIN_DESKTOP) || !(height > 0)) {
    return { left: 0, top: 0, right: width, bottom: height, inset: false };
  }
  let left = 0;
  let right = width;
  for (const box of boxes) {
    if (!box || box.width < 64 || box.height < 80) continue;
    if (box.bottom < 48 || box.top > height - 48) continue;
    const mid = (box.left + box.right) / 2;
    if (mid < width / 2) left = Math.max(left, box.right);
    else right = Math.min(right, box.left);
  }
  left += 10;
  right -= 10;
  if (right - left < 80) {
    return { left: 0, top: 0, right: width, bottom: height, inset: false };
  }
  return {
    left,
    top: 0,
    right,
    bottom: height,
    inset: left > 0 || right < width,
  };
}

/** A disc centred in the lane, small enough to stay inside it. */
export function fittedDisc(lane) {
  const laneWidth = lane.right - lane.left;
  const laneHeight = lane.bottom - lane.top;
  const radius = Math.min(laneWidth, laneHeight) * 0.46;
  return {
    cx: lane.left + laneWidth / 2,
    cy: lane.top + laneHeight / 2,
    r: radius,
  };
}

function overlaps(disc, box) {
  const nearestX = Math.max(box.left, Math.min(disc.cx, box.right));
  const nearestY = Math.max(box.top, Math.min(disc.cy, box.bottom));
  const dx = disc.cx - nearestX;
  const dy = disc.cy - nearestY;
  return dx * dx + dy * dy < disc.r * disc.r;
}

/** True when the fitted disc misses every panel rectangle. */
export function discClearsPanels(lane, boxes) {
  const disc = fittedDisc(lane);
  return boxes.every((box) => !box || !overlaps(disc, box));
}

const OBSTACLES = [
  '#data-panel',
  '#cyber-intel-panel',
  '#global-context-panel',
];

function measuredBox(element) {
  if (!element || element.classList?.contains('cyber-panel-hidden'))
    return null;
  const style = element.ownerDocument?.defaultView?.getComputedStyle?.(element);
  if (
    style &&
    (style.display === 'none' ||
      style.visibility === 'hidden' ||
      Number(style.opacity) === 0)
  )
    return null;
  const box = element.getBoundingClientRect();
  // A folded rail is short. A tall panel still blocks the Earth even if a
  // host class says collapsed. The hidden attribute is not enough on its
  // own: an id rule can keep display:flex while the attribute is set.
  if (box.width < 64 || box.height < 120) return null;
  return {
    left: box.left,
    top: box.top,
    right: box.right,
    bottom: box.bottom,
    width: box.width,
    height: box.height,
  };
}

const EARTH_RADIUS = 6_378_137;
let fittedHeight = 0;

function fitWholeGlobe(viewer, laneWidth, laneHeight) {
  const camera = findCamera(viewer);
  const pose = camera?.pose?.();
  const fovy = pose?.fovy;
  const height = pose?.height;
  // Close to the ground the Earth fills the view; the inset canvas is enough.
  if (!(fovy > 0) || !(height > 8_000_000 - EARTH_RADIUS)) return;
  const distance = height + EARTH_RADIUS;
  const aspect =
    pose.aspectRatio > 0
      ? pose.aspectRatio
      : laneWidth / Math.max(1, laneHeight);
  const limit =
    Math.min(fovy / 2, Math.atan(Math.tan(fovy / 2) * aspect)) * 0.9;
  const next = Math.max(
    8_000_000 - EARTH_RADIUS,
    EARTH_RADIUS / Math.sin(limit) - EARTH_RADIUS,
  );
  if (!(next > 0) || Math.abs(next - height) / height < 0.08) return;
  if (Math.abs(next - fittedHeight) / Math.max(next, 1) < 0.02) return;
  fittedHeight = next;
  camera.flyTo(
    { lon: pose.lon, lat: pose.lat, height: next },
    {
      durationS: 0.45,
      orientation: {
        heading: pose.heading,
        pitch: pose.pitch,
        roll: pose.roll,
      },
    },
  );
}

/**
 * Keep the Earth drawn only in the gap between the side panels on a laptop
 * or desktop. A phone keeps the full view; the cyber sheet can be closed.
 */
export function startGlobeClearance(doc = globalThis.document) {
  const root = doc?.getElementById?.('cesiumContainer');
  if (!root) return () => {};
  const view = doc.defaultView;
  let queued = false;
  let stopped = false;
  const apply = () => {
    const viewport = {
      width: doc.documentElement?.clientWidth || view?.innerWidth || 0,
      height: doc.documentElement?.clientHeight || view?.innerHeight || 0,
    };
    const boxes = OBSTACLES.map((selector) =>
      measuredBox(doc.querySelector(selector)),
    ).filter(Boolean);
    const lane = clearanceLane(viewport, boxes);
    root.style.left = `${lane.left}px`;
    root.style.top = `${lane.top}px`;
    root.style.width = `${Math.max(0, lane.right - lane.left)}px`;
    root.style.height = `${Math.max(0, lane.bottom - lane.top)}px`;
    root.style.right = 'auto';
    root.style.bottom = 'auto';
    const viewer = view?.__godsEyeView?.viewer;
    viewer?.resize?.();
    fitWholeGlobe(viewer, lane.right - lane.left, lane.bottom - lane.top);
  };
  // Coalesce. Cancelling a pending frame lets a busy page (clocks, layer
  // updates) starve the inset forever, so the Earth stays under the panels.
  const schedule = () => {
    if (queued) return;
    queued = true;
    const run = () => {
      queued = false;
      if (!stopped) apply();
    };
    if (view?.requestAnimationFrame) view.requestAnimationFrame(run);
    else run();
  };
  const observer = new view.ResizeObserver(schedule);
  const watch = (element) => {
    if (element && !element.dataset.globeClearance) {
      element.dataset.globeClearance = '1';
      observer.observe(element);
    }
  };
  const scan = () => {
    for (const selector of OBSTACLES) watch(doc.querySelector(selector));
    schedule();
  };
  const mutations = new view.MutationObserver((records) => {
    if (
      records.every(
        (record) => record.target === root || root.contains?.(record.target),
      )
    )
      return;
    scan();
  });
  mutations.observe(doc.body, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['class', 'hidden'],
  });
  view.addEventListener('resize', schedule);
  scan();
  view.setTimeout(scan, 400);
  view.setTimeout(scan, 1200);
  return () => {
    stopped = true;
    observer.disconnect();
    mutations.disconnect();
    view.removeEventListener('resize', schedule);
    root.style.left = '';
    root.style.top = '';
    root.style.width = '';
    root.style.height = '';
  };
}
