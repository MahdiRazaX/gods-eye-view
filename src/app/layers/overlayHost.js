import { remoteAssetUrl } from '../../preview/remoteAssets.js';
import {
  clearOverlaySource,
  getOverlayPaintRect,
  getWorldOverlayDiagnostics,
  hitTestWorldOverlay,
  setOverlayEntries,
  setOverlayMarkerObstacles,
  setOverlaySourceVisible,
} from '../../overlays/worldOverlay.js';
export const overlayHost = Object.freeze({
  clearSource: clearOverlaySource,
  getDiagnostics: getWorldOverlayDiagnostics,
  hitTest: hitTestWorldOverlay,
  paintRect: getOverlayPaintRect,
  setEntries: setOverlayEntries,
  setMarkerObstacles: setOverlayMarkerObstacles,
  setVisible: setOverlaySourceVisible,
});

/** The application's asset URL for a bundled path (the layers' default resolveAsset). */
export const appAssetUrl = (url) => {
  const path = String(url).replace(/^\//, '');
  return remoteAssetUrl(path) ?? `${import.meta.env?.BASE_URL || '/'}${path}`;
};

/** Open an outbound link in a new, unlinked tab. */
export const openExternal = (url) =>
  window.open(url, '_blank', 'noopener,noreferrer');
