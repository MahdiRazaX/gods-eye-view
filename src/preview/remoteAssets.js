/**
 * Big pictures and models the hosted preview leaves out of its upload.
 * A normal checkout still has the files, so nothing here changes local use.
 * The preview build, which does not contain them, loads the same files from
 * the public repository. Attribution stays with the sources named in the app.
 */

export const PREVIEW_ASSET_COMMIT = '69301ef060c8b15b3c2eabfae87a903f620da203';

export const PREVIEW_ASSET_ORIGIN = `https://cdn.jsdelivr.net/gh/MahdiRazaX/gods-eye-view@${PREVIEW_ASSET_COMMIT}/public/`;

const EXACT = new Set([
  'sprites/aircraft-views.webp',
  'sprites/transit-views.webp',
  'sprites/vessel-views.webp',
  'sprites/satellite-views.webp',
  'models/iss.glb',
  'models/tiangong.glb',
]);

/** True when this build was made without the omitted files on disk. */
export function previewRemoteEnabled() {
  try {
    // Vite replaces this member. Node tests have no env object, so this throws.
    return import.meta.env.VITE_PREVIEW_REMOTE_ASSETS === '1';
  } catch {
    return false;
  }
}

/**
 * The public-repo URL for an omitted asset, or null when this build has the
 * file locally (or the path is not one the preview leaves out).
 * @param {string} path Site path such as `sprites/aircraft-views.webp`.
 * @param {boolean} [remote] Test override. Defaults to this build's flag.
 * @returns {string|null}
 */
export function remoteAssetUrl(path, remote = previewRemoteEnabled()) {
  if (!remote) return null;
  const clean = String(path || '').replace(/^\//, '');
  const split = clean.indexOf('?');
  const file = split === -1 ? clean : clean.slice(0, split);
  const query = split === -1 ? '' : clean.slice(split);
  const eventImage =
    file.startsWith('events/bhote-koshi-2026/') &&
    /\.(webp|png|jpe?g)$/i.test(file);
  if (!EXACT.has(file) && !eventImage) return null;
  return `${PREVIEW_ASSET_ORIGIN}${file}${query}`;
}
