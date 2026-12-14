import { readResponseJsonCapped } from '../../sources/httpBody.js';
import { withAlerts } from './records.js';

/**
 * Same-origin OT sites for the current view, joined with ransomware claims
 * when that feed answers. A failed claim feed still returns the sites.
 */
export function createOtSource({
  fetchImpl = (...args) => globalThis.fetch(...args),
  timeoutMs = 25_000,
} = {}) {
  async function read(url, signal) {
    const controller = new AbortController();
    const abort = () => controller.abort(signal?.reason);
    signal?.addEventListener?.('abort', abort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      signal?.throwIfAborted?.();
      const response = await fetchImpl(url, {
        signal: controller.signal,
        cache: 'no-store',
        redirect: 'error',
      });
      if (!response?.ok) return null;
      return await readResponseJsonCapped(
        response,
        2 * 1024 * 1024,
        controller.signal,
      );
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', abort);
    }
  }

  return Object.freeze({
    async getSnapshot({ west, south, east, north, signal } = {}) {
      const params = new URLSearchParams({
        west: String(west ?? -180),
        south: String(south ?? -90),
        east: String(east ?? 180),
        north: String(north ?? 90),
      });
      const [sitesPayload, claimsPayload] = await Promise.all([
        read(`/api/ot-sites?${params}`, signal),
        read('/api/ransomware-victims', signal),
      ]);
      const raw = Array.isArray(sitesPayload?.sites) ? sitesPayload.sites : [];
      const claims = Array.isArray(claimsPayload?.claims)
        ? claimsPayload.claims
        : [];
      return {
        sites: withAlerts(raw, claims, sitesPayload?.advisories),
        counts:
          sitesPayload?.counts && typeof sitesPayload.counts === 'object'
            ? sitesPayload.counts
            : {},
        advisories: Array.isArray(sitesPayload?.advisories)
          ? sitesPayload.advisories
          : [],
        note: typeof sitesPayload?.note === 'string' ? sitesPayload.note : '',
      };
    },
  });
}
