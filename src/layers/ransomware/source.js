import { readResponseJsonCapped } from '../../sources/httpBody.js';
import { parseRansomVictims } from './records.js';

/**
 * Same-origin snapshot of recent ransomware victim claims.
 * The proxy has already removed leak text, onion addresses and contact details.
 */
export function createRansomwareVictimsSource({
  fetchImpl = (...args) => globalThis.fetch(...args),
} = {}) {
  return {
    async getSnapshot({ signal } = {}) {
      signal?.throwIfAborted();
      const response = await fetchImpl('/api/ransomware-victims', { signal });
      if (!response.ok)
        throw new Error(
          `Ransomware victims unavailable (HTTP ${response.status})`,
        );
      const payload = await readResponseJsonCapped(
        response,
        4 * 1024 * 1024,
        signal,
      );
      signal?.throwIfAborted();
      const parsed = parseRansomVictims(payload);
      if (!parsed) throw new Error('Malformed ransomware victims snapshot');
      return {
        claims: parsed.claims,
        unplaced: parsed.unplaced,
        fetchedAt: Number.isFinite(payload?.fetchedAt)
          ? payload.fetchedAt
          : null,
        stale: payload?.stale === true,
        unavailable: payload?.unavailable === true,
        partial: payload?.partial === true,
      };
    },
  };
}
