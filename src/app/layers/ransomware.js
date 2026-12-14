import { createRansomwareVictimsLayer } from '../../layers/ransomware/index.js';
import * as picking from '../../data/pickRegistry.js';
import { isPointerFree } from '../../data/inputOwnership.js';

/** Wire the ransomware victim-claims layer into the application catalog. */
export function createApplicationRansomwareVictims(options) {
  return createRansomwareVictimsLayer({
    picking,
    pointer: { isPointerFree },
    ...options,
  });
}
