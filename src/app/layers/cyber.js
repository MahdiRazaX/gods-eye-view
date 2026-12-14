import { createCyberLayer } from '../../layers/cyber/index.js';

/** Wire the Cyber Activity layer into the application catalog. */
export function createApplicationCyber(options) {
  return createCyberLayer(options);
}
