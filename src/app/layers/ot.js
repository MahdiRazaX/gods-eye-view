import { createOtLayer } from '../../layers/ot/index.js';

/** Wire the OT / Critical Infrastructure layer into the application catalog. */
export function createApplicationOt(options) {
  return createOtLayer(options);
}
