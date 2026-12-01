import type { StampClock } from "../stream-sync/stamp-clock.js";

/**
 * Explicit authority for tests that do not model registry time. A wait advances
 * the fixture's registry tick; production uses createRegistryStampClock instead.
 */
export function testStampClock(registryNow: () => number): StampClock {
  let tick = 0;
  return {
    lastSample: () => Math.max(tick, Math.trunc(registryNow())),
    now: () => Math.max(tick, Math.trunc(registryNow())),
    refresh: (ms) => {
      tick = Math.max(tick, ms);
    },
    async waitUntil(after = -1) {
      tick = Math.max(tick, Math.trunc(registryNow()), after + 1);
      return tick;
    },
  };
}
