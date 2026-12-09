// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import type { ClockBootConfig } from "../src/vana-ps-clock-process.ts";
import { grantLifetimeBoot, REAL_GRANT_LIFETIME_LIMIT_SECONDS } from "../src/vana-ps-lifetime-boot.ts";

function fakeClockProcess() {
  let grantLifetimeSeconds: number | undefined;
  const configs: Array<ClockBootConfig | undefined> = [];
  return {
    configs,
    get grantLifetimeSeconds() { return grantLifetimeSeconds; },
    async restart(_whileStopped?: (stateDir: string) => Promise<void>, config?: ClockBootConfig) {
      configs.push(config);
      grantLifetimeSeconds = config?.grantLifetimeSeconds;
    },
  };
}

test("grant lifetime rounds up, refuses times out of range and boots per valid request", async (t) => {
  const now = 1_800_000_000_000;
  t.mock.method(Date, "now", () => now);
  const process = fakeClockProcess();
  const boot = grantLifetimeBoot(process);

  for (const end of [now, now - 1, now + REAL_GRANT_LIFETIME_LIMIT_SECONDS * 1000 + 1, NaN]) {
    assert.equal(await boot.ensureEndsAt(end), false);
  }
  assert.deepEqual(process.configs, []);
  assert.equal(await boot.ensureEndsAt(now + 19_001), true);
  assert.equal(await boot.ensureEndsAt(now + 19_001), true);
  assert.equal(await boot.ensureEndsAt(now + REAL_GRANT_LIFETIME_LIMIT_SECONDS * 1000), true);
  assert.deepEqual(process.configs, [
    { grantLifetimeSeconds: 20 },
    { grantLifetimeSeconds: 20 },
    { grantLifetimeSeconds: 600 },
  ]);
});

test("default lifetime starts another boot only while a variant is loaded", async (t) => {
  const now = 1_800_000_000_000;
  t.mock.method(Date, "now", () => now);
  const process = fakeClockProcess();
  const boot = grantLifetimeBoot(process);

  await boot.ensureDefault();
  assert.equal(await boot.ensureEndsAt(now + 1000), true);
  await boot.ensureDefault();
  await boot.ensureDefault();
  assert.deepEqual(process.configs, [{ grantLifetimeSeconds: 1 }, undefined]);

  // Other durable fixture operations can already have restored the default boot.
  assert.equal(await boot.ensureEndsAt(now + 1000), true);
  await process.restart();
  await boot.ensureDefault();
  assert.deepEqual(process.configs, [{ grantLifetimeSeconds: 1 }, undefined, { grantLifetimeSeconds: 1 }, undefined]);
});
