// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import type { VanaPsConfig } from "../src/vana-ps-adapter.ts";
import { vanaClockFixtures } from "../src/vana-ps-lifecycle.ts";

const boot = process.env.PDPP_VANA_CLOCK_BOOT;
const manifest = process.env.PDPP_VANA_ROLE_MANIFEST;
const launched =
  boot && manifest && resolve(boot) === resolve(dirname(manifest), "pdpp-conformance-clock-boot.mts");

test("a launcher-built disposable Personal Server enforces token expiry on its own clock", {
  skip: launched ? false : "requires the clock boot from vana-target.sh on a clock-capable Personal Server",
  timeout: 45_000,
}, async () => {
  const config = JSON.parse(
    readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8"),
  ) as VanaPsConfig;
  const clocks = vanaClockFixtures(boot!, config);
  const time = Date.UTC(2026, 6, 1);
  const fixture = await clocks.open(time);
  try {
    const grant = await fixture.issue({});
    assert.ok(grant);
    assert.equal(grant.tokenExpiresAt, time + 60 * 60 * 1000);
    assert.equal((await fixture.introspect?.(grant.accessToken) as { active: boolean }).active, true);
    await fixture.advanceTo(grant.tokenExpiresAt + 1000);
    assert.deepEqual(await fixture.introspect?.(grant.accessToken), { active: false });
  } finally {
    await clocks.close();
  }
  await assert.rejects(fetch(fixture.metadataUrl, { signal: AbortSignal.timeout(1000) }));
});
