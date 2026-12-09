// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import type { VanaPsConfig } from "../src/vana-ps-adapter.ts";
import { launchVanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { vanaClockFixtures } from "../src/vana-ps-lifecycle.ts";
import { stoppedWith } from "./stops.ts";

const boot = process.env.PDPP_VANA_CLOCK_BOOT;
const manifest = process.env.PDPP_VANA_ROLE_MANIFEST;
const launched =
  boot && manifest && resolve(boot) === resolve(dirname(manifest), "pdpp-conformance-clock-boot.mts");

test("a launcher-built disposable Personal Server issues on real time and refuses clock changes", {
  skip: launched ? false : "requires the disposable boot from vana-target.sh",
  timeout: 45_000,
}, async () => {
  const config = JSON.parse(
    readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8"),
  ) as VanaPsConfig;
  const clocks = vanaClockFixtures(boot!, config);
  const started = Date.now();
  const fixture = await clocks.open();
  try {
    const grant = await fixture.issue({});
    assert.ok(grant);
    assert.ok(grant.tokenExpiresAt > started);
    assert.equal((await fixture.introspect?.(grant.accessToken) as { active: boolean }).active, true);
    await assert.rejects(
      fixture.advanceTo(grant.tokenExpiresAt + 1000),
      stoppedWith("control:lifecycleDeployment.open.advanceTo"),
    );
  } finally {
    await clocks.close();
  }
  await assert.rejects(fetch(fixture.metadataUrl, { signal: AbortSignal.timeout(1000) }));
});

test("a launcher-built disposable Personal Server keeps the revoked token inactive after restore", {
  skip: launched ? false : "requires the disposable boot from vana-target.sh",
  timeout: 120_000,
}, async () => {
  const config = JSON.parse(
    readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8"),
  ) as VanaPsConfig;
  const product = await launchVanaClockProcess(boot!);
  const clocks = vanaClockFixtures(boot!, config, async () => product);
  try {
    const fixture = await clocks.openOwner();
    const grant = await fixture.issue({});
    assert.ok(grant);
    const inspectActive = async () => {
      const from = product.proxy.exchanges().length;
      const answer = (await fixture.introspect!(grant.accessToken)) as { active?: boolean } | undefined;
      const exchange = product.proxy.exchanges().slice(from).find(
        (entry) => entry.method === "POST" && entry.path === "/pdpp/v1/introspect",
      );
      assert.equal(exchange?.status, 200);
      return answer?.active;
    };

    assert.equal(await inspectActive(), true);
    const snapshot = await fixture.captureMain!();
    assert.equal(await inspectActive(), true);
    assert.equal(await fixture.revokeToken!(grant.accessToken, "access_token", undefined), 200);
    assert.equal(await inspectActive(), false);
    await fixture.restoreMain!(snapshot);
    assert.equal(await inspectActive(), false);
  } finally {
    await clocks.close();
  }
});
