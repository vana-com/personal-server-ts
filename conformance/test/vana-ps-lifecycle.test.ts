// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Missing fixture controls are named. The disposable product uses its real clock.

import assert from "node:assert/strict";
import { test } from "node:test";
import { openVanaOwnerLifecycle, vanaClockFixtures, vanaLifecycleDeployment } from "../src/vana-ps-lifecycle.ts";
import { stoppedWith } from "./stops.ts";

test("the lifecycle deployment declares its surfaces and refuses to open without a disposable boot", () => {
  const deployment = vanaLifecycleDeployment();
  assert.ok(deployment.operationSurfaces.length > 0);
  assert.ok(deployment.failureDomains.length > 0);
  assert.throws(() => deployment.open(0), stoppedWith("control:lifecycleDeployment.open"));
});

test("the owner lifecycle fixture names the owner history the server does not serve", () => {
  assert.throws(() => openVanaOwnerLifecycle(), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory"));
});

test("the lifecycle deployment declares the issuance paths the token endpoint does not offer", () => {
  const { capabilities } = vanaLifecycleDeployment();
  for (const path of ["device-code", "token-redelivery"] as const) {
    assert.equal(capabilities?.[path]?.supported, false);
    assert.ok(capabilities?.[path]?.source.trim());
  }
});

test("the disposable fixture refuses clock changes and uses the new boot credential after restart", async () => {
  let boot = "boot-1";
  const restarts: string[] = [];
  const fake = {
    baseUrl: "http://127.0.0.1:1",
    get ownerBootstrapToken() { return boot; },
    clientId: "c",
    redirectUri: "https://example.invalid/cb",
    sourceId: "https://example.invalid/source",
    now: Date.now,
    close: async () => {},
    restart: async (whileStopped?: (dir: string) => Promise<void>) => {
      boot = `boot-${restarts.length + 2}`;
      restarts.push(boot);
      await whileStopped?.("/synthetic");
    },
  };
  const seen: string[] = [];
  const previous = process.env.VANA_TEST_HOOKS;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    seen.push(String((init?.headers as Record<string, string>).authorization));
    return new Response("{}", { status: 500 });
  }) as typeof fetch;
  const fixtures = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async () => fake as never);
  try {
    delete process.env.VANA_TEST_HOOKS;
    const fixture = await fixtures.openOwner();
    await assert.rejects(fixture.advanceTo(0), stoppedWith("control:lifecycleDeployment.open.advanceTo"));
    assert.equal(typeof fixture.captureMain, "function");
    assert.equal(typeof fixture.restoreMain, "function");
    assert.equal(typeof fixture.stageSingleUseCode, "function");
    // VANA_TEST_HOOKS is unset for both boots; this fake checks only which credential is sent.
    await fixture.stageSingleUseCode!().catch(() => undefined);
    await fixture.restartFromDurableHistory!();
    await fixture.stageSingleUseCode!().catch(() => undefined);
    assert.deepEqual(seen.filter((header) => header.startsWith("Bearer boot-")), ["Bearer boot-1", "Bearer boot-2"]);
  } finally {
    if (previous === undefined) delete process.env.VANA_TEST_HOOKS;
    else process.env.VANA_TEST_HOOKS = previous;
    globalThis.fetch = realFetch;
    await fixtures.close();
  }
});
