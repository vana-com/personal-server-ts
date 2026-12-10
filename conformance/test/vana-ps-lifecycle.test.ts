// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Missing fixture controls are named. The disposable product uses its real clock.

import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import type { ClockBootConfig } from "../src/vana-ps-clock-process.ts";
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

test("the lifecycle deployment declares only the restore paths the product's durability statement says it detects", () => {
  // docs/pdpp-durability-statement.md: a whole-storage-root restore is undetected; putting back pdpp-auth.db alone from an older
  // copy, losing the log suffix or losing the anchor is detected. The kit performs the database-only restore.
  assert.deepEqual(vanaLifecycleDeployment().detectedRestorePaths, ["history-loss", "database-only"]);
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

async function fakeLifetimeFixture(t: TestContext) {
  const now = 1_800_000_000_000;
  t.mock.method(Date, "now", () => now);
  let grantLifetimeSeconds: number | undefined;
  let expiresAt = now + 20_400;
  const boots: Array<ClockBootConfig | undefined> = [];
  const fake = {
    baseUrl: "http://127.0.0.1:1",
    ownerBootstrapToken: "inert",
    clientId: "c",
    redirectUri: "https://example.invalid/cb",
    sourceId: "https://example.invalid/source",
    now: Date.now,
    close: async () => {},
    restart: async (_whileStopped?: (dir: string) => Promise<void>, config?: ClockBootConfig) => {
      boots.push(config);
      grantLifetimeSeconds = config?.grantLifetimeSeconds;
    },
    get grantLifetimeSeconds() { return grantLifetimeSeconds; },
  };
  const issue = t.mock.method(VanaPsAdapter.prototype, "issueGrant", async () => ({
    accessToken: "disposable-access",
    grantId: "disposable-grant",
    tokenResponseBody: { authorization_details: [{ grant: { expires_at: new Date(expiresAt).toISOString() } }] },
  }));
  t.mock.method(VanaPsAdapter.prototype, "coLocatedIntrospect", async () => ({
    json: { active: true, exp: Math.floor(expiresAt / 1000) },
  }));
  const clocks = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async () => fake as never);
  t.after(() => clocks.close());
  return {
    fixture: await clocks.open(),
    now,
    boots,
    issueCount: () => issue.mock.callCount(),
    setAnswer: (value: number) => { expiresAt = value; },
  };
}

test("an expiry-client issue is observed at its own ending and never restarts the boot", async (t) => {
  const { fixture, now, boots, setAnswer } = await fakeLifetimeFixture(t);
  const grant = await fixture.issue({ client: "lifecycle_expiry", expiresAt: now + 20_000 });
  assert.equal(grant?.expiresAt, now + 20_400);
  assert.equal(grant?.tokenExpiresAt, now + 20_000);
  assert.deepEqual(boots, []);

  setAnswer(now + 365 * 24 * 60 * 60 * 1000);
  assert.equal((await fixture.issue({}))?.expiresAt, now + 365 * 24 * 60 * 60 * 1000);
  assert.deepEqual(boots, []);
});

test("an ending the server does not honour is a control gap and never restarts the boot", async (t) => {
  const { fixture, now, boots } = await fakeLifetimeFixture(t);
  await assert.rejects(
    fixture.issue({ expiresAt: now + 20_000 }),
    stoppedWith("control:lifecycleDeployment.issue.lifetimes"),
  );
  await assert.rejects(
    fixture.issue({ expiresAt: now + 20_000, refresh: false }),
    stoppedWith("control:lifecycleDeployment.issue.refresh"),
  );
  assert.deepEqual(boots, []);
});

test("a settled grant ending outside the configured window is not credited", async (t) => {
  const { fixture, now, setAnswer } = await fakeLifetimeFixture(t);
  setAnswer(now + 19_999);
  await assert.rejects(fixture.issue({ expiresAt: now + 20_000 }), stoppedWith("control:lifecycleDeployment.issue.lifetimes"));
  setAnswer(now + 21_001);
  await assert.rejects(fixture.issue({ expiresAt: now + 20_000 }), stoppedWith("control:lifecycleDeployment.issue.lifetimes"));
});

test("single-use observations keep the ordinary ending and a separate token deadline stays an exact-match gate", async (t) => {
  const { fixture, now, boots } = await fakeLifetimeFixture(t);
  const observed = await fixture.issue({ accessMode: "single_use", expiresAt: now + 180 * 24 * 60 * 60 * 1000 });
  assert.equal(observed?.expiresAt, now + 20_400);
  await assert.rejects(
    fixture.issue({ expiresAt: now + 20_400, tokenExpiresAt: now + 21_000 }),
    stoppedWith("control:lifecycleDeployment.issue.lifetimes"),
  );
  assert.deepEqual(boots, []);
});

test("a server that confirmed a short token lifetime declares it, waits past it, and refuses a token that disagrees", async (t) => {
  const expiresAt = Date.now() + 3_600_000;
  let expiresIn: unknown = 120;
  const fake = {
    baseUrl: "http://127.0.0.1:1", ownerBootstrapToken: "b", clientId: "c", redirectUri: "https://example.invalid/cb",
    sourceId: "s", now: Date.now, close: async () => {}, restart: async () => {}, accessTokenSeconds: 120,
  };
  t.mock.method(VanaPsAdapter.prototype, "issueGrant", async () => ({
    accessToken: "a", grantId: "g",
    tokenResponseBody: { expires_in: expiresIn, authorization_details: [{ grant: { expires_at: new Date(expiresAt).toISOString() } }] },
  }));
  t.mock.method(VanaPsAdapter.prototype, "coLocatedIntrospect", async () => ({ json: { active: true, exp: Math.floor((Date.now() + 120_000) / 1000) } }));
  let asked: unknown;
  const clocks = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async (_boot, _host, config) => { asked = config; return fake as never; });
  t.after(() => clocks.close());
  const fixture = await clocks.open();
  assert.deepEqual(asked, { accessTokenSeconds: 120 });
  assert.deepEqual(fixture.lifetimes, { accessTokenSeconds: 120 });
  assert.ok(await fixture.issue({}));
  expiresIn = 3600;
  await assert.rejects(fixture.issue({}), stoppedWith("fixture:disposable-lifecycle-token-lifetime"));
});

test("a server without the setting declares no token lifetime", async (t) => {
  const fake = {
    baseUrl: "http://127.0.0.1:1", ownerBootstrapToken: "b", clientId: "c", redirectUri: "https://example.invalid/cb",
    sourceId: "s", now: Date.now, close: async () => {}, restart: async () => {},
  };
  const clocks = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async () => fake as never);
  t.after(() => clocks.close());
  assert.equal((await clocks.open()).lifetimes, undefined);
});
