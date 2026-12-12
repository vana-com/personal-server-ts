// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Missing fixture controls are named. The disposable product uses its real clock.

import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import type { ClockBootConfig } from "../src/vana-ps-clock-process.ts";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CRASH_AND_RETRY_CASE,
  openVanaOwnerLifecycle,
  PARTIAL_MULTI_GRANT_CASE,
  pinnedPersonalServerDigest,
  vanaClockFixtures,
  vanaLifecycleDeployment,
} from "../src/vana-ps-lifecycle.ts";
import { capturedExchanges } from "@pdpp/conformance-suite";
import { stoppedWith } from "./stops.ts";

test("the lifecycle deployment declares its surfaces and refuses to open without a disposable boot", () => {
  const deployment = vanaLifecycleDeployment();
  assert.ok(deployment.operationSurfaces.length > 0);
  assert.ok(deployment.failureDomains.length > 0);
  assert.throws(() => deployment.open(0), stoppedWith("control:lifecycleDeployment.open"));
});

test("only the partial-action case, whose fault the operator makes from outside, says \"isolated control\" in its record", () => {
  const deployment = vanaLifecycleDeployment();
  const observationFor = deployment.observationFor;
  assert.ok(observationFor);
  const partial = observationFor(PARTIAL_MULTI_GRANT_CASE);
  assert.ok(partial.failureDomains.some((domain) => domain.includes("(isolated control)")), partial.failureDomains.join("; "));
  // The declared domains and surfaces stay in the record beside it.
  for (const domain of deployment.failureDomains) assert.ok(partial.failureDomains.includes(domain));
  assert.deepEqual(partial.operationSurfaces, deployment.operationSurfaces);
  const other = observationFor("AS-44/P1a-partial-package-delete-preserves-recorded-clocks");
  assert.deepEqual(other.failureDomains, deployment.failureDomains);
});

test("only the crash-and-retry case names the pinned Personal Server build, and only when a disposable boot answers it", () => {
  const dir = mkdtempSync(join(tmpdir(), "pins-"));
  try {
    const digest = "1c".repeat(32);
    const pins = join(dir, "subject-pins.json");
    writeFileSync(pins, JSON.stringify({ components: { personalServer: { sha256: digest } } }));
    assert.equal(pinnedPersonalServerDigest(pins), `sha256:${digest}`);
    writeFileSync(join(dir, "bad.json"), JSON.stringify({ components: { personalServer: { sha256: "not-a-digest" } } }));
    assert.equal(pinnedPersonalServerDigest(join(dir, "bad.json")), undefined);
    assert.equal(pinnedPersonalServerDigest(join(dir, "missing.json")), undefined);
    assert.equal(pinnedPersonalServerDigest(undefined), undefined);
    const open = (() => Promise.resolve(undefined)) as unknown as Parameters<typeof vanaLifecycleDeployment>[0];
    const booted = vanaLifecycleDeployment(open, `sha256:${digest}`).observationFor;
    assert.ok(booted);
    assert.equal(booted(CRASH_AND_RETRY_CASE).configurationDigest, `sha256:${digest}`);
    assert.equal(booted(PARTIAL_MULTI_GRANT_CASE).configurationDigest, undefined);
    // Without a disposable boot nothing answered, so no build is named.
    assert.equal(vanaLifecycleDeployment(undefined, `sha256:${digest}`).observationFor?.(CRASH_AND_RETRY_CASE).configurationDigest, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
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

async function fakeLifetimeFixture(t: TestContext, requested?: number) {
  const now = 1_800_000_000_000;
  t.mock.method(Date, "now", () => now);
  let grantLifetimeSeconds: number | undefined;
  let expiresAt = now + 20_400;
  let inspectedLifetime: number | undefined;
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
    json: {
      active: true,
      exp: Math.floor(expiresAt / 1000),
      ...(inspectedLifetime === undefined ? {} : { iat: Math.floor(expiresAt / 1000) - inspectedLifetime }),
    },
  }));
  const clocks = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, async () => fake as never);
  t.after(() => clocks.close());
  return {
    fixture: await clocks.open(undefined, requested === undefined ? undefined : { accessTokenSeconds: requested }),
    now,
    boots,
    issueCount: () => issue.mock.callCount(),
    setAnswer: (value: number) => { expiresAt = value; },
    setInspectedLifetime: (value: number) => { inspectedLifetime = value; },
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

test("a fixture opened with a short access-token lifetime starts its own server with it and waits that lifetime out", async () => {
  const launches: unknown[] = [];
  const fake = {
    baseUrl: "http://127.0.0.1:1", ownerBootstrapToken: "inert", clientId: "c", redirectUri: "https://example.invalid/cb",
    sourceId: "https://example.invalid/source", now: Date.now, close: async () => {}, restart: async () => {},
  };
  const fixtures = vanaClockFixtures("/synthetic/boot.mts", {
    baseUrl: "http://127.0.0.1:1", clientId: "c", redirectUri: "https://example.invalid/cb", sourceId: "s",
    streams: [{ name: "s", fields: [], primaryKey: [] }],
  } as never, (async (_boot: string, _host: unknown, config: unknown) => (launches.push(config), fake)) as never);
  try {
    const plain = await fixtures.openOwner();
    const short = await fixtures.openOwner({ lifetimes: { accessTokenSeconds: 120 } });
    // Each launch carries a fresh secret for its own confidential client, and only the short one asks for a lifetime.
    const [first, second] = launches as { confidentialClientSecret?: string; accessTokenSeconds?: number }[];
    assert.match(first?.confidentialClientSecret ?? "", /^[0-9a-f]{48}$/u);
    assert.match(second?.confidentialClientSecret ?? "", /^[0-9a-f]{48}$/u);
    assert.notEqual(first?.confidentialClientSecret, second?.confidentialClientSecret);
    assert.equal(first?.accessTokenSeconds, undefined);
    assert.equal(second?.accessTokenSeconds, 120);
    assert.equal(plain.lifetimes, undefined);
    // Requested, not yet observed: nothing is reported until an issued token confirms it.
    assert.deepEqual(short.lifetimes, {});
    // An hour ahead is past even the longer cap; a wait of the lifetime plus the minute the case keeps is inside it.
    await assert.rejects(short.advanceTo(Date.now() + 3_600_000), stoppedWith("control:lifecycleDeployment.open.advanceTo"));
    await assert.rejects(plain.advanceTo(Date.now() + 150_000), stoppedWith("control:lifecycleDeployment.open.advanceTo"));
  } finally {
    await fixtures.close();
  }
});

test("reports a boot TTL only after a matching observed issuance", async (t) => {
  const { fixture, setInspectedLifetime } = await fakeLifetimeFixture(t, 10);
  assert.equal(fixture.lifetimes?.accessTokenSeconds, undefined);
  setInspectedLifetime(20);
  assert.ok(await fixture.issue({}));
  assert.equal(fixture.lifetimes?.accessTokenSeconds, undefined);
  setInspectedLifetime(10);
  assert.ok(await fixture.issue({}));
  assert.equal(fixture.lifetimes?.accessTokenSeconds, 10);
  setInspectedLifetime(20);
  assert.ok(await fixture.issue({}));
  assert.equal(fixture.lifetimes?.accessTokenSeconds, undefined);
});

test("the records read the introspection probe makes is a recorded request a verdict can cite", async (t) => {
  const { fixture } = await fakeLifetimeFixture(t);
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response("{}", { status: 200, headers: { "content-type": "application/json", "PDPP-Version": "0.1" } })) as typeof fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  const read = await fixture.introspectionProbe?.read("token", "records");
  assert.equal(read?.request?.method, "GET");
  assert.equal(read?.request?.url, "http://127.0.0.1:1/v1/streams/s/records?limit=1");
  assert.equal(capturedExchanges(read).length, 1);
});
