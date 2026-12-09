// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The lifecycle fixtures this server cannot open refuse with the missing member named; they never open a fixture
// that would answer on another clock.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import type { VanaPsConfig } from "../src/vana-ps-adapter.ts";
import type { VanaClockProcess } from "../src/vana-ps-clock-process.ts";
import {
  ASSESSED_PRODUCT_COMMIT,
  openVanaOwnerLifecycle,
  vanaClockFixtures,
  vanaLifecycleDeployment,
} from "../src/vana-ps-lifecycle.ts";
import { stoppedWith } from "./stops.ts";

test("the lifecycle deployment declares its surfaces and refuses to open without a test clock", () => {
  const deployment = vanaLifecycleDeployment();
  assert.ok(deployment.operationSurfaces.length > 0);
  assert.ok(deployment.failureDomains.length > 0);
  assert.throws(() => deployment.open(0), stoppedWith("control:lifecycleDeployment.open.advanceTo"));
});

test("the owner lifecycle fixture names the owner history the server does not serve", () => {
  assert.throws(() => openVanaOwnerLifecycle(), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory"));
});

test("the lifecycle deployment declares the issuance paths the token endpoint does not offer", () => {
  const { capabilities } = vanaLifecycleDeployment(undefined, undefined);
  for (const path of ["device-code", "token-redelivery"] as const) {
    assert.equal(capabilities?.[path]?.supported, false);
    assert.ok(capabilities?.[path]?.source.trim());
  }
});

test("the store controls are supplied on every clock fixture, and each use after a restart carries the new boot credential", async () => {
  let boot = "boot-1";
  const restarts: string[] = [];
  const fake = {
    baseUrl: "http://127.0.0.1:1",
    get ownerBootstrapToken() { return boot; },
    clientId: "c",
    redirectUri: "https://example.invalid/cb",
    sourceId: "https://example.invalid/source",
    now: () => 0,
    advanceTo: async () => {},
    close: async () => {},
    restart: async (whileStopped?: (dir: string) => Promise<void>) => {
      boot = `boot-${restarts.length + 2}`;
      restarts.push(boot);
      await whileStopped?.("/synthetic");
    },
  };
  const seen: string[] = [];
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
    const fixture = await fixtures.openOwner();
    assert.equal(typeof fixture.captureMain, "function");
    assert.equal(typeof fixture.restoreMain, "function");
    assert.equal(typeof fixture.stageSingleUseCode, "function");
    // No VANA_TEST_HOOKS is needed.
    await fixture.stageSingleUseCode!().catch(() => undefined);
    await fixture.restartFromDurableHistory!();
    await fixture.stageSingleUseCode!().catch(() => undefined);
    assert.deepEqual(seen.filter((header) => header.startsWith("Bearer boot-")), ["Bearer boot-1", "Bearer boot-2"]);
  } finally {
    globalThis.fetch = realFetch;
    await fixtures.close();
  }
});

test("package absence is declared only for the launcher-reported assessed commit, and only in its stated scope", () => {
  const assessed = vanaLifecycleDeployment(undefined, ASSESSED_PRODUCT_COMMIT).capabilities?.packages;
  assert.equal(assessed?.supported, false);
  assert.match(assessed?.source ?? "", /authorization-code and refresh issuance paths only/);
  assert.match(assessed?.source ?? "", /Other package acquisition paths are not covered/);
  // No commit reported (a launcher that did not build exactly the requested ref), or another commit: no claim.
  assert.equal(vanaLifecycleDeployment(undefined, undefined).capabilities?.packages, undefined);
  assert.equal(vanaLifecycleDeployment(undefined, "0".repeat(40)).capabilities?.packages, undefined);
});

/** A throwaway server that answers the owner token and erasure routes, and a fake process pointing at it. */
async function withOwnerServer(run: (baseUrl: string) => Promise<void>) {
  const server = createServer((request, response) => {
    const headers = { "content-type": "application/json", "pdpp-version": "0.1" };
    if (request.url === "/pdpp/v1/owner/token") response.writeHead(200, headers).end(JSON.stringify({ access_token: "owner-secret" }));
    else if (request.url === "/pdpp/v1/owner/grants/erasure")
      response.writeHead(200, headers).end(JSON.stringify({
        result: { complete: true },
        erasure: { instruction_id: "inst-1", requested_at: "2026-07-01T01:00:00.000Z" },
      }));
    else response.writeHead(404, headers).end("{}");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  try {
    await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
}

test("the disposable fixture supplies a clean reopen and none of the controls that would show durable-before-acknowledgement", async () => {
  const config = JSON.parse(
    readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8"),
  ) as VanaPsConfig;
  await withOwnerServer(async (baseUrl) => {
    const process: VanaClockProcess = {
      baseUrl, ownerBootstrapToken: "boot", clientId: "client", redirectUri: "http://127.0.0.1/cb", sourceId: "src",
      now: () => 0, advanceTo: async () => {}, close: async () => {}, restart: async () => {},
      proxy: undefined as never, freezeReplica: async () => { throw new Error("not used"); }, serving: async () => "",
    };
    const clocks = vanaClockFixtures("/boot.mts", config, async () => process);
    const fixture = await clocks.open(Date.UTC(2026, 6, 1));
    try {
      // The reopen is clean continuity. The suite credits Core 1816 (7.23-3, 7.18-1) only from cases that need an
      // interruption or a failed write between recording and acknowledging; none of these may be supplied here, or
      // a clean reopen could be read as that ordering.
      assert.equal(typeof fixture.restartFromDurableHistory, "function");
      for (const control of [
        "crashAfterRetainingRevocation",
        "failNextTerminalEvidenceWrite",
        "failNextChildWrite",
        "observeChildWriteInterruption",
      ] as const) assert.equal(fixture[control], undefined, control);
      // The owner's acknowledgement is carried as a captured receipt, without the owner's credential.
      const erased = await fixture.ownerErase("grant-1", "now") as { evidence?: readonly object[]; acknowledged: boolean };
      assert.equal(erased.acknowledged, true);
      assert.equal(erased.evidence?.length, 1);
      assert.doesNotMatch(JSON.stringify(erased.evidence), /owner-secret/);
    } finally {
      await clocks.close();
    }
  });
});
