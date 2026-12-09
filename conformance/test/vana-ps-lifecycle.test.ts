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
import { openVanaOwnerLifecycle, vanaClockFixtures, vanaLifecycleDeployment } from "../src/vana-ps-lifecycle.ts";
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
  const { capabilities } = vanaLifecycleDeployment();
  for (const path of ["device-code", "token-redelivery"] as const) {
    assert.equal(capabilities?.[path]?.supported, false);
    assert.ok(capabilities?.[path]?.source.trim());
  }
});

test("the kit declares no multi-grant package absence, whatever commit the environment names", () => {
  const before = process.env.PDPP_VANA_PRODUCT_COMMIT;
  try {
    for (const value of [undefined, "fe4271e1a44edadb50b884a32acab82abb21f056", "0".repeat(40)]) {
      if (value === undefined) delete process.env.PDPP_VANA_PRODUCT_COMMIT;
      else process.env.PDPP_VANA_PRODUCT_COMMIT = value;
      assert.equal(vanaLifecycleDeployment().capabilities?.packages, undefined, String(value));
    }
  } finally {
    if (before === undefined) delete process.env.PDPP_VANA_PRODUCT_COMMIT;
    else process.env.PDPP_VANA_PRODUCT_COMMIT = before;
  }
});

/** A throwaway server that answers the owner token and erasure routes, and a fake process pointing at it. */
async function withOwnerServer(run: (baseUrl: string, served: string[]) => Promise<void>) {
  const served: string[] = [];
  const server = createServer((request, response) => {
    served.push(`${request.method} ${request.url}`);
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
    await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, served);
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
}

test("the disposable fixture supplies a clean reopen and none of the controls that would show durable-before-acknowledgement", async () => {
  const config = JSON.parse(
    readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8"),
  ) as VanaPsConfig;
  await withOwnerServer(async (baseUrl, served) => {
    const process: VanaClockProcess = {
      baseUrl, ownerBootstrapToken: "boot", clientId: "client", redirectUri: "http://127.0.0.1/cb", sourceId: "src",
      now: () => 0, advanceTo: async () => {}, close: async () => {}, restart: async () => {},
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
        "holdLifecycleRequest",
        "observeChildWriteInterruption",
        "captureMain",
        "restoreMain",
      ] as const) assert.equal(fixture[control], undefined, control);
      // The owner's acknowledgement is carried as a captured receipt, without the owner's credential.
      const erased = await fixture.ownerErase("grant-1", "now") as { evidence?: readonly object[]; acknowledged: boolean };
      assert.equal(erased.acknowledged, true);
      assert.equal(erased.evidence?.length, 1);
      assert.doesNotMatch(JSON.stringify(erased.evidence), /owner-secret/);
      // The attached evidence is the captured exchange of the owner's erasure request (not a later read), redacted:
      // the reply's identifiers appear as shapes, and the owner credential is in neither side.
      const [exchange] = (erased.evidence ?? []) as readonly { request: { method: string; url: string; headers: Record<string, string> }; response: { status: number; body?: unknown } }[];
      assert.equal(exchange?.request.method, "POST");
      // The suite's capture redacts the path to shape only; the erasure request is the one the throwaway server saw last.
      assert.match(exchange?.request.url ?? "", /^<target-origin>\//);
      assert.doesNotMatch(exchange?.request.url ?? "", /owner|erasure|grant/);
      assert.equal(served.at(-1), "POST /pdpp/v1/owner/grants/erasure");
      assert.equal(exchange?.response.status, 200);
      assert.doesNotMatch(JSON.stringify(exchange), /inst-1|2026-07-01T01/);
      assert.equal(exchange?.request.headers.authorization, "<redacted>");
    } finally {
      await clocks.close();
    }
  });
});
