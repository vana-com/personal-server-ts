// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The minimum-approval case asks for the same minimum twice and reads the server's own record of each approval. That read is the
// server's owner route and needs no owner session of the run's own opening, so Account entry offers it too, on a disposable server.

import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { registerDisposable, unregisterDisposable } from "../src/vana-ps-operator-log.ts";
import { MINIMUM_COLLECTION_CASE } from "../src/vana-ps-minimum-selection.ts";
import { vanaSelectionFixture, type VanaFamilyConfig } from "../src/vana-ps-families.ts";

const BASE = "http://127.0.0.1:7788";

describe("the minimum-approval fixture in Account entry", () => {
  afterEach(() => unregisterDisposable(BASE));

  it("offers the approval-link read on the disposable server it was launched for", async () => {
    registerDisposable(BASE, {
      caseId: MINIMUM_COLLECTION_CASE,
      minimumCollection: true,
      stateDir: "/nonexistent-state-dir",
      restart: async () => undefined,
    } as unknown as Parameters<typeof registerDisposable>[1]);
    const config = {
      baseUrl: BASE,
      sourceId: "fixture",
      clientId: "app",
      redirectUri: "http://127.0.0.1/cb",
      account: { origin: "http://127.0.0.1:3000" },
    } as unknown as VanaFamilyConfig;
    const fixture = await vanaSelectionFixture(config, async () => new Response("{}"), () => "instance-1")();
    assert.equal(typeof fixture?.approvalLink, "function");
  });

  it("offers nothing on a server that was not launched for this case", async () => {
    const config = { baseUrl: BASE, sourceId: "fixture", clientId: "app", redirectUri: "http://127.0.0.1/cb", account: { origin: "http://127.0.0.1:3000" } } as unknown as VanaFamilyConfig;
    const fixture = await vanaSelectionFixture(config, async () => new Response("{}"), () => "instance-1")();
    assert.equal(fixture?.approvalLink, undefined);
  });
});
