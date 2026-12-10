// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { OwnerLifecycleHistory, PdppResponse } from "@pdpp/conformance-suite";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import { unissuedToken, vanaOwnerHistory } from "../src/vana-w5-hist.ts";
import { stoppedWith } from "./stops.ts";

const base = {
  baseUrl: "https://ps.example",
  stream: "notes",
  clientId: "client",
  introspect: async () => null,
};

/** The history the server supplies on every launch, with the members it always carries made non-optional. */
function history(config: Parameters<typeof vanaOwnerHistory>[0]) {
  return vanaOwnerHistory(config) as OwnerLifecycleHistory &
    Required<Pick<OwnerLifecycleHistory, "captures" | "introspect" | "unknownToken" | "instruction" | "securityEnd">>;
}

describe("vanaOwnerHistory", () => {
  it("names the token, introspection and read routes the suite must match", () => {
    const built = history(base);
    assert.deepEqual(built.captures.endpoints, {
      read: "https://ps.example/v1/streams/notes/records",
      issuance: "https://ps.example/pdpp/v1/token",
      introspection: "https://ps.example/pdpp/v1/introspect",
    });
  });

  it("lists two clients only when the launcher registered a different second one", () => {
    assert.equal(history(base).clients, undefined);
    assert.equal(history({ ...base, otherClientId: "client" }).clients, undefined);
    assert.deepEqual(history({ ...base, otherClientId: "other" }).clients, ["client", "other"]);
  });

  it("offers the owner's token-disable route only when the fixture has one", async () => {
    assert.equal(history(base).disableLifecycle, undefined);
    const disabled: string[] = [];
    const disable = history({ ...base, disableToken: async (token) => void disabled.push(token) }).disableLifecycle;
    assert.ok(disable);
    await disable("pdpp_at_x");
    assert.deepEqual(disabled, ["pdpp_at_x"]);
  });

  it("returns the recorded introspection exchange, and stops when the owner token is missing", async () => {
    const reply = { status: 200 } as PdppResponse;
    assert.equal(await history({ ...base, introspect: async () => reply }).introspect("t"), reply);
    await assert.rejects(history(base).introspect("t"), stoppedWith("fixture:disposable-lifecycle-owner"));
  });

  it("makes a fresh token in the server's own syntax each time", async () => {
    const built = history(base);
    const first = await built.unknownToken();
    const second = await built.unknownToken();
    assert.match(first, /^pdpp_at_[0-9a-f]{64}$/);
    assert.match(unissuedToken(), /^pdpp_at_[0-9a-f]{64}$/);
    assert.notEqual(first, second);
  });

  it("names the exact missing control for each readback the server cannot show in the suite's reading", () => {
    const built = history(base);
    assert.throws(
      () => built.instruction("grant"),
      stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.instruction")
    );
    assert.throws(
      () => built.securityEnd("grant", "reason"),
      stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.securityEnd")
    );
    assert.throws(
      () => built.view("disconnect" as never),
      stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.view.disconnect")
    );
  });
});

function adapter(captureTokenExchanges: boolean) {
  return new VanaPsAdapter({
    baseUrl: "https://ps.example",
    capabilities: {
      blobs: false,
      incrementalSync: false,
      ownerTokens: false,
      refreshTokens: true,
      selfExport: false,
      separatedDeployment: false,
      singleUseGrants: false,
      views: false,
    },
    captureTokenExchanges,
    clientId: "client",
    ownerBootstrapToken: "owner-bootstrap",
    redirectUri: "https://client.example/callback",
    roles: ["authorization-server"],
    sourceId: "https://source.example",
    streams: [],
    targetId: "test-vana",
    targetVersion: "1",
  });
}

async function redeem(captureTokenExchanges: boolean, t: { mock: { method: typeof import("node:test").mock.method } }) {
  const target = adapter(captureTokenExchanges);
  t.mock.method(
    globalThis,
    "fetch",
    () =>
      new Response(JSON.stringify({ access_token: "access", token_type: "Bearer" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
  );
  const token = await (
    target as unknown as { exchangeCode: (redirectUri: string) => Promise<string | null> }
  ).exchangeCode("https://client.example/callback?code=code");
  return { target, token };
}

describe("token exchange capture", () => {
  it("keeps the real token response by access token when capture is on", async (t) => {
    const { target, token } = await redeem(true, t);
    assert.equal(token, "access");
    const exchange = target.tokenExchangeOf("access");
    assert.ok(exchange);
    assert.equal(exchange.status, 200);
    assert.equal((exchange.json as { access_token?: string }).access_token, "access");
    assert.equal(exchange.evidence.request.method, "POST");
    assert.equal(target.tokenExchangeOf("another"), undefined);
  });

  it("keeps nothing when capture is off, so the main server's exchanges stay as they were", async (t) => {
    const { target, token } = await redeem(false, t);
    assert.equal(token, "access");
    assert.equal(target.tokenExchangeOf("access"), undefined);
  });
});
