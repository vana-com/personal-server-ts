// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { OwnerLifecycleHistory, PdppResponse } from "@pdpp/conformance-suite";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import { unissuedToken, vanaOwnerHistory, vanaOwnerViewDeclarations } from "../src/vana-w5-hist.ts";
// Not part of the suite's public entry; the test reads the suite's own decoder so the declarations are checked by it.
import { decodeOwnerView } from "../node_modules/@pdpp/conformance-suite/src/harness/owner-view-decoder.ts";
import { stoppedWith } from "./stops.ts";

const base = {
  baseUrl: "https://ps.example",
  stream: "notes",
  clientId: "client",
  introspect: async () => null,
  ownerGet: async () => {
    throw new Error("no owner request in this test");
  },
  ownerPost: async () => {
    throw new Error("no owner request in this test");
  },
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
      erasure: "https://ps.example/pdpp/v1/grants",
      decommission: "https://ps.example/pdpp/v1/owner/decommission",
      // The client revoking its own credential, the owner's list of grants it left, and the affected set that offers the disposition.
      unrequestedEnd: "https://ps.example/pdpp/v1/token/revoke",
      unrequested: "https://ps.example/pdpp/v1/grants",
      // The operator's security ending, then the owner's list that shows it.
      securityEnd: "https://ps.example/pdpp/security-endings",
      security: "https://ps.example/pdpp/v1/grants",
      offer: "https://ps.example/pdpp/v1/owner/grants/affected",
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

  it("names the exact missing control for each readback the server cannot show in the suite's reading", async () => {
    const built = history(base);
    assert.throws(
      () => built.instruction("grant"),
      stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.instruction")
    );
    assert.throws(
      () => built.securityEnd("grant", "reason"),
      stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.securityEnd")
    );
  });

  it("starts a security ending through the operator route when the server holds the credential", async () => {
    const sent: { grantId: string; reason: string }[] = [];
    const reply = { status: 200 } as PdppResponse;
    const built = history({
      ...base,
      securityEnd: async (grantId, reason) => {
        sent.push({ grantId, reason });
        return reply;
      },
    });
    assert.equal(await built.securityEnd("grant", "key leaked"), reply);
    assert.deepEqual(sent, [{ grantId: "grant", reason: "key leaked" }]);
    assert.equal(built.captures.endpoints.securityEnd, "https://ps.example/pdpp/security-endings");
    assert.equal(built.captures.endpoints.security, "https://ps.example/pdpp/v1/grants");
  });

  it("shows the owner the security ending in the grants list and lets Account's screen be checked on that list", async () => {
    const listing = { status: 200 } as PdppResponse;
    const asked: string[] = [];
    const shown: PdppResponse[] = [];
    const built = history({
      ...base,
      ownerGet: async (path) => {
        asked.push(path);
        return listing;
      },
      securityShown: async (reply) => void shown.push(reply),
    });
    assert.equal(await built.view("security"), listing);
    assert.deepEqual(asked, ["/pdpp/v1/grants"]);
    assert.deepEqual(shown, [listing]);
    assert.equal(await history({ ...base, ownerGet: async () => listing }).view("security"), listing);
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

/** Bodies in the shapes of the server's own types: ErasureOwnerView, OwnerGrantLifecycleView, AffectedGrant, OwnerActionResult. */
describe("owner view declarations", () => {
  const declared = (path: string) => {
    const found = vanaOwnerViewDeclarations("https://ps.example").find(({ url }) => url === `https://ps.example${path}`);
    assert.ok(found, `a declaration for ${path}`);
    return found;
  };

  it("reads a grant that has no erasure and one with every erasure stage", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/grants"), {
      grants: [
        { grant_id: "g1", lifecycle: { read_state: "active", disposition: "not_applicable" } },
        {
          grant_id: "g2",
          lifecycle: {
            read_state: "revoked",
            erasure: {
              instruction_id: "i2",
              effective_at: "2026-12-10T00:00:00.000Z",
              latest_stage: "exception_reported",
              stop_use_by: "2026-12-11T00:00:00.000Z",
              deletion_due_by: "2027-01-10T00:00:00.000Z",
              stages: {
                requested_at: "2026-12-10T00:00:00.000Z",
                sent_at: "2026-12-10T00:30:00.000Z",
                receipt_reported: { reported_at: "2026-12-10T01:00:00.000Z", recorded_at: "2026-12-10T01:00:01.000Z" },
                completion_reported: { reported_at: "2026-12-10T02:00:00.000Z", recorded_at: "2026-12-10T02:00:01.000Z" },
                exceptions: [
                  { reported_at: "t", received_at: "t", retained_until: { kind: "date", value: "2027-02-01" } },
                ],
              },
            },
          },
        },
      ],
    });
    assert.deepEqual(decoded.missing, []);
    assert.deepEqual(decoded.json.grants, [
      { grantId: "g1", readState: "active" },
      {
        grantId: "g2",
        readState: "revoked",
        stage: "exception_reported",
        instructionId: "i2",
        acceptedAt: "2026-12-10T00:00:00.000Z",
        effectiveAt: "2026-12-10T00:00:00.000Z",
        firstReturnedAt: "2026-12-10T00:30:00.000Z",
        receipt: "2026-12-10T01:00:00.000Z",
        receiptRecordedAt: "2026-12-10T01:00:01.000Z",
        completionReportedAt: "2026-12-10T02:00:00.000Z",
        completionRecordedAt: "2026-12-10T02:00:01.000Z",
        deletionDate: "2027-01-10T00:00:00.000Z",
        processingStopsBy: "2026-12-11T00:00:00.000Z",
        exceptions: [{ reported_at: "t", received_at: "t", retained_until: { kind: "date", value: "2027-02-01" } }],
      },
    ]);
  });

  it("reads a security ending's reason code and the operator's text beside it", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/grants"), {
      grants: [
        {
          grant_id: "g1",
          lifecycle: { read_state: "revoked", ending: { reason: "security", detail: "the client's key leaked" } },
        },
        { grant_id: "g2", lifecycle: { read_state: "revoked", ending: { reason: "owner" } } },
      ],
    });
    assert.deepEqual(decoded.missing, []);
    assert.deepEqual(decoded.json.grants, [
      { grantId: "g1", readState: "revoked", reason: "security", reasonDetail: "the client's key leaked" },
      { grantId: "g2", readState: "revoked", reason: "owner" },
    ]);
  });

  it("reads each decommission grant's disposition stage and warning, with nothing preselected", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/owner/decommission"), {
      grants: [
        {
          grant_id: "g1",
          read_state: "active",
          stage: "offered",
          preselected: null,
          options: { keep: { surviving_use: "u", retention_limit: "l" }, delete: { statements: ["s"] } },
        },
        {
          grant_id: "g2",
          read_state: "revoked",
          stage: "sent",
          warning: "not received",
          preselected: null,
          options: { keep: { surviving_use: "u", retention_limit: "l" }, delete: { statements: ["s"] } },
        },
      ],
    });
    assert.deepEqual(decoded.missing, []);
    assert.deepEqual(decoded.json.grants, [
      { grantId: "g1", readState: "active", stage: "offered", choices: ["keep", "delete"], selected: null },
      {
        grantId: "g2",
        readState: "revoked",
        stage: "sent",
        choices: ["keep", "delete"],
        selected: null,
        deliveryWarning: "not received",
      },
    ]);
  });

  // The affected set's choices are the member names of `options`, and its keep and delete statements are members of the
  // same object. The suite's decoder (owner-view-decoder.ts uniqueBindings) reads names and member values as different
  // data, so this declaration decodes (P1-1). This test decodes the product's own reply shape (pdpp-auth.ts:2242).
  it("decodes the affected set: choices from the names of `options`, the statements from its members", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/owner/grants/affected"), {
      action: "disconnect_client",
      grants: [
        {
          grant_id: "g1",
          purpose_code: "p",
          read_state: "active",
          effect: "end",
          preselected: null,
          options: { keep: { surviving_use: "u", retention_limit: "l" }, delete: { statements: ["s"] } },
        },
      ],
    });
    assert.equal(decoded.invalidBinding, undefined);
    assert.deepEqual(decoded.missing, []);
    assert.deepEqual(decoded.json.grants, [
      {
        grantId: "g1",
        choices: ["keep", "delete"],
        selected: null,
        readState: "active",
        effect: "end-grant",
        delete: { statements: ["s"] },
        keep: { purpose: "p", ordinarySurvivingUse: "u", retention: "l" },
      },
    ]);
  });

  it("reads the ending's own result, which the server wraps in `result`", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/owner/grants/end"), {
      result: { complete: false, grants: [{ grant_id: "g1", state: "pending" }] },
    });
    assert.deepEqual(decoded.missing, []);
    assert.deepEqual(decoded.json, { complete: false, grants: [{ grantId: "g1", stage: "pending" }] });
  });

  it("reports a fact the server's answer does not carry, instead of guessing one", () => {
    const decoded = decodeOwnerView(declared("/pdpp/v1/owner/grants/end"), { complete: true, grants: [] });
    assert.ok(decoded.missing.length > 0);
  });
});

describe("owner ending surface", () => {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const surfaceHistory = () =>
    history({
      ...base,
      ownerGet: async (path) => {
        calls.push({ method: "GET", path });
        return { status: 200 } as PdppResponse;
      },
      ownerPost: async (path, body) => {
        calls.push({ method: "POST", path, body });
        return { status: 200 } as PdppResponse;
      },
    });

  it("reviews one grant, or a whole client, on the affected-set route", async () => {
    calls.length = 0;
    const [surface] = surfaceHistory().endingSurfaces;
    assert.ok(surface?.review);
    await surface.review({ grantId: "g1" });
    await surface.review({ clientId: "c1" });
    assert.deepEqual(calls, [
      { method: "GET", path: "/pdpp/v1/owner/grants/affected?action=revoke&grant_id=g1" },
      { method: "GET", path: "/pdpp/v1/owner/grants/affected?action=disconnect_client&client_id=c1" },
    ]);
    assert.equal(surface.endpoint, "https://ps.example/pdpp/v1/owner/grants/affected");
  });

  it("sends the exact per-grant choices the case supplies, with no default added", async () => {
    calls.length = 0;
    const [surface] = surfaceHistory().endingSurfaces;
    assert.ok(surface);
    await surface.submit({ grantId: "g1" }, { g1: "keep" });
    await surface.submit({ clientId: "c1" }, {});
    assert.deepEqual(calls, [
      { method: "POST", path: "/pdpp/v1/owner/grants/end", body: { action: "revoke", grant_ids: ["g1"], dispositions: { g1: "keep" } } },
      { method: "POST", path: "/pdpp/v1/owner/grants/end", body: { action: "disconnect_client", client_id: "c1", dispositions: {} } },
    ]);
  });

  it("shows the erasure display from the owner's grant list, and names the other displays it cannot show", async () => {
    calls.length = 0;
    const built = surfaceHistory();
    await built.view("erasure");
    assert.deepEqual(calls, [{ method: "GET", path: "/pdpp/v1/grants" }]);
    calls.length = 0;
    await built.view("decommission");
    assert.deepEqual(calls, [{ method: "GET", path: "/pdpp/v1/owner/decommission" }]);
    assert.equal(built.captures.endpoints.decommission, "https://ps.example/pdpp/v1/owner/decommission");
    assert.equal(built.captures.endpoints.erasure, "https://ps.example/pdpp/v1/grants");
  });

  it("starts a security ending through the operator route when the server holds the credential", async () => {
    const sent: { grantId: string; reason: string }[] = [];
    const reply = { status: 200 } as PdppResponse;
    const built = history({
      ...base,
      securityEnd: async (grantId, reason) => {
        sent.push({ grantId, reason });
        return reply;
      },
    });
    assert.equal(await built.securityEnd("grant", "key leaked"), reply);
    assert.deepEqual(sent, [{ grantId: "grant", reason: "key leaked" }]);
    assert.equal(built.captures.endpoints.securityEnd, "https://ps.example/pdpp/security-endings");
    assert.equal(built.captures.endpoints.security, "https://ps.example/pdpp/v1/grants");
  });

  it("shows the owner the security ending in the grants list and lets Account's screen be checked on that list", async () => {
    const listing = { status: 200 } as PdppResponse;
    const asked: string[] = [];
    const shown: PdppResponse[] = [];
    const built = history({
      ...base,
      ownerGet: async (path) => {
        asked.push(path);
        return listing;
      },
      securityShown: async (reply) => void shown.push(reply),
    });
    assert.equal(await built.view("security"), listing);
    assert.deepEqual(asked, ["/pdpp/v1/grants"]);
    assert.deepEqual(shown, [listing]);
    assert.equal(await history({ ...base, ownerGet: async () => listing }).view("security"), listing);
  });
});
