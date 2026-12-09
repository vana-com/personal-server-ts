// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-history members the authority cases use are read from the server's own answers, and the readbacks the
// server has no route for stop with the member named.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { pdppRequest } from "@pdpp/conformance-suite";
import { withOwnerHistory } from "../src/vana-ps-owner-history-reports.ts";
import { stoppedWith } from "./stops.ts";

async function withServer(run: (baseUrl: string, seen: string[]) => Promise<void>, approveStatus = 200) {
  const seen: string[] = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url?.split("?")[0]}`);
    let raw = "";
    req.on("data", (chunk) => { raw += chunk; });
    req.on("end", () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json", "pdpp-version": "0.1" });
        res.end(JSON.stringify(body));
      };
      const path = req.url?.split("?")[0] ?? "";
      if (path === "/pdpp/v1/authorize") return send(201, { session_id: "s1" });
      if (path === "/pdpp/v1/authorize/s1/review") return send(200, { review: { review_digest: "d" } });
      if (path === "/pdpp/v1/authorize/s1/approve")
        return approveStatus === 200 ? send(200, { redirect_uri: "https://x.invalid/cb?code=c1" }) : send(approveStatus, { error: "invalid_request" });
      if (path === "/pdpp/v1/token")
        return send(200, {
          access_token: "pdpp_at_Ab12Cd34",
          authorization_details: [{ grant: { grant_id: "g1", expires_at: "2026-08-01T00:00:00Z" } }],
        });
      if (path === "/pdpp/v1/introspect") return send(200, { active: true, exp: 1_800_000_000 });
      return send(404, {});
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  try {
    await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen);
  } finally {
    await new Promise((done) => server.close(done));
  }
}

const deps = (baseUrl: string, other?: string) => ({
  baseUrl,
  clientId: "c1",
  ...(other && { otherClientId: other }),
  redirectUri: "https://x.invalid/cb",
  stream: "s",
  detail: { type: "https://pdpp.dev/data-access" },
  pkce: { verifier: "v", challenge: "c" },
  ownerToken: async () => "owner",
  introspect: async (token: string) => pdppRequest(baseUrl, "/pdpp/v1/introspect", {
    method: "POST", token: "owner", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `token=${token}`,
  }),
  disableToken: async () => {},
  bindToken: () => {},
});

test("issue carries the token response as the suite captured it, and an unissued token has the issued shape", async () => {
  await withServer(async (baseUrl) => {
    const fixture = withOwnerHistory({ issue: async () => null } as never, deps(baseUrl, "c2"));
    const history = fixture.ownerHistory!;
    assert.deepEqual(history.clients, ["c1", "c2"]);
    await assert.rejects(() => history.unknownToken!(), stoppedWith("fixture:issued-token-shape"));
    const grant = await fixture.issue({});
    assert.ok(grant);
    assert.equal(grant.grantId, "g1");
    assert.equal(grant.issuanceCapture?.evidence.request.method, "POST");
    assert.equal((grant.issuanceCapture?.json as { access_token?: string }).access_token, grant.accessToken);
    const unknown = await history.unknownToken!();
    assert.notEqual(unknown, grant.accessToken);
    assert.match(unknown, /^pdpp_at_[A-Za-z0-9]{8}$/u);
    assert.equal(history.captures?.endpoints.issuance, `${baseUrl}/pdpp/v1/token`);
  });
});

test("the recovery exchange is the server's own token reply, captured", async () => {
  await withServer(async (baseUrl, seen) => {
    const fixture = withOwnerHistory({} as never, deps(baseUrl));
    const reply = await fixture.recoverWithCapture!("c1", ["g1"]);
    assert.equal(reply?.evidence.request.method, "POST");
    assert.equal(reply?.status, 200);
    assert.deepEqual(seen, [
      "POST /pdpp/v1/authorize", "GET /pdpp/v1/authorize/s1/review", "POST /pdpp/v1/authorize/s1/approve", "POST /pdpp/v1/token",
    ]);
  });
});

test("a readback the server has no route for stops with the member named, and no second client leaves clients absent", async () => {
  const history = withOwnerHistory({} as never, deps("http://127.0.0.1:1")).ownerHistory!;
  assert.equal(history.clients, undefined);
  assert.throws(() => history.instruction("g"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.instruction"));
  assert.throws(() => history.view("erasure"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.view.erasure"));
  assert.throws(() => history.securityEnd("g", "r"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.securityEnd"));
});

test("a refusal before the code exchange is never returned as the token route's recovery reply", async () => {
  await withServer(async (baseUrl, seen) => {
    const fixture = withOwnerHistory({} as never, deps(baseUrl));
    await assert.rejects(() => fixture.recoverWithCapture!("c1", ["g1"]), stoppedWith("fixture:disposable-lifecycle-approval"));
    await assert.rejects(() => fixture.issue({}), stoppedWith("fixture:disposable-lifecycle-approval"));
    assert.equal(seen.includes("POST /pdpp/v1/token"), false);
  }, 400);
});

test("a token from the ordinary issue counts as issued, and an unissued token never equals an issued one", async () => {
  const fixture = withOwnerHistory(
    { issue: async () => ({ accessToken: "pdpp_at_7" }) } as never,
    deps("http://127.0.0.1:1"),
  );
  // A confidential request goes to the ordinary issue; its one-character suffix has only ten unissued draws.
  await fixture.issue({ clientAuthentication: "confidential" });
  for (let draw = 0; draw < 20; draw += 1) {
    try {
      assert.notEqual(await fixture.ownerHistory!.unknownToken!(), "pdpp_at_7");
    } catch (error) {
      assert.ok(stoppedWith("fixture:issued-token-shape")(error));
    }
  }
});

test("the lifecycle deployment's own ending surfaces and read stay beside the authority members", async () => {
  const surface = { kind: "programmatic", endpoint: "http://e.invalid/end", submit: async () => { throw new Error("unused"); } };
  const read = async () => { throw new Error("prior read"); };
  const history = withOwnerHistory(
    { ownerHistory: { endingSurfaces: [surface], read, captures: { endpoints: { read: "http://e.invalid/r" } } } } as never,
    deps("http://127.0.0.1:1"),
  ).ownerHistory!;
  assert.deepEqual(history.endingSurfaces, [surface]);
  assert.equal(history.read, read);
  assert.equal(history.captures?.endpoints.introspection, "http://127.0.0.1:1/pdpp/v1/introspect");
});
