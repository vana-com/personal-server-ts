// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { absenceProbeReport } from "@pdpp/conformance-suite";
import {
  arrangeProbes,
  runAbsenceProbes,
  VANA_ABSENCE_PROBES,
  type ProbeArrangement,
} from "../src/vana-absence-probes.ts";

const BASE = "https://ps.invalid";
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

/** A server that answers as the Personal Server's routes do, with each feature switchable on. */
function server(offer: { evidence?: boolean; freshness?: boolean; redirect?: boolean } = {}): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.pathname === "/.well-known/oauth-protected-resource") {
      return json({
        resource: BASE,
        authorization_servers: [`${BASE}/pdpp/v1`],
        ...(offer.freshness ? { pdpp_freshness_granularity_seconds: 3600 } : {}),
      });
    }
    if (url.pathname === "/v1/streams/media/records") {
      const record = { id: "r1", ...(offer.evidence ? { evidence: [] } : {}) };
      return json({ object: "list", data: [record], ...(offer.freshness ? { freshness: [] } : {}) });
    }
    if (url.pathname === "/v1/streams/media/records/r1") {
      return json({ id: "r1", ...(offer.evidence ? { evidence: [{}] } : {}) });
    }
    if (url.pathname === "/v1/blobs/b1") {
      assert.equal(init?.redirect, "manual");
      return offer.redirect
        ? new Response(null, { status: 302, headers: { location: "https://store.invalid/x?sig=1" } })
        : new Response("bytes", { status: 200, headers: { "content-type": "image/jpeg" } });
    }
    return json({ error: { code: "not_found" } }, 404);
  }) as typeof fetch;
}

const arranged: ProbeArrangement = {
  client: { id: "r1", instance: "i1", stream: "media", token: "client-secret" },
  blob: { blobId: "b1", fetchUrl: `${BASE}/v1/blobs/b1?instance_id=i1`, token: "blob-secret" },
  tokenResponse: {
    body: { access_token: "opaque-token-value", token_type: "Bearer", expires_in: 3600 },
    headers: {},
    method: "POST",
    status: 200,
    url: `${BASE}/pdpp/v1/token`,
  },
};

const states = async (http: typeof fetch, over: ProbeArrangement = arranged) => {
  const rows = await runAbsenceProbes({ baseUrl: BASE, http }, over);
  const report = absenceProbeReport({ records: [] }, rows);
  return new Map(report.findings.map((finding) => [finding.label ?? finding.items.join("+"), finding.state]));
};

test("every request row has a control and an absence check, and every item is stated once per row", () => {
  for (const spec of VANA_ABSENCE_PROBES) {
    assert.ok(spec.items.length > 0 && spec.productRef.includes(":") && spec.coreLine > 0);
    if (spec.kind === "request") {
      assert.ok(spec.checks.some(({ role }) => role === "control"), spec.label);
      assert.ok(spec.checks.some(({ role }) => role === "absence"), spec.label);
    } else {
      assert.ok(spec.reason.length > 20);
    }
  }
});

test("the probes pass against a server that offers none of the features", async () => {
  const result = await states(server());
  assert.ok(result.size > 0);
  for (const [label, state] of result) {
    assert.ok(state === "passed" || state === "not-observable", `${label}: ${state}`);
  }
  assert.equal([...result.values()].filter((state) => state === "passed").length, 8);
});

test("a server that offers a feature fails exactly the probes for that feature", async () => {
  const evidence = await states(server({ evidence: true }));
  assert.deepEqual(
    [...evidence].filter(([, state]) => state === "failed").map(([label]) => label).sort(),
    ["a client record list carries no evidence member", "a client record read carries no evidence member"]
  );
  const freshness = await states(server({ freshness: true }));
  assert.deepEqual(
    [...freshness].filter(([, state]) => state === "failed").map(([label]) => label).sort(),
    ["a client record list carries no freshness array", "protected resource metadata publishes no freshness granularity"]
  );
  const redirect = await states(server({ redirect: true }));
  assert.deepEqual(
    [...redirect].filter(([, state]) => state === "failed").map(([label]) => label),
    []
  );
  // A redirect is answered 302, so the control (a 200 blob response) fails: unobserved, never passed.
  assert.equal(redirect.get("a blob read is answered with the bytes, not a redirect"), "unobserved");
});

test("a token that never expires, or is a JWT, fails its probe", async () => {
  const body = { access_token: "aaa.bbb.ccc", token_type: "Bearer" };
  const result = await states(server(), { ...arranged, tokenResponse: { ...arranged.tokenResponse!, body } });
  assert.equal(result.get("a client access token is issued with a finite lifetime"), "failed");
  assert.equal(result.get("a client access token is opaque, not a self-contained JWT"), "failed");
});

test("a missing arrangement leaves its probes unsent, which confirms nothing", async () => {
  const result = await states(server(), {});
  assert.equal(result.get("a blob read is answered with the bytes, not a redirect"), "unobserved");
  assert.equal(result.get("a client record list carries no evidence member"), "unobserved");
  assert.equal(result.get("protected resource metadata publishes no freshness granularity"), "passed");
});

test("a refused answer is not a reading", async () => {
  const refuse = (async () => json({ error: { code: "unauthorized" } }, 401)) as unknown as typeof fetch;
  const result = await states(refuse, { client: arranged.client ?? null, blob: arranged.blob ?? null });
  assert.ok(![...result.values()].includes("passed"));
  assert.ok(![...result.values()].includes("failed"));
});

test("arrangement failures are null, not thrown", async () => {
  const none = await arrangeProbes({
    baseUrl: BASE,
    blobFixture: async () => {
      throw new Error("no blob");
    },
    issueGrant: async () => {
      throw new Error("no grant");
    },
    seed: { singleInstanceClientReadFixture: async () => null },
  });
  assert.equal(none.client, null);
  assert.equal(none.blob, null);
  assert.equal(none.tokenResponse, null);
});
