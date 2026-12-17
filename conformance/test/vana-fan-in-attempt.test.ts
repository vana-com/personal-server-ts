// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The fan-in selection attempt: two fresh connections, one authorize naming both, the server's answer to the review,
// and the owner's grant list before and after. Nothing is approved. Null when the server does not refuse.

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaSeedFixtures } from "../src/vana-ps-seed-fixtures.ts";

const config = {
  baseUrl: "http://ps.invalid",
  clientId: "client",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "https://pdpp.dev/purpose/test",
  redirectUri: "https://app.invalid/cb",
};

function server(options: { review: (call: number) => { status: number; body: unknown }; grantsAfter?: string[] }) {
  const seen: string[] = [];
  let grantReads = 0;
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    seen.push(`${method} ${new URL(url).pathname}`);
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/pdpp/v1/owner/token")) {
      return json(200, { access_token: "owner-token" });
    }
    if (method === "PUT" && url.includes("/pdpp/connections/")) {
      return json(200, {});
    }
    if (url.endsWith("/pdpp/v1/authorize")) {
      return json(201, { session_id: "s1" });
    }
    if (url.endsWith("/review")) {
      const answer = options.review(0);
      return json(answer.status, answer.body);
    }
    if (url.endsWith("/pdpp/v1/grants")) {
      grantReads += 1;
      return json(200, { grants: (grantReads === 1 ? ["g1"] : (options.grantsAfter ?? ["g1"])).map((grant_id) => ({ grant_id })) });
    }
    return json(404, {});
  }) as typeof fetch;
  return { http, seen };
}

test("a refused review gives the refusal and an unchanged owner grant list", async () => {
  const { http, seen } = server({ review: () => ({ status: 400, body: { error: "unsupported_instance_fan_in" } }) });
  const attempt = await vanaSeedFixtures(config, http).fanInSelectionAttempt();
  assert.ok(attempt);
  assert.equal(attempt.refusal.response.status, 400);
  assert.equal(attempt.instanceIds.length, 2);
  assert.deepEqual(attempt.grantsBefore.grantIds, ["g1"]);
  assert.deepEqual(attempt.grantsAfter.grantIds, ["g1"]);
  assert.equal(seen.filter((entry) => entry.endsWith("/approve")).length, 0, "nothing is approved");
});

test("a grant that appears after the refusal is reported in the after list, never hidden", async () => {
  const { http } = server({
    review: () => ({ status: 400, body: { error: "unsupported_instance_fan_in" } }),
    grantsAfter: ["g1", "g2"],
  });
  const attempt = await vanaSeedFixtures(config, http).fanInSelectionAttempt();
  assert.deepEqual(attempt?.grantsAfter.grantIds, ["g1", "g2"]);
});

test("a review the server serves is not a refusal: no attempt", async () => {
  const { http } = server({ review: () => ({ status: 200, body: { review: { review_digest: "d" } } }) });
  assert.equal(await vanaSeedFixtures(config, http).fanInSelectionAttempt(), null);
});
