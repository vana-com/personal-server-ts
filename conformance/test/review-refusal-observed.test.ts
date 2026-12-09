// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { authorizationFamilyReview, MissingFamilyInput } from "@pdpp/conformance-suite";
import { vanaFamilies, vanaSelectionFixture, type VanaFamilyConfig } from "../src/vana-ps-families.ts";

const config: VanaFamilyConfig = {
  baseUrl: "https://personal-server.invalid",
  clientId: "fixture-client",
  ownerBootstrapToken: "synthetic-bootstrap",
  purposeCode: "https://example.invalid/purpose",
  redirectUri: "https://client.invalid/callback",
  sourceId: "https://example.invalid/source",
  stream: { name: "events", fields: ["title"] },
};

const account = { origin: "https://consent.invalid", sessionCookie: "synthetic-session" };
const sessionId = "pending-review";
const detail = [{ source: { id: config.sourceId }, streams: [{ name: "events", fields: ["title"] }] }];
const choice = { streams: [{ name: "events", fields: ["title"] }] };
const fieldRefusal = {
  error: "access_denied",
  error_description: "stream 'events' minimum: fields outside the field ceiling: another_field",
};

function fixture(review: () => Response, throughConsent = true) {
  const selected = throughConsent ? { ...config, account } : config;
  const location = throughConsent
    ? account.origin + "/api/pdpp-consent/" + sessionId + "/review"
    : config.baseUrl + "/pdpp/v1/authorize/" + sessionId + "/review";
  const calls: string[] = [];
  // No server, credential, socket, or live fetch; every answer is a local Response.
  const http: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    calls.push(method + " " + url);
    if (method === "POST" && url === config.baseUrl + "/pdpp/v1/owner/token") {
      return Response.json({ access_token: "synthetic-owner" });
    }
    if (method === "POST" && url === config.baseUrl + "/pdpp/v1/authorize") {
      return Response.json({ session_id: sessionId }, { status: 201 });
    }
    if (method === "GET" && url === location) return review();
    throw new Error("Unexpected synthetic request: " + method + " " + url);
  };

  const choose = async () => {
    const selection = await vanaSelectionFixture(selected, http, () => "fixture-instance")();
    assert.ok(selection);
    const submitted = await selection.submit(detail);
    assert.ok(submitted?.choose);
    return await submitted.choose(choice);
  };
  return { calls, choose, http, location, selected };
}

test("reports an actual declaration refusal through the selection hook without taking an owner action", async () => {
  for (const [throughConsent, status, body] of [
    [true, 400, fieldRefusal],
    [false, 403, { ...fieldRefusal, error_description: "stream 'events' time_range.since is not a valid ISO 8601 instant" }],
  ] as const) {
    const { calls, choose, location } = fixture(() => Response.json(body, { status }), throughConsent);
    const observed = await choose();
    assert.ok(observed && "refusal" in observed);
    assert.deepEqual(observed.refusal.outcome, {
      status,
      errorCode: "access_denied",
      body,
      request: {
        method: "GET",
        url: location,
        headerNames: throughConsent ? ["cookie", "x-pdpp-owner-token"] : ["authorization"],
      },
    });
    assert.deepEqual(calls, [
      "POST " + config.baseUrl + "/pdpp/v1/owner/token",
      "POST " + config.baseUrl + "/pdpp/v1/authorize",
      "POST " + config.baseUrl + "/pdpp/v1/owner/token",
      "GET " + location,
    ]);
  }
});

test("the suite's authorization review helper sees the same refusal, with no invented approval or review terms", async () => {
  const { calls, http, location, selected } = fixture(() => Response.json(fieldRefusal, {
    status: 400,
    headers: { "cache-control": "no-store" },
  }));
  const authorization = vanaFamilies(selected, http).authorization;
  assert.ok(authorization);
  const reviewed = await authorizationFamilyReview(
    authorization,
    new Response(null, { status: 302, headers: { location } })
  );
  assert.equal(reviewed.shown, null);
  assert.equal(reviewed.artifact, null);
  assert.equal(await reviewed.retained(), null);
  const response = await reviewed.finish("approve", reviewed.revision);
  assert.equal(response.status, 400);
  assert.equal(response.headers.get("location"), null);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.deepEqual(await response.json(), fieldRefusal);
  assert.deepEqual(await (await reviewed.finish("decline", reviewed.revision)).json(), fieldRefusal);
  assert.deepEqual(calls, ["POST " + config.baseUrl + "/pdpp/v1/owner/token", "GET " + location]);
});

test("authentication, lost sessions, operational failures and unknown bodies are not review refusals", async () => {
  const negatives: ReadonlyArray<readonly [number, unknown]> = [
    [401, { error: "unauthorized", error_description: "an active scoped owner token is required" }],
    [400, { error: "access_denied", error_description: "owner token is not scoped to the requested source" }],
    [403, { error: "access_denied", error_description: "owner token is not scoped to the requested instance" }],
    [400, { error: "access_denied", error_description: "authorization session is already decided" }],
    [404, { error: "session_not_found", error_description: "authorization session has expired" }],
    [429, fieldRefusal],
    [502, { error: "transport_unavailable", error_description: "personal server not configured" }],
    [400, { ...fieldRefusal, error: "unknown_error" }],
    [400, { error: "access_denied", error_description: "reason not recognized by this adapter" }],
    [400, { error: "access_denied" }],
    [400, "not a structured error"],
  ];
  for (const [status, body] of negatives) {
    const { choose } = fixture(() => Response.json(body, { status }));
    await assert.rejects(choose, (error) =>
      error instanceof MissingFamilyInput && error.message.includes("review answered " + status)
    );
  }

  const disconnected = new TypeError("synthetic transport lost");
  const { choose } = fixture(() => { throw disconnected; });
  await assert.rejects(choose, (error) => error === disconnected);
});

test("a successful owner review is still shown, and a choice-only response is not a refusal", async () => {
  const { choose } = fixture(() => Response.json({ review: {
    review_digest: "fixture-revision",
    data: { streams: [{ name: "events", fields: ["title"], instance_ids: ["fixture-instance"] }] },
  } }));
  const reviewed = await choose();
  assert.ok(reviewed && "review" in reviewed);
  assert.equal(typeof reviewed.review.approve, "function");

  const needsChoice = fixture(() => Response.json({ instance_choice_required: true }));
  assert.equal(await needsChoice.choose(), null);
});
