// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { MINIMUM_COLLECTION_CASE, vanaSelectionRequests } from "../src/vana-ps-minimum-selection.ts";

const baseUrl = "https://disposable.fixture.invalid";
const grantId = "fixture/approval?opaque";
const fixtureProof = ["fictional", "owner", "proof"].join("-");
const requestDigest = "a".repeat(64);
const reviewDigest = "b".repeat(64);
const since = "2026-01-01T00:00:00.000Z", until = "2026-01-02T00:00:00.000Z";
const valid = {
  grant_id: grantId, requestDigest, reviewDigest,
  approvedMinimum: [{ stream: "fixture_events", requiredFields: ["id"], window: { type: "date-time", since, until } }],
  display_values: [{ raw: "omitted fixture text" }],
  evidence: { raw: "omitted fixture evidence" },
};

test("one active disposable fixture repeats a byte-identical request without predictable PKCE", () => {
  let active = true;
  const requests = vanaSelectionRequests(() => active);
  const repeatKey = "6.15-18/minimum-comparison";
  const input = {
    clientId: "fixture-client",
    redirectUri: `${baseUrl}/fixture-callback`,
    details: [{ stream: "fixture_events", field: "fictional-minimum" }],
    clientDisplay: { name: "Fixture client" },
  };
  const first = requests(input, repeatKey);
  const second = requests(input, repeatKey);
  assert.equal(JSON.stringify(first.body), JSON.stringify(second.body));
  assert.notEqual(requests(input).body.code_challenge, requests(input).body.code_challenge);
  assert.notEqual(vanaSelectionRequests(() => true)(input, repeatKey).body.code_challenge, first.body.code_challenge);
  const publiclyDerived = createHash("sha256").update(repeatKey).digest("base64url");
  assert.notEqual(first.body.code_challenge, createHash("sha256").update(publiclyDerived).digest("base64url"));
  assert.throws(() => requests({ ...input, clientId: "other-fixture-client" }, repeatKey), /different fixture request/u);
  for (let key = 0; key < 7; key++) requests(input, `fixture-${key}`);
  assert.throws(() => requests(input, "one-too-many"), /repeat keys are full/u);
  assert.equal(JSON.stringify(requests(input, repeatKey).body), JSON.stringify(first.body));
  active = false;
  assert.throws(() => requests(input, repeatKey), /active disposable/u);
  assert.equal(requests(input).body.state, first.body.state);
});

test("the minimum-collection case selects only the disposable declaration, without opening a process", async () => {
  const { DISPOSABLE_OBSERVATION_CASES, vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  assert.ok(DISPOSABLE_OBSERVATION_CASES.has(MINIMUM_COLLECTION_CASE));
  const fixtureOption = "operatorToken";
  const target = vanaDisposableTarget({
    bootPath: "never-booted.mts", configPath: "never-read.json", env: {},
    [fixtureOption]: fixtureProof,
    create: () => assert.fail("must not create an adapter"),
    launch: async () => assert.fail("must not launch a server"),
  });
  assert.equal(target.matches(MINIMUM_COLLECTION_CASE), true);
  assert.equal(target.matches("unrelated-fixture-case"), false);
});
