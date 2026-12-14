// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { captureSessionComparison } from "../src/vana-ps-session-comparison.ts";

const CLIENT_SCOPE = "1".repeat(64);
const OWNER_SCOPE = "2".repeat(64);
type Actor = "client-grant" | "owner-session";

function pair(scopeFingerprint: string, visibleRows: number) {
  const leg = { scopeFingerprint, visibleRows, equalitySignalled: true, orderingSignalled: false };
  return { unchanged: leg, hiddenChange: { ...leg }, hiddenChangeOutsideScope: true, sameVisibleProjection: true };
}

function fixture(actor: Actor) {
  const scope = actor === "client-grant" ? CLIENT_SCOPE : OWNER_SCOPE;
  return {
    actor, provenance: "independent-authorized-capture",
    effectiveScopeFingerprint: scope, populated: pair(scope, 2), empty: pair(scope, 0),
  };
}

function compare(...sessionComparisonReceipts: readonly unknown[]) {
  return captureSessionComparison({ sessionComparisonReceipts });
}

test("projects both independently attributed categorical receipts, including exact zero rows", () => {
  const client = fixture("client-grant");
  const owner = fixture("owner-session");
  const projected = compare(owner, { actor: "another-review-domain" }, client);
  assert.deepEqual(projected, { "client-grant": client, "owner-session": owner });
  assert.notEqual(projected?.["client-grant"].empty.unchanged, client.empty.unchanged);
  assert.notEqual(projected?.["owner-session"].populated.hiddenChange, owner.populated.hiddenChange);
});

test("preserves differing equality and ordering observations for the suite, not a verdict", () => {
  const client = fixture("client-grant");
  const owner = fixture("owner-session");
  client.populated.hiddenChange.equalitySignalled = false;
  owner.empty.hiddenChange.orderingSignalled = true;
  assert.deepEqual(compare(client, owner), { "client-grant": client, "owner-session": owner });
});

test("requires the same pin and exact cardinalities on all legs, including empty after the comparison", () => {
  const owner = fixture("owner-session");
  for (const edit of [
    { populated: pair(OWNER_SCOPE, 2) },
    { empty: { ...pair(CLIENT_SCOPE, 0), hiddenChange: pair(CLIENT_SCOPE, 1).hiddenChange } },
    { populated: { ...pair(CLIENT_SCOPE, 2), hiddenChange: pair(CLIENT_SCOPE, 3).hiddenChange } },
    { populated: pair(CLIENT_SCOPE, 0) },
    { empty: pair(CLIENT_SCOPE, -1) },
    { populated: pair(CLIENT_SCOPE, 1.5) },
    { effectiveScopeFingerprint: "A".repeat(64) },
  ]) {
    assert.equal(compare({ ...fixture("client-grant"), ...edit }, owner), undefined);
  }
});

test("unproved scope exclusion, visible sameness, provenance, or a missing leg stays unobserved", () => {
  const client = fixture("client-grant");
  const owner = fixture("owner-session");
  for (const edit of [
    { empty: { ...client.empty, hiddenChangeOutsideScope: false } },
    { populated: { ...client.populated, sameVisibleProjection: false } },
    { provenance: "declared-only" },
    { populated: { ...client.populated, unchanged: undefined } },
    { empty: { ...client.empty, hiddenChange: { ...client.empty.hiddenChange, orderingSignalled: null } } },
  ]) {
    assert.equal(compare({ ...client, ...edit }, owner), undefined);
  }
});

test("absent, unrelated-only, and duplicate same-actor observations cannot be substituted", () => {
  const client = fixture("client-grant");
  const owner = fixture("owner-session");
  assert.equal(captureSessionComparison({}), undefined);
  assert.equal(compare(client, { actor: "another-review-domain" }), undefined);
  assert.equal(compare(client, owner, { ...client }), undefined);
  assert.equal(compare(client, owner, { actor: "owner-session" }), undefined);
});

test("does not accept unexpected fields or evaluate getters supplied as an observation", () => {
  const client = fixture("client-grant");
  const owner = fixture("owner-session");
  assert.equal(compare({ ...client, extra: "inert extra field" }, owner), undefined);
  assert.equal(compare({
    ...client, empty: { ...client.empty, hiddenChange: { ...client.empty.hiddenChange, extra: true } },
  }, owner), undefined);
  let evaluated = 0;
  const notAnObservation = { ...client, get populated() { evaluated++; return client.populated; } };
  assert.equal(compare(notAnObservation, owner), undefined);
  assert.equal(evaluated, 0);
});
