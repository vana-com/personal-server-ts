// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The second owner's server is offered to the suite only when both products show a different owner.

import assert from "node:assert/strict";
import { test } from "node:test";
import { attachOtherOwnerServer, otherOwnerServer } from "../src/vana-ps-colocated-owner.ts";
import type { SecondOwner } from "../src/vana-ps-second-owner.ts";

const second = (theirs: unknown): SecondOwner => ({
  baseUrl: "http://127.0.0.1:2",
  token: "theirs-token",
  stream: "top_artists",
  introspect: async () => theirs as Record<string, unknown>,
  recordIds: async (stream) => (stream === "top_artists" ? ["art_1"] : null),
});

const sources = (other: SecondOwner | null, here: Record<string, unknown>, ownerSubject = "0xaaa") => ({
  open: async () => other,
  introspectHere: async (bearer: string) => (bearer === "our-owner" ? { active: true, subject_id: ownerSubject } : here),
  ownerHere: async () => "our-owner",
});

test("the other owner's server is offered when its owner reads the bearer active, this server does not know it, and the subjects differ", async () => {
  const offered = await otherOwnerServer(sources(second({ active: true, subject_id: "0xbbb" }), { active: false }))();
  assert.deepEqual({ ...offered, recordIds: undefined }, {
    queryBase: "http://127.0.0.1:2/v1",
    ownerToken: "theirs-token",
    stream: "top_artists",
    recordIds: undefined,
  });
  assert.deepEqual(await offered?.recordIds(), ["art_1"]);
});

test("it is not offered when this server knows the bearer, the subjects match, or there is no second server", async () => {
  const theirs = { active: true, subject_id: "0xbbb" };
  assert.equal(await otherOwnerServer(sources(second(theirs), { active: true }))(), null);
  assert.equal(await otherOwnerServer(sources(second(theirs), { active: false }, "0xBBB"))(), null);
  assert.equal(await otherOwnerServer(sources(second({ active: false }), { active: false }))(), null);
  assert.equal(await otherOwnerServer(sources(null, { active: false }))(), null);
});

test("attaching sets the member on the shared family object and tolerates no family", () => {
  const family = { kind: "resources" } as never;
  attachOtherOwnerServer(family, sources(null, {}));
  assert.equal(typeof (family as { openOtherOwnerServer?: unknown }).openOtherOwnerServer, "function");
  attachOtherOwnerServer(undefined, sources(null, {}));
});
