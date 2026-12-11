// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The page locks a field the product keeps for the floor (the review's required_fields). An owner choice that names only the
// other fields is met by leaving the locked one ticked; a case that decides what a lock means still gets the choice as asked.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuthorizationReviewTerms } from "@pdpp/conformance-suite";
import { ownerChoiceFor } from "../src/vana-ps-families.ts";

const shown = {
  streams: [{ name: "events", fields: ["title", "id"], required_fields: ["id"], instance_ids: [] }],
} as unknown as AuthorizationReviewTerms;
const choice = { streams: [{ name: "events", fields: ["title"] }] } as never;

test("a locked required field is kept, so no field change is asked of the page", () => {
  assert.deepEqual(ownerChoiceFor(choice, shown, true), { streams: { events: {} } });
});

test("a case that decides what a lock means still asks for the narrower fields", () => {
  assert.deepEqual(ownerChoiceFor(choice, shown, false), { streams: { events: { fields: ["title"] } } });
});

test("a retention the owner proposes is carried with the choice, for the owner route", () => {
  const proposed = { ...(choice as object), proposedRetention: { max_duration: "P7D", on_expiry: "delete" } } as never;
  assert.deepEqual(ownerChoiceFor(proposed, shown, true), {
    retention: { max_duration: "P7D", on_expiry: "delete" },
    streams: { events: {} },
  });
});

test("a condition the owner route defines no slot for is carried as its own member of the choice", () => {
  const proposed = { ...(choice as object), proposedCondition: "Send a paper copy to the owner." } as never;
  assert.deepEqual(ownerChoiceFor(proposed, shown, true), {
    condition: "Send a paper copy to the owner.",
    streams: { events: {} },
  });
});
