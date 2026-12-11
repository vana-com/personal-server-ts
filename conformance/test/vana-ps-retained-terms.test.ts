// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { retainedTermsOf, servedApprovedTerms } from "../src/vana-ps-families.ts";

const review = {
  review_digest: "digest-1",
  requester: { client_id: "app" },
  policy: { purpose_code: "https://pdpp.dev/purpose/personalization", purpose_description: "why", retention: { days: 30 } },
  data: {
    streams: [
      { name: "notes", fields: ["id", "title"], instance_ids: ["i1"], required_fields: ["id"] },
      { name: "moments", fields: ["id", "at"], instance_ids: ["i1"], required_fields: ["id"], time_constraint: { field: "at", type: "date", since: "2030-01-02" } },
    ],
  },
};

test("the served approved review is read only for the digest the approval carried", () => {
  assert.equal(servedApprovedTerms(review, "digest-2"), undefined);
  const terms = servedApprovedTerms(review, "digest-1");
  assert.equal(terms?.clientId, "app");
  assert.equal(terms?.purposeDescription, "why");
});

test("retained terms take the floor and window from the stored record and are admitted only for the approved digest", () => {
  const approved = servedApprovedTerms(review, "digest-1");
  assert.ok(approved);
  const stored = {
    review_digest: "digest-1",
    streams: [
      { name: "notes", required_fields: ["id", "stored-floor"] },
      { name: "moments", required_fields: ["id"], time_window: { type: "date", since: "2031-05-06" } },
    ],
  };
  const kept = retainedTermsOf(stored, "digest-1", approved) as { streams: Record<string, unknown>[]; clientId?: string };
  assert.deepEqual(kept.streams[0]?.required_fields, ["id", "stored-floor"]);
  assert.deepEqual(kept.streams[1]?.time_constraint, { field: "at", type: "date", since: "2031-05-06" });
  assert.equal(kept.clientId, "app");
  const other = retainedTermsOf({ ...stored, review_digest: "digest-9" }, "digest-1", approved) as { streams: unknown[]; clientId?: string };
  assert.deepEqual(other.streams, []);
  assert.equal(other.clientId, undefined);
});
