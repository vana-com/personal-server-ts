import assert from "node:assert/strict";
import { test } from "node:test";
import { servedSelectionRevision } from "../src/vana-ps-families.ts";

const digest = "served-revision";
const expiresAt = "2027-01-03T00:00:00Z";
const time = { field: "recorded_on", type: "date", since: "2026-12-01", until: "2026-12-02" };

test("a digest-matched timed review carries its served expiry and field selection", () => {
  const wire = {
    review_digest: digest,
    data: {
      expires_at: expiresAt,
      streams: [{ name: "required", fields: ["id", "label"], time_constraint: time }],
    },
  };
  assert.deepEqual(servedSelectionRevision(wire, digest), {
    expiresAt,
    streams: [{ name: "required", fields: ["id", "label"], time_constraint: time }],
  });
  assert.equal(servedSelectionRevision(wire, "another-revision"), undefined);
});

test("revision evidence neither invents fields nor borrows a policy expiry", () => {
  assert.deepEqual(servedSelectionRevision({
    review_digest: digest,
    policy: { expires_at: expiresAt },
    data: { streams: [{ name: "required", time_constraint: time }, { name: "other", fields: [1] }] },
  }, digest), { streams: [{ name: "required", time_constraint: time }, { name: "other" }] });
});

test("a digest-matched review carries the served rows, requester and policy terms as served", () => {
  const retention = { max_duration: "P30D", on_expiry: "delete" };
  const wire = {
    review_digest: digest,
    requester: { client_id: "music_recommendations" },
    policy: { purpose_code: "https://pdpp.dev/purpose/personalization", purpose_description: "Why.", retention },
    data: {
      streams: [{ name: "required", fields: ["id"], instance_ids: ["inst-1"], required_fields: ["id"], time_constraint: time }],
    },
  };
  assert.deepEqual(servedSelectionRevision(wire, digest), {
    clientId: "music_recommendations",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    purposeDescription: "Why.",
    retention,
    streams: [{ name: "required", fields: ["id"], instance_ids: ["inst-1"], required_fields: ["id"], time_constraint: time }],
  });
});
