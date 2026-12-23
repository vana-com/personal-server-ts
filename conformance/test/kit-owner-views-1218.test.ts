// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's `ownerLifecycleView` says where the owner's grant list (GET {as}/grants) keeps the facts the lifecycle cases
// judge. The answer below has the shape `GrantLifecycleService.ownerView` and `erasureView` build
// (packages/core/src/pdpp/lifecycle.ts) and `GET /grants` lists (packages/core/src/pdpp-http/pdpp-auth.ts), so a path
// that finds nothing in it would fail a case on a live server.

import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const SUITE = path.join(realpathSync(fileURLToPath(new URL("../node_modules/@pdpp/conformance-suite", import.meta.url))));
const decoder = (await import(pathToFileURL(path.join(SUITE, "src/harness/owner-view-decoder.ts")).href)) as typeof import("../node_modules/@pdpp/conformance-suite/src/harness/owner-view-decoder.ts");

const part = JSON.parse(readFileSync(new URL("../v3/parts/owner-views.json", import.meta.url), "utf8")) as {
  ownerLifecycleView: Parameters<typeof decoder.decodeOwnerView>[0][];
};

const list = {
  grants: [
    {
      grant_id: "grt_ended",
      client_id: "music_recommendations",
      status: "revoked",
      lifecycle: {
        evidence: "recorded",
        read_state: "revoked",
        ended_at: "2026-12-18T10:00:00.000Z",
        ending: { reason: "client_revocation", detail: "the client revoked its refresh token" },
        held_data_may_remain: true,
        disposition: "delete",
        erasure: {
          instruction_id: "ins_1",
          advance: false,
          requested_at: "2026-12-18T10:01:00.000Z",
          effective_at: "2026-12-18T10:01:00.000Z",
          stop_use_by: "2026-12-19T10:01:00.000Z",
          latest_stage: "receipt_reported",
          stages: {
            requested_at: "2026-12-18T10:01:00.000Z",
            sent_at: "2026-12-18T10:02:00.000Z",
            receipt_reported: { reported_at: "2026-12-18T10:03:00.000Z", recorded_at: "2026-12-18T10:03:01.000Z" },
            exceptions: [{ reported_at: "2026-12-18T10:04:00.000Z", received_at: "2026-12-18T10:04:01.000Z", retained_until: { kind: "unknown" } }],
          },
          deletion_due_by: "2027-01-17T10:03:00.000Z",
          summary: "receipt reported",
          statements: [],
        },
        erasure_request_available: false,
      },
    },
    { grant_id: "grt_live", lifecycle: { evidence: "recorded", read_state: "active", held_data_may_remain: false, disposition: "not_applicable", erasure_request_available: true } },
  ],
  history: { current: true },
};

const view = part.ownerLifecycleView.find(({ url }) => url === "{as}/grants");

test("the kit declares a decoder for the owner's grant list, on the authorization server base with no query", () => {
  assert.ok(view);
  assert.ok(part.ownerLifecycleView.length <= 8);
});

test("the grant list decoder finds every fact it declares, so none is reported missing", () => {
  const { json, missing, invalidBinding } = decoder.decodeOwnerView(view as never, list);
  assert.equal(invalidBinding, undefined);
  assert.deepEqual(missing, []);
  const [ended, live] = json.grants as Record<string, unknown>[];
  assert.deepEqual(
    { grantId: ended?.grantId, readState: ended?.readState, reason: ended?.reason, stage: ended?.stage, instructionId: ended?.instructionId },
    { grantId: "grt_ended", readState: "revoked", reason: "client_revocation", stage: "receipt_reported", instructionId: "ins_1" }
  );
  assert.equal(ended?.receipt, "2026-12-18T10:03:00.000Z");
  assert.equal(ended?.deletionDate, "2027-01-17T10:03:00.000Z");
  assert.equal(ended?.firstReturnedAt, "2026-12-18T10:02:00.000Z");
  assert.equal(ended?.acceptedAt, "2026-12-18T10:01:00.000Z");
  assert.equal(ended?.processingStopsBy, "2026-12-19T10:01:00.000Z");
  assert.equal((ended?.exceptions as unknown[]).length, 1);
  // A grant with no instruction has none of the erasure facts: absent, as the cases that check "no receipt yet" read it.
  // Its disposition is still stated ("not_applicable"), because the owner's grant list states it for every grant.
  assert.deepEqual(Object.keys(live ?? {}).sort(), ["disposition", "grantId", "readState"]);
  assert.equal(live?.disposition, "not_applicable");
});

// The affected set and decommission view the owner's offer reads (AffectedGrant and decommissionView, lifecycle.ts).
const affected = {
  action: "revoke",
  grants: [
    {
      grant_id: "grt_1",
      client_id: "music_recommendations",
      source_id: "src",
      purpose_code: "https://pdpp.dev/purpose/personalization",
      issued_at: "2026-12-18T10:00:00.000Z",
      access_mode: "continuous",
      read_state: "revoked",
      effect: "record",
      disposition_required: true,
      preselected: null,
      options: { keep: { surviving_use: "personalization", retention_limit: "30 days" }, delete: { statements: ["The app must delete."] } },
    },
  ],
  will_end: [],
  will_record: ["grt_1"],
};
const decommission = {
  grants: [
    {
      grant_id: "grt_1",
      client_id: "music_recommendations",
      read_state: "active",
      stage: "offered",
      warning: "No app has received this deletion request yet.",
      options: affected.grants[0]?.options,
      preselected: null,
    },
  ],
};

test("the offer decoder reads the two choices, none preselected, and what the action does to the grant", () => {
  const decoded = decoder.decodeOwnerView(part.ownerLifecycleView.find(({ url }) => url === "{as}/owner/grants/affected") as never, affected);
  assert.equal(decoded.invalidBinding, undefined);
  assert.deepEqual(decoded.missing, []);
  const [row] = decoded.json.grants as Record<string, unknown>[];
  assert.deepEqual(row?.choices, ["keep", "delete"]);
  assert.equal(row?.selected, null);
  assert.equal(row?.effect, "record-disposition");
  assert.equal(row?.readState, "revoked");
});

test("the decommission decoder reads each grant's stage and choices, and its warning when it has one", () => {
  const view = part.ownerLifecycleView.find(({ url }) => url === "{as}/owner/decommission") as never;
  const decoded = decoder.decodeOwnerView(view, decommission);
  assert.equal(decoded.invalidBinding, undefined);
  assert.deepEqual(decoded.missing, []);
  const [row] = decoded.json.grants as Record<string, unknown>[];
  assert.deepEqual([row?.stage, row?.choices, row?.deliveryWarning], ["offered", ["keep", "delete"], "No app has received this deletion request yet."]);
  const quiet = decoder.decodeOwnerView(view, { grants: [{ ...decommission.grants[0], warning: undefined }] });
  assert.deepEqual(quiet.missing, []);
});

test("the kit's two owner review routes are the owner's own reads on the authorization server base", () => {
  const { ownerOffer, ownerDecommission } = (part as unknown as { routes: Record<string, { method: string; url: string; as: string }> }).routes;
  assert.deepEqual([ownerOffer?.as, ownerOffer?.method, ownerDecommission?.as, ownerDecommission?.method], ["owner", "GET", "owner", "GET"]);
  assert.match(ownerOffer?.url ?? "", /^\{as\}\/owner\/grants\/affected\?.*grant_id=\{grantId\}/u);
  assert.equal(ownerDecommission?.url, "{as}/owner/decommission");
});
