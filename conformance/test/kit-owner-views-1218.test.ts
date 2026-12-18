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
const decoder = (await import(pathToFileURL(path.join(SUITE, "src/harness/owner-view-decoder.ts")).href)) as typeof import("@pdpp/conformance-suite/src/harness/owner-view-decoder.ts");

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
  assert.deepEqual(Object.keys(live ?? {}).sort(), ["grantId", "readState"]);
});
