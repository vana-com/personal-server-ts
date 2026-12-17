// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { createOperatorLog, registerDisposable, unregisterDisposable, type DisposableHandle } from "../src/vana-ps-operator-log.ts";
import { captureOwnerRemoval, ownerRemovalBinding, OWNER_REMOVAL_CASE, type OwnerRemovalCaptureContext } from "../src/vana-ps-owner-removal.ts";

const base = "http://127.0.0.1:43147";
const identity = {
  base,
  buildCommit: "a".repeat(40),
  sourceId: "private-fixture-source-identity",
  stream: "private-fixture-stream-identity",
  instance: "private-fixture-instance-identity",
  recordId: "private-fixture-delete-identity",
  controlId: "private-fixture-control-identity",
};
const disposed = (caseId: string): DisposableHandle => ({
  caseId,
  operatorLog: createOperatorLog(),
  restart: async () => { throw new Error("the passive intake must not restart anything"); },
  proxy: {
    upstream: () => { throw new Error("the passive intake must not read the server directly"); },
    exchanges: () => [],
    afterNextAnswer: () => { throw new Error("the passive intake must not intercept anything"); },
  },
});
function fixture(handle: DisposableHandle): OwnerRemovalCaptureContext {
  const binding = ownerRemovalBinding(identity);
  const witness = (order: number) => ({ binding, order, complete: true });
  const row = (id: string) => ({ id, instance_id: identity.instance });
  return {
    ...identity, handle,
    before: { ...witness(1), provenance: "owner-query-readback", status: 200,
      rows: [row(identity.recordId), row(identity.controlId), { id: "foreign-fixture-row", instance_id: "foreign-instance" }] },
    action: { ...witness(2), provenance: "independent-owner-change", cause: "deleted", status: 204 },
    after: { ...witness(3), provenance: "owner-query-readback", status: 200, rows: [row(identity.controlId)] },
    store: { ...witness(4), provenance: "authoritative-live-store-readback", access: "outside-product-read-only", liveKeys: [identity.controlId] },
    tombstones: { ...witness(5), provenance: "ordinary-owner-tombstone-readback", status: 200, rows: [{
      id: identity.recordId, instance_id: identity.instance, stream: identity.stream, object: "record",
      deleted: true, removal: "deleted", deleted_at: "2026-12-14T12:00:00.000Z", emitted_at: "2026-12-14T12:00:01.000Z",
    }] },
    ownerQueryNarrowing: { ...witness(6), provenance: "owner-stream-metadata-readback", status: 200, rangeFilterFields: [] },
  };
}
const withHandle = (check: (input: OwnerRemovalCaptureContext) => void, caseId: string = OWNER_REMOVAL_CASE) => {
  const handle = disposed(caseId);
  registerDisposable(base, handle);
  try { check(fixture(handle)); } finally { unregisterDisposable(base); }
};

test("passive owner-removal evidence keeps independent ordered facts and does not echo identifiers", () => withHandle((input) => {
  const receipt = captureOwnerRemoval(input);
  assert.ok(receipt);
  const { before, action, after, store, tombstones } = receipt.deleted;
  assert.deepEqual([before.order, action.order, after.order, store.order, tombstones.order, receipt.ownerQueryNarrowing.order], [1, 2, 3, 4, 5, 6]);
  const legs = [before, action, after, store, tombstones];
  assert.ok(legs.every((leg) => leg.complete && leg.recordDigest === action.recordDigest && leg.queryDigest === action.queryDigest));
  assert.equal(new Set(legs.map((leg) => leg.alias)).size, legs.length);
  assert.deepEqual(before.recordDigests, [action.recordDigest, action.controlDigest]);
  assert.deepEqual(after.recordDigests, [action.controlDigest]);
  assert.deepEqual(store.recordDigests, [action.controlDigest]);
  assert.equal(tombstones.rows[0]?.id, action.recordDigest);
  assert.equal(tombstones.rows[0]?.instance_id, action.instanceDigest);
  assert.equal(tombstones.rows[0]?.stream, action.streamDigest);
  assert.equal(tombstones.rows[0]?.deleted_at, "2026-12-14T12:00:00.000Z");
  assert.deepEqual(receipt.ownerQueryNarrowing.rangeFilterFields, []);
  assert.equal("leftQuery" in receipt, false);
  assert.doesNotMatch(JSON.stringify(receipt), /private-fixture-|foreign-fixture-|127\.0\.0\.1/u);
}));

test("an independently observed still-live record is retained as adverse evidence, not rewritten as absent", () => withHandle((input) => {
  const receipt = captureOwnerRemoval({
    ...input,
    store: { ...input.store, liveKeys: [identity.recordId, identity.controlId] },
  });
  assert.ok(receipt?.deleted.store.recordDigests.includes(receipt.deleted.action.recordDigest));
}));

test("a wrong action status, interrupted witness, foreign binding or malformed tombstone is not a receipt", () => withHandle((input) => {
  const good = (input.tombstones.rows as Record<string, unknown>[])[0]!;
  const missingTime = { ...good }; delete missingTime.deleted_at;
  for (const changed of [
    { ...input, action: { ...input.action, status: 200 } },
    { ...input, after: { ...input.after, complete: false } },
    { ...input, after: { ...input.after, binding: "b".repeat(64) } },
    { ...input, store: { ...input.store, order: input.after.order } },
    { ...input, tombstones: { ...input.tombstones, rows: [missingTime] } },
    { ...input, tombstones: { ...input.tombstones, rows: [{ ...good, data: { private: "do not copy" } }] } },
  ]) assert.equal(captureOwnerRemoval(changed), undefined);
}));

test("only the exact case's still-registered disposable handle can supply owner observations", () => {
  assert.equal(captureOwnerRemoval(fixture(disposed(OWNER_REMOVAL_CASE))), undefined);
  withHandle((input) => {
    assert.equal(captureOwnerRemoval({ ...input, handle: disposed(OWNER_REMOVAL_CASE) }), undefined);
    assert.equal(captureOwnerRemoval({ ...input, base: "http://other.invalid" }), undefined);
  });
  withHandle((input) => assert.equal(captureOwnerRemoval(input), undefined), "unrelated-disposable-case");
});
