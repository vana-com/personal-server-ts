import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { captureOwnerRemoval } from "../src/vana-ps-owner-removal-capture.ts";

type Branch = "deleted" | "left_query";
type Leg = Readonly<Record<string, unknown>>;

const sha = (label: string): string => createHash("sha256").update("synthetic-fixture:" + label).digest("hex");
const scope = {
  build: sha("build"), sourceDigest: sha("source"), streamDigest: sha("stream"),
  ownerScopeDigest: sha("owner-scope"), recordDigest: sha("record"), controlDigest: sha("control"),
  instanceDigest: sha("instance"), queryDigest: sha("unchanged-query"),
};
const captureDigest = sha("capture");
const ownerObserverDigest = sha("owner-wire-reader");
const storeObserverDigest = sha("separate-read-only-store-reader");
const actionRequests = { deleted: sha("delete-request"), leftQuery: sha("update-request") };
const readRow = (cause: Branch): Leg => ({
  id: scope.recordDigest, instance_id: scope.instanceDigest, stream: scope.streamDigest,
  object: "record", deleted: true, removal: cause,
  ...(cause === "deleted" ? { deleted_at: "2034-03-06T01:02:03Z", emitted_at: "2034-03-06T01:02:04.000Z" } : {}),
});

function arm(cause: Branch, start: number): readonly Leg[] {
  const actionRequestDigest = cause === "deleted" ? actionRequests.deleted : actionRequests.leftQuery;
  const at = (role: string, offset: number, provenance: string): Leg => ({
    ...scope, captureDigest, actionRequestDigest, trial: cause, role, alias: sha(cause + "-" + role),
    order: start + offset, complete: true, provenance,
    observerDigest: role === "store" ? storeObserverDigest : ownerObserverDigest,
  });
  return [
    { ...at("before", 0, "owner-query-readback"), recordDigests: [scope.recordDigest, scope.controlDigest] },
    { ...at("action", 1, "independent-owner-change"), cause, accepted: true },
    { ...at("after", 2, "owner-query-readback"), recordDigests: [scope.controlDigest] },
    { ...at("store", 3, "authoritative-live-store-readback"), access: "outside-product-read-only",
      recordDigests: cause === "deleted" ? [scope.controlDigest] : [scope.recordDigest, scope.controlDigest] },
    { ...at("tombstones", 4, "ordinary-owner-tombstone-readback"), rows: [readRow(cause)] },
  ];
}

const fixture = () => ({
  kind: "synthetic-owner-removal-capture",
  binding: scope, captureDigest, storeObserverDigest, actionRequests,
  observations: [...arm("deleted", 10), ...arm("left_query", 20)],
});
const changed = (branch: Branch, role: string, replacement: Leg) => {
  const prior = fixture();
  return { ...prior, observations: prior.observations.map((row) =>
    row.trial === branch && row.role === role ? { ...row, ...replacement } : row) };
};

test("the passive fixture joins both independently observed removal causes", () => {
  const input = fixture();
  const result = captureOwnerRemoval(input);
  assert.ok(result);
  assert.equal(result.provenance, "independent-authorized-capture");
  assert.equal(result.deleted.action.cause, "deleted");
  assert.equal(result.leftQuery.action.cause, "left_query");
  for (const trial of [result.deleted, result.leftQuery]) {
    assert.equal(trial.before.queryDigest, scope.queryDigest);
    assert.equal(trial.after.queryDigest, scope.queryDigest);
    assert.deepEqual(trial.before.recordDigests, [scope.recordDigest, scope.controlDigest]);
    assert.deepEqual(trial.after.recordDigests, [scope.controlDigest]);
    assert.equal(trial.store.access, "outside-product-read-only");
    assert.ok(!Object.hasOwn(trial.store, "observerDigest"), "source detail must not leak into the normalized receipt");
  }
  assert.deepEqual(result.deleted.store.recordDigests, [scope.controlDigest]);
  assert.deepEqual(result.leftQuery.store.recordDigests, [scope.recordDigest, scope.controlDigest]);
  assert.deepEqual(result.deleted.tombstones.rows, [readRow("deleted")]);
  assert.deepEqual(result.leftQuery.tombstones.rows, [readRow("left_query")]);
  assert.equal(captureOwnerRemoval({ ...input, kind: "anything-live" }), undefined);
});

test("no store observation, an HTTP substitute, or an unverified store observer keeps the receipt absent", () => {
  const input = fixture();
  assert.equal(captureOwnerRemoval({ ...input, observations: input.observations.filter((row) =>
    row.trial !== "deleted" || row.role !== "store") }), undefined);
  for (const replacement of [
    { access: "owner-api" }, { observerDigest: ownerObserverDigest }, { recordDigests: undefined },
    { complete: false },
  ]) assert.equal(captureOwnerRemoval(changed("deleted", "store", replacement)), undefined);
  assert.equal(captureOwnerRemoval(changed("left_query", "tombstones", { observerDigest: storeObserverDigest })), undefined);
});

test("an unrelated, ambiguous, or unbound row cannot replace the exact leg", () => {
  const duplicate = fixture();
  duplicate.observations[4] = { ...(duplicate.observations[3] ?? {}), alias: sha("separate but ambiguous store leg") };
  assert.equal(captureOwnerRemoval(duplicate), undefined);
  const replayed = fixture();
  replayed.observations[9] = { ...(replayed.observations[9] ?? {}), alias: replayed.observations[4]?.alias };
  assert.equal(captureOwnerRemoval(replayed), undefined);
  for (const replacement of [
    { sourceDigest: sha("other source") }, { queryDigest: sha("other query") },
    { actionRequestDigest: actionRequests.leftQuery }, { order: 10 }, { accepted: false },
  ]) assert.equal(captureOwnerRemoval(changed("deleted", "action", replacement)), undefined);
  assert.equal(captureOwnerRemoval(changed("left_query", "store", { recordDigests: [scope.controlDigest, scope.controlDigest] })), undefined);
});

test("shape drift, unrelated tombstones, and deletion fields on a left-query row are refused", () => {
  for (const rows of [
    [],
    [{ ...readRow("deleted"), id: sha("other record") }],
    [readRow("deleted"), readRow("deleted")],
    [{ ...readRow("deleted"), deleted_at: "2034-02-29T01:02:03Z" }],
    [{ ...readRow("deleted"), emitted_at: undefined }],
    [{ ...readRow("deleted"), data: {} }],
    [{ ...readRow("deleted"), evidence: [] }],
  ]) assert.equal(captureOwnerRemoval(changed("deleted", "tombstones", { rows })), undefined);
  assert.equal(captureOwnerRemoval(changed("left_query", "tombstones", { rows: [readRow("deleted")] })), undefined);
  assert.equal(captureOwnerRemoval(changed("left_query", "tombstones", {
    rows: [{ ...readRow("left_query"), emitted_at: "2034-03-06T01:02:04.000Z" }],
  })), undefined);
});

test("a complete adverse membership observation is not replaced by expected absence", () => {
  const result = captureOwnerRemoval(changed("deleted", "store", {
    recordDigests: [scope.recordDigest, scope.controlDigest],
  }));
  assert.ok(result);
  assert.deepEqual(result.deleted.store.recordDigests, [scope.recordDigest, scope.controlDigest]);
});
