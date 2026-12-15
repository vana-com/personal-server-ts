// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { observeOwnerRemoval } from "../src/vana-ps-owner-removal-observe.ts";
import { OWNER_REMOVAL_CASE } from "../src/vana-ps-owner-removal.ts";
import { createOperatorLog, registerDisposable, unregisterDisposable, type DisposableHandle } from "../src/vana-ps-operator-log.ts";

const identity = {
  buildCommit: "a".repeat(40),
  sourceId: "fixture-only-source",
  stream: "fixture-only-stream",
  instance: "fixture-only-instance",
  recordId: "fixture-only-removed",
  controlId: "fixture-only-control",
};
const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const beforeTime = "2026-12-14T11:59:00.000Z";
const deletionTime = "2026-12-14T12:00:00.000Z";
const emissionTime = "2026-12-14T12:00:01.000Z";
const startCheckpoint = "fixture-only-opening-marker";

interface Variant {
  readonly deleteStatus?: 200 | 204;
  readonly stillLive?: boolean;
  readonly noIndex?: boolean;
  readonly omitDeletionTime?: boolean;
  readonly rangeFilter?: boolean;
}

let port = 43153;
async function observeFixture(variant: Variant = {}) {
  const stateDir = mkdtempSync(join(tmpdir(), "pdpp-removal-observation-unit-"));
  // A name for the injected fake only; no socket is opened or contacted.
  const base = "http://127.0.0.1:" + port++;
  const handle: DisposableHandle = {
    caseId: OWNER_REMOVAL_CASE, stateDir, operatorLog: createOperatorLog(),
    restart: async () => { throw new Error("this fixture may not restart a server"); },
    proxy: {
      upstream: () => base,
      exchanges: () => [],
      afterNextAnswer: () => { throw new Error("this fixture may not install a proxy hook"); },
    },
  };
  let db: DatabaseSync | undefined;
  const order: string[] = [];
  registerDisposable(base, handle);
  try {
    if (!variant.noIndex) {
      db = new DatabaseSync(join(stateDir, "index.db"));
      db.exec("CREATE TABLE pdpp_records (instance TEXT, stream TEXT, record_key TEXT, data TEXT, version INTEGER, emitted_at TEXT, deleted INTEGER, deleted_at TEXT)");
      const insert = db.prepare("INSERT INTO pdpp_records VALUES (?, ?, ?, ?, 1, ?, 0, NULL)");
      for (const [instance, stream, id] of [
        [identity.instance, identity.stream, identity.recordId],
        [identity.instance, identity.stream, identity.controlId],
        ["fixture-only-other-instance", identity.stream, identity.recordId],
        [identity.instance, "fixture-only-other-stream", identity.recordId],
      ] as const) insert.run(instance, stream, id, '{"fixture":"no real data"}', beforeTime);
    }

    const streamPath = "/v1/streams/" + identity.stream;
    const listPath = streamPath + "/records";
    const row = (id: string) => ({ id, instance_id: identity.instance, stream: identity.stream });
    let changed = false;
    const http: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      assert.equal(url.origin, base);
      const method = init?.method ?? "GET";
      if (url.pathname === listPath + "/" + identity.recordId && method === "DELETE") {
        assert.equal(url.searchParams.get("instance_id"), identity.instance);
        order.push("owner-action");
        changed = true;
        const code = variant.deleteStatus ?? 204;
        if (code === 204 && !variant.stillLive) {
          db?.prepare("UPDATE pdpp_records SET deleted = 1, deleted_at = ? WHERE instance = ? AND stream = ? AND record_key = ?")
            .run(deletionTime, identity.instance, identity.stream, identity.recordId);
        }
        return new Response(null, { status: code });
      }
      assert.equal(method, "GET");
      if (url.pathname === streamPath) {
        order.push("metadata");
        return Response.json({ name: "notes", schema: {}, query: { range_filters: variant.rangeFilter ? { title: ["gte"] } : {} } });
      }
      assert.equal(url.pathname, listPath, "no request escapes the fake's explicit allow-list");
      // The sync reads take a page of 100; the one-row probe of a declared range filter asks for a single record.
      const rangeFilterProbe = [...url.searchParams.keys()].some((key) => key.startsWith("filter["));
      assert.equal(url.searchParams.get("limit"), rangeFilterProbe ? "1" : "100");
      const checkpoint = url.searchParams.get("changes_since");
      if (checkpoint === "beginning") {
        order.push("opening");
        return Response.json({ data: [row(identity.recordId), row(identity.controlId)], next_changes_since: startCheckpoint });
      }
      if (checkpoint === startCheckpoint) {
        order.push("resumed");
        return Response.json({ data: [{
          ...row(identity.recordId), object: "record", deleted: true, removal: "deleted", emitted_at: emissionTime,
          ...(variant.omitDeletionTime ? {} : { deleted_at: deletionTime }),
        }] });
      }
      assert.equal(checkpoint, null);
      if (!changed && url.searchParams.get("cursor") === "fixture-page-two") {
        order.push("before-next");
        return Response.json({ data: [row(identity.controlId)] });
      }
      if (!changed) {
        assert.equal(url.searchParams.get("cursor"), null);
        order.push("before");
        return Response.json({ data: [row(identity.recordId)], has_more: true, next_cursor: "fixture-page-two" });
      }
      order.push("after");
      return Response.json({ data: [row(identity.controlId)] });
    };

    // The capture sees only the fake and an empty, unusable authorization value.
    const receipt = await observeOwnerRemoval({ ...identity, base, handle, http, ownerToken: "" });
    return { receipt, order };
  } finally {
    unregisterDisposable(base);
    db?.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
}

test("owner removal keeps paged readback, the independent live set, and the ordinary tombstone separate", async () => {
  const { receipt, order } = await observeFixture();
  assert.ok(receipt);
  assert.deepEqual(order, ["before", "before-next", "opening", "owner-action", "after", "resumed", "metadata"]);
  const { before, action, after, store, tombstones } = receipt.deleted;
  assert.deepEqual([before.order, action.order, after.order, store.order, tombstones.order, receipt.ownerQueryNarrowing.order], [1, 2, 3, 4, 5, 6]);
  assert.equal(action.accepted, true);
  assert.equal(store.access, "outside-product-read-only");
  assert.deepEqual(before.recordDigests, [sha(identity.recordId), sha(identity.controlId)]);
  assert.deepEqual(after.recordDigests, [sha(identity.controlId)]);
  assert.deepEqual(store.recordDigests, [sha(identity.controlId)]);
  assert.deepEqual(tombstones.rows, [{
    id: sha(identity.recordId), instance_id: sha(identity.instance), stream: sha(identity.stream), object: "record",
    deleted: true, removal: "deleted", deleted_at: deletionTime, emitted_at: emissionTime,
  }]);
  assert.deepEqual(receipt.ownerQueryNarrowing.rangeFilterFields, []);
  assert.equal("leftQuery" in receipt, false);
  assert.doesNotMatch(JSON.stringify(receipt), /fixture-only-|127\.0\.0\.1/u);
});

test("the actual independent store read retains a still-live row rather than reporting it absent", async () => {
  const { receipt } = await observeFixture({ stillLive: true });
  assert.ok(receipt);
  assert.ok(receipt.deleted.store.recordDigests.includes(sha(identity.recordId)));
  assert.deepEqual(receipt.deleted.after.recordDigests, [sha(identity.controlId)]);
});

test("a 200 delete response, missing store, or incomplete tombstone produces no receipt", async () => {
  for (const fault of [{ deleteStatus: 200 }, { noIndex: true }, { omitDeletionTime: true }] as const) {
    const { receipt } = await observeFixture(fault);
    assert.equal(receipt, undefined, JSON.stringify(fault));
  }
});

test("served range filters remain explicit, and no left-query observation is inferred", async () => {
  const { receipt } = await observeFixture({ rangeFilter: true });
  assert.ok(receipt);
  assert.deepEqual(receipt.ownerQueryNarrowing.rangeFilterFields, ["title"]);
  assert.equal("leftQuery" in receipt, false);
});
