// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { it } from "node:test";
import { hasDisposableCompletenessStore, launcherStateDir, vanaStoreCompleteness } from "../src/vana-ps-store-completeness.ts";

/** A launcher-owned state directory with the product's completion table, as pdpp-records-sqlite-store.ts creates it. */
function stateDir(withTable = true): string {
  const dir = mkdtempSync(join(tmpdir(), "store-completeness-"));
  writeFileSync(join(dir, ".pdpp-state-owner"), "1:2\n");
  mkdirSync(join(dir, "declarations"));
  const db = new DatabaseSync(join(dir, "index.db"));
  if (withTable) {
    db.exec(`CREATE TABLE pdpp_stream_completion (
      instance TEXT NOT NULL, stream TEXT NOT NULL, method TEXT NOT NULL, generation INTEGER NOT NULL,
      source_collected_at TEXT NOT NULL, write_seq INTEGER NOT NULL, live_count INTEGER NOT NULL,
      PRIMARY KEY (instance, stream))`);
  } else {
    db.exec("CREATE TABLE other (x INTEGER)");
  }
  db.close();
  return dir;
}

const digest = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

it("reads not complete with no completion row and complete once the row exists, writing nothing", async () => {
  const dir = stateDir();
  const store = join(dir, "index.db");
  const control = vanaStoreCompleteness("inst-1", dir);
  const before = digest(store);
  assert.equal(await control.readStreamCompleteness("events"), "not-complete");
  assert.equal(digest(store), before);
  // The product's completion route writes this row; here the test stands in for it.
  const db = new DatabaseSync(store);
  db.prepare("INSERT INTO pdpp_stream_completion VALUES ('inst-1', 'events', 'm', 1, '2026-12-12T00:00:00Z', 7, 0)").run();
  db.close();
  const written = digest(store);
  assert.equal(await control.readStreamCompleteness("events"), "complete");
  assert.equal(digest(store), written);
  // Another instance's row does not count for this one.
  assert.equal(await vanaStoreCompleteness("inst-2", dir).readStreamCompleteness("events"), "not-complete");
  const reads = control.streamCompletenessReads();
  assert.equal(reads.length, 2);
  assert.match(reads[0] ?? "", /^isolated control: completeness read from the throwaway instance's store \(no product read route\); index\.db pdpp_stream_completion WHERE instance = "inst-1" AND stream = "events": no row \(not complete\)$/);
  assert.match(reads[1] ?? "", /row \{"method":"m","generation":1,"source_collected_at":"2026-12-12T00:00:00Z","live_count":0\} \(complete\)$/);
});

it("a disposable read uses only its own database, never a linked or closed store", async (t) => {
  const measured = stateDir();
  const disposable = stateDir();
  const linked = mkdtempSync(join(tmpdir(), "store-completeness-linked-"));
  t.after(() => {
    for (const path of [measured, disposable, linked]) rmSync(path, { recursive: true, force: true });
  });
  // The disposable process's own handle is the provenance, not a manufactured marker.
  rmSync(join(disposable, ".pdpp-state-owner"));
  const measuredDb = new DatabaseSync(join(measured, "index.db"));
  try {
    measuredDb.prepare("INSERT INTO pdpp_stream_completion VALUES ('inst-1', 'events', 'm', 1, '2026-12-12T00:00:00Z', 7, 0)").run();
  } finally {
    measuredDb.close();
  }
  symlinkSync(join(measured, "index.db"), join(linked, "index.db"));
  assert.equal(hasDisposableCompletenessStore(disposable), true);
  assert.equal(hasDisposableCompletenessStore(linked), false);
  assert.equal(hasDisposableCompletenessStore("."), false);
  assert.equal(await vanaStoreCompleteness("inst-1", measured).readStreamCompleteness("events"), "complete");
  let stillOwned = true;
  const selected = vanaStoreCompleteness("inst-1", disposable, () => stillOwned);
  const before = digest(join(disposable, "index.db"));
  assert.equal(await selected.readStreamCompleteness("events"), "not-complete");
  assert.equal(digest(join(disposable, "index.db")), before);
  assert.equal(await vanaStoreCompleteness("inst-1", linked, () => true).readStreamCompleteness("events"), null);
  assert.equal(await vanaStoreCompleteness("inst-1", null, () => true).readStreamCompleteness("events"), null);
  stillOwned = false;
  assert.equal(await selected.readStreamCompleteness("events"), null);
});

it("reads nothing it cannot name: no table, no state directory, no owner marker", async () => {
  assert.equal(await vanaStoreCompleteness("inst-1", stateDir(false)).readStreamCompleteness("events"), null);
  const none = vanaStoreCompleteness("inst-1", null);
  assert.equal(await none.readStreamCompleteness("events"), null);
  assert.match(none.streamCompletenessReads()[0] ?? "", /nothing read$/);
  const dir = stateDir();
  assert.equal(launcherStateDir({ PDPP_VANA_DECLARATION_PATH: join(dir, "declarations", "spotify.json") }), dir);
  assert.equal(launcherStateDir({}), undefined);
  // A store whose directory the launcher did not mark as its own is never opened.
  const unmarked = stateDir();
  rmSync(join(unmarked, ".pdpp-state-owner"));
  assert.equal(launcherStateDir({ PDPP_VANA_DECLARATION_PATH: join(unmarked, "declarations", "spotify.json") }), undefined);
  const refused = vanaStoreCompleteness("inst-1", launcherStateDir({ PDPP_VANA_DECLARATION_PATH: join(unmarked, "declarations", "spotify.json") }) ?? null);
  assert.equal(await refused.readStreamCompleteness("events"), null);
  assert.match(refused.streamCompletenessReads()[0] ?? "", /no launcher-owned state directory, nothing read$/);
  assert.equal(launcherStateDir({ PDPP_VANA_DECLARATION_PATH: join(tmpdir(), "no-such", "declarations", "x.json") }), undefined);
});
