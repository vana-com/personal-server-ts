import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { createMemoryStreamSyncBlobs } from "../../../core/src/stream-sync/memory-registry.js";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, expect, it, vi } from "vitest";
import {
  IMPORT_CHUNK_ROWS,
  importLegacySource,
} from "../../../core/src/localdb/legacy-import.js";
import { createImportLedger } from "../../../core/src/localdb/import-ledger.js";
import { receiptOutcomes } from "../../../core/src/localdb/legacy-quarantine.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { connectionQueue } from "../../../core/src/localdb/queue.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { ImportSource } from "../../../core/src/localdb/legacy-import-types.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const dbs: SqlDriver[] = [];
const dirs: string[] = [];
afterEach(async () => {
  for (const db of dbs.splice(0)) await db.close();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
});
async function fixture(path = ":memory:") {
  const db = await openLocalDb(openBetterSqlite3(path), {
    owner: "0xabc",
    network: "test",
    deviceId: "device",
  });
  dbs.push(db);
  await db.batch([
    {
      sql: "INSERT OR IGNORE INTO connections (connection_id, connector, ns, generation, control_state) VALUES ('connection', 'fixture', 'known', 1, 'active')",
    },
  ]);
  const unused = vi.fn(async (): Promise<never> => {
    throw new Error("unexpected network");
  });
  let op = 0;
  const deps: LocalSyncDeps = {
    db,
    queue: connectionQueue(),
    ownerAddress: "0xabc",
    registry: {
      read: unused,
      post: unused,
      listControlRows: unused,
      listStreamRows: unused,
    },
    blobs: {
      governor: createMemoryStreamSyncBlobs().governor,
      get: unused,
      put: unused,
    },
    keys: {
      namespaceHmac: unused,
      encrypt: unused,
      encryptPart: unused,
      decrypt: unused,
    },
    signer: { signAddData: unused },
    logger: { info() {}, warn() {} },
    stampClock: testStampClock(() => 123),
    now: () => 123,
    newOp: () => `op-${++op}`,
  };
  let values: Record<string, unknown>[] = [
    { id: "b", text: "two" },
    { id: "a", text: "one" },
  ];
  const source: ImportSource = {
    source: "fixture-revision",
    owner: "0xabc",
    network: "test",
    revision: "revision",
    target: {
      connectionId: "connection",
      connector: "fixture",
      stream: "items",
      primaryKey: ["id"],
      semantics: "mutable_state",
      incremental: true,
    },
    exclusions: [],
    async *records() {
      yield* values;
    },
  };
  const ledger = createImportLedger(db);
  return {
    db,
    deps,
    source,
    ledger,
    unused,
    setValues: (next: typeof values) => {
      values = next;
    },
    run: () => importLegacySource(deps, ledger, source),
  };
}
it("import-stamp-zero-first-o-null", async () => {
  const f = await fixture();
  expect((await f.run()).kind).toBe("imported");
  expect(
    await f.db.query(
      "SELECT record_key, stamp_o, stamp_r, first_o FROM records ORDER BY record_key",
    ),
  ).toEqual([
    { record_key: "a", stamp_o: 0, stamp_r: "seed", first_o: null },
    { record_key: "b", stamp_o: 0, stamp_r: "seed", first_o: null },
  ]);
  expect(
    await f.db.query("SELECT DISTINCT origin FROM record_changes"),
  ).toEqual([{ origin: "import" }]);
});

it("import-already-imported-idempotent", async () => {
  const f = await fixture();
  const first = await f.run();
  expect(first.kind).toBe("imported");
  const before = await f.db.query("SELECT * FROM record_changes");
  expect((await f.run()).kind).toBe("already-imported");
  expect(await f.db.query("SELECT * FROM record_changes")).toEqual(before);
  expect(await f.db.query("SELECT highest_seq FROM import_ledger")).toEqual([
    { highest_seq: 2 },
  ]);
});
it("import-after-local-delete-refuses", async () => {
  for (const sql of [
    "UPDATE connections SET control_state = 'deleted'",
    "UPDATE connections SET deleted_at = 1",
    "INSERT INTO delete_intents VALUES ('fixture','delete','{}')",
  ]) {
    const f = await fixture();
    const id = controlScope("fixture", "");
    await f.db.batch([
      {
        sql: "UPDATE connections SET connection_id = ?, ns = ''",
        params: [id],
      },
    ]);
    Object.assign(f.source.target, { connectionId: id });
    await f.db.batch([{ sql }]);
    expect(await f.run()).toEqual({
      kind: "refused",
      reason: "connection_deleted",
    });
    expect(f.unused).not.toHaveBeenCalled();
    expect(await f.db.query("SELECT * FROM records")).toEqual([]);
  }
});
it("import-generation-one-only", async () => {
  const f = await fixture();
  await f.db.batch([{ sql: "UPDATE connections SET generation = 2" }]);
  expect(await f.run()).toEqual({
    kind: "refused",
    reason: "generation_not_one",
  });
});
it("import-newer-row-wins", async () => {
  const f = await fixture();
  await f.run();
  await f.db.batch([
    {
      sql: 'UPDATE records SET stamp_o = 9, stamp_r = \'new\', body = \'{"id":"a","text":"new"}\' WHERE record_key = \'a\'',
    },
  ]);
  const before = await f.db.query("SELECT count(*) AS n FROM record_changes");
  await f.run();
  expect(
    await f.db.query(
      "SELECT body, stamp_o, first_o FROM records WHERE record_key = 'a'",
    ),
  ).toEqual([{ body: '{"id":"a","text":"new"}', stamp_o: 9, first_o: null }]);
  expect(await f.db.query("SELECT count(*) AS n FROM record_changes")).toEqual(
    before,
  );
});

// Rows merge in chunks, so a second batch needs more rows than one chunk holds.
const twoChunks = Array.from({ length: IMPORT_CHUNK_ROWS + 1 }, (_, i) => ({
  id: String(i).padStart(4, "0"),
  text: `row ${i}`,
}));
it("import-makes-fewer-driver-calls-than-rows", async () => {
  // Each driver call clones its message to the SQLite worker; a large import
  // once made about six calls per row and its memory grew with that count.
  const f = await fixture();
  const rows = IMPORT_CHUNK_ROWS * 3;
  f.setValues(
    Array.from({ length: rows }, (_, i) => ({ id: `r${i}`, text: "x" })),
  );
  let calls = 0;
  const { query, batch } = f.db;
  f.db.query = (...args: Parameters<typeof query>) => (calls++, query(...args));
  f.db.batch = (...args: Parameters<typeof batch>) => (calls++, batch(...args));
  expect((await f.run()).kind).toBe("imported");
  expect(calls).toBeLessThan(rows / 2);
  expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
    { n: rows },
  ]);
});
it("a seed of about three MiB merges in one batch, not one per 64 rows", async () => {
  // Every merge batch pays a transaction, a snapshot lookup and the writer's
  // checkpoint pass: a seed split at 64 rows paid them 24 times for these rows.
  const f = await fixture();
  const rows = 1500;
  const text = "x".repeat(2000);
  f.setValues(Array.from({ length: rows }, (_, i) => ({ id: `r${i}`, text })));
  const batch = f.db.batch.bind(f.db);
  let merges = 0;
  f.db.batch = async (statements) => {
    if (statements.some((s) => s.sql.startsWith("INSERT INTO records")))
      merges++;
    return batch(statements);
  };
  expect((await f.run()).kind).toBe("imported");
  // One batch for the rows and the closing merge that carries the receipt.
  expect(merges).toBeLessThanOrEqual(2);
  expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
    { n: rows },
  ]);
});
it("import-crash-resume-idempotent", async () => {
  const f = await fixture();
  f.setValues(twoChunks);
  const batch = f.db.batch.bind(f.db);
  let merges = 0;
  f.db.batch = async (statements) => {
    if (
      statements.some((s) => s.sql.startsWith("INSERT INTO records")) &&
      ++merges === 2
    )
      throw new Error("crash");
    return batch(statements);
  };
  await expect(f.run()).rejects.toThrow("crash");
  expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
    { n: IMPORT_CHUNK_ROWS },
  ]);
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
  f.db.batch = batch;
  expect((await f.run()).kind).toBe("imported");
  expect(await f.db.query("SELECT count(*) AS n FROM record_changes")).toEqual([
    { n: IMPORT_CHUNK_ROWS + 1 },
  ]);
  expect(await f.db.query("SELECT highest_seq FROM import_ledger")).toEqual([
    { highest_seq: IMPORT_CHUNK_ROWS + 1 },
  ]);
});
it("import-delete-between-batches-refuses", async () => {
  const f = await fixture();
  f.setValues(twoChunks);
  const batch = f.db.batch.bind(f.db);
  let deleted = false;
  f.db.batch = async (statements) => {
    const result = await batch(statements);
    if (
      !deleted &&
      statements.some((s) => s.sql.startsWith("INSERT INTO records"))
    ) {
      deleted = true;
      await batch([
        { sql: "INSERT INTO delete_intents VALUES ('fixture','delete','{}')" },
      ]);
    }
    return result;
  };
  expect(await f.run()).toEqual({
    kind: "refused",
    reason: "connection_deleted",
  });
  expect(await f.db.query("SELECT count(*) AS n FROM record_changes")).toEqual([
    { n: IMPORT_CHUNK_ROWS },
  ]);
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
});
it("import-source-revision-changed-refuses", async () => {
  const f = await fixture();
  let passes = 0;
  f.source.records = async function* () {
    if (++passes > 1) throw new Error("source_changed");
    yield { id: "a" };
  };
  expect(await f.run()).toEqual({ kind: "refused", reason: "source_changed" });
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
});

it("import-owner-network-unknown-and-exclusions-refuse", async () => {
  for (const field of ["owner", "network"] as const) {
    const f = await fixture();
    expect(
      await importLegacySource(f.deps, f.ledger, {
        ...f.source,
        [field]: "other",
      }),
    ).toEqual({ kind: "refused", reason: "owner_mismatch" });
    expect(await f.db.query("SELECT * FROM records")).toEqual([]);
  }
  const f = await fixture();
  expect(
    await importLegacySource(f.deps, f.ledger, {
      ...f.source,
      target: { ...f.source.target, connectionId: "unknown" },
    }),
  ).toEqual({ kind: "refused", reason: "unknown_control" });
  expect(
    await importLegacySource(f.deps, f.ledger, {
      ...f.source,
      exclusions: [{ reason: "unmapped", rows: 1 }],
    }),
  ).toEqual({ kind: "refused", reason: "invalid_record" });
  expect(f.unused).not.toHaveBeenCalled();
});
it("import-stream-delete-refuses", async () => {
  const f = await fixture();
  await f.run();
  await f.db.batch([
    {
      sql: "UPDATE stream_state SET last_delete_version = 1",
    },
  ]);
  expect(await f.run()).toEqual({
    kind: "refused",
    reason: "connection_deleted",
  });
});
it("import-atomic-final-receipt-failure-is-retryable", async () => {
  const f = await fixture();
  const statements = f.ledger.statements;
  f.ledger.statements = (receipt) => [
    ...statements(receipt),
    { sql: "INSERT INTO write_ctx (id, origin) VALUES (1, 'import')" },
  ];
  await expect(f.run()).rejects.toThrow();
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
  expect(await f.db.query("SELECT origin FROM write_ctx")).toEqual([
    { origin: "local" },
  ]);
  f.ledger.statements = statements;
  expect((await f.run()).kind).toBe("imported");
  expect(await f.db.query("SELECT count(*) AS n FROM record_changes")).toEqual([
    { n: 2 },
  ]);
});
it("import-reopen-replay-preserves-receipt-and-sequence", async () => {
  const dir = mkdtempSync(join(process.cwd(), ".legacy-import-test-"));
  dirs.push(dir);
  const path = join(dir, "db.sqlite");
  const first = await fixture(path);
  await first.run();
  await first.db.close();
  dbs.splice(dbs.indexOf(first.db), 1);
  const reopened = await fixture(path);
  expect((await reopened.run()).kind).toBe("already-imported");
  expect(
    await reopened.db.query("SELECT highest_seq FROM import_ledger"),
  ).toEqual([{ highest_seq: 2 }]);
  expect(
    await reopened.db.query("SELECT count(*) AS n FROM record_changes"),
  ).toEqual([{ n: 2 }]);
});
it("import-conflicting-duplicates-refuse-and-identical-deduplicate", async () => {
  const f = await fixture();
  f.setValues([
    { id: "a", value: 1 },
    { id: "a", value: 2 },
  ]);
  expect(await f.run()).toEqual({ kind: "refused", reason: "invalid_record" });
  expect(await f.db.query("SELECT * FROM records")).toEqual([]);
  f.setValues([
    { id: "a", value: 1 },
    { id: "a", value: 1 },
  ]);
  expect((await f.run()).kind).toBe("imported");
  expect(await f.db.query("SELECT rows FROM import_ledger")).toEqual([
    { rows: 1 },
  ]);
});
it("import-quarantines-bad-keys-per-row-and-imports-the-rest", async () => {
  const f = await fixture();
  const good = Array.from({ length: 99 }, (_, i) => ({
    id: `k${i}`,
    n: i,
  }));
  f.setValues([
    ...good.slice(0, 50),
    { n: "no key field" },
    ...good.slice(50),
    null,
    { id: null },
    { id: { nested: 1 } },
    { id: Number.NaN },
  ] as Record<string, unknown>[]);
  const result = await f.run();
  expect(result).toMatchObject({
    kind: "imported",
    quarantine: {
      missing_key_field: 1,
      not_an_object: 1,
      bad_key_value: 3,
    },
  });
  expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
    { n: 99 },
  ]);
  const [ledger] = await f.db.query<{ rows: number; reason: string }>(
    "SELECT rows, reason FROM import_ledger",
  );
  expect(ledger.rows).toBe(99);
  expect(receiptOutcomes(ledger.reason)).toEqual({
    blocked: 0,
    quarantined: {
      bad_key_value: 3,
      missing_key_field: 1,
      not_an_object: 1,
    },
  });
  // The same rows again add nothing and still report what was left out.
  expect(await f.run()).toMatchObject({
    kind: "already-imported",
    quarantine: { bad_key_value: 3 },
  });
});
it("import-transaction-fence-closes-check-commit-race", async () => {
  const f = await fixture();
  const batch = f.db.batch.bind(f.db);
  let changed = false;
  f.db.batch = async (statements) => {
    if (
      !changed &&
      statements.some((s) => s.sql.startsWith("INSERT INTO records"))
    ) {
      changed = true;
      await batch([
        { sql: "UPDATE connections SET control_state = 'deleted'" },
      ]);
    }
    return batch(statements);
  };
  expect(await f.run()).toEqual({
    kind: "refused",
    reason: "connection_deleted",
  });
  expect(await f.db.query("SELECT * FROM records")).toEqual([]);
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
});
it("refuses an import landing when a delete advances its epoch", async () => {
  const f = await fixture();
  const batch = f.db.batch.bind(f.db);
  let changed = false;
  f.db.batch = async (statements) => {
    if (
      !changed &&
      statements.some((s) => s.sql.startsWith("INSERT INTO records"))
    ) {
      changed = true;
      await batch([
        {
          sql: "INSERT INTO connector_delete_epochs(connector,epoch,delete_id) VALUES ('fixture',1,'delete')",
        },
      ]);
    }
    return batch(statements);
  };
  expect(await f.run()).toEqual({
    kind: "refused",
    reason: "connection_deleted",
  });
  expect(changed).toBe(true);
  expect(await f.db.query("SELECT * FROM records")).toEqual([]);
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
});
it("keeps an unfinished import's epoch through a restart", async () => {
  mkdirSync(join(homedir(), ".tmp"), { recursive: true });
  const dir = mkdtempSync(join(homedir(), ".tmp", "import-delete-epoch-"));
  dirs.push(dir);
  const path = join(dir, "local.sqlite");
  const first = await fixture(path);
  const batch = first.db.batch.bind(first.db);
  let stopped = false;
  first.db.batch = async (statements) => {
    if (
      !stopped &&
      statements.some((s) => s.sql.startsWith("INSERT INTO records"))
    ) {
      stopped = true;
      throw new Error("interrupted");
    }
    return batch(statements);
  };
  await expect(first.run()).rejects.toThrow("interrupted");
  await batch([
    {
      sql: "INSERT INTO connector_delete_epochs(connector,epoch,delete_id) VALUES ('fixture',1,'delete')",
    },
  ]);
  await first.db.close();
  dbs.splice(dbs.indexOf(first.db), 1);
  const reopened = await fixture(path);
  expect(await reopened.run()).toEqual({
    kind: "refused",
    reason: "connection_deleted",
  });
  expect(await reopened.db.query("SELECT * FROM records")).toEqual([]);
});
it("does not fence an import for another connector", async () => {
  const f = await fixture();
  const batch = f.db.batch.bind(f.db);
  let changed = false;
  f.db.batch = async (statements) => {
    if (
      !changed &&
      statements.some((s) => s.sql.startsWith("INSERT INTO records"))
    ) {
      changed = true;
      await batch([
        {
          sql: "INSERT INTO connector_delete_epochs(connector,epoch,delete_id) VALUES ('other',1,'delete')",
        },
      ]);
    }
    return batch(statements);
  };
  expect((await f.run()).kind).toBe("imported");
  expect(changed).toBe(true);
});
it("import-declaration-drift-refuses", async () => {
  const f = await fixture();
  await f.run();
  const changed = {
    ...f.source,
    target: { ...f.source.target, primaryKey: ["other"] },
  };
  f.setValues([{ id: "c", other: "new" }]);
  expect(await importLegacySource(f.deps, f.ledger, changed)).toEqual({
    kind: "refused",
    reason: "invalid_record",
  });
  expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
    { n: 2 },
  ]);
});
it.each([
  ["append_only", "mutable_state"],
  ["mutable_state", "append_only"],
] as const)(
  "an unfinished import of an %s stream finishes once the stream is %s",
  async (before, after) => {
    const f = await fixture();
    f.setValues(twoChunks);
    const as = (semantics: "mutable_state" | "append_only") => ({
      ...f.source,
      target: { ...f.source.target, semantics },
    });
    const batch = f.db.batch.bind(f.db);
    let merges = 0;
    f.db.batch = async (statements) => {
      if (
        statements.some((s) => s.sql.startsWith("INSERT INTO records")) &&
        ++merges === 2
      )
        throw new Error("crash");
      return batch(statements);
    };
    await expect(
      importLegacySource(f.deps, f.ledger, as(before)),
    ).rejects.toThrow("crash");
    f.db.batch = batch;
    // A row written since then wins over the old copy of it.
    const [live] = await f.db.query<{ record_key: string }>(
      "SELECT record_key FROM records ORDER BY record_key LIMIT 1",
    );
    await f.db.batch([
      {
        sql: "UPDATE records SET body = '{\"live\":true}', body_sha256 = 'live', stamp_o = 9, stamp_r = 'run' WHERE record_key = ?",
        params: [live!.record_key],
      },
    ]);
    const result = await importLegacySource(f.deps, f.ledger, as(after));
    expect(result).toMatchObject({ kind: "imported", blocked: 1 });
    expect(await f.db.query("SELECT count(*) AS n FROM records")).toEqual([
      { n: IMPORT_CHUNK_ROWS + 1 },
    ]);
    expect(
      await f.db.query(
        "SELECT body, stamp_r FROM records WHERE record_key = ?",
        [live!.record_key],
      ),
    ).toEqual([{ body: '{"live":true}', stamp_r: "run" }]);
    expect(
      await f.ledger.get("fixture-revision", "connection", "items"),
    ).toMatchObject({
      state: "imported",
      rows: IMPORT_CHUNK_ROWS + 1,
    });
  },
);
it("import-typed-key-collision-refuses", async () => {
  const f = await fixture();
  f.setValues([{ id: 1 }, { id: "1" }]);
  expect(await f.run()).toEqual({ kind: "refused", reason: "invalid_record" });
  expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
});

it("import-independent-key-body-and-fingerprint-oracle", async () => {
  const f = await fixture();
  const result = await f.run();
  const hash = (text: string) =>
    createHash("sha256").update(text).digest("hex");
  const expected = [
    { record_key: "a", body: '{"id":"a","text":"one"}' },
    { record_key: "b", body: '{"id":"b","text":"two"}' },
  ]
    .map((row) => ({
      ...row,
      pk_hash: hash(JSON.stringify([row.record_key])),
      body_sha256: hash(row.body),
    }))
    .sort((a, b) => (a.pk_hash < b.pk_hash ? -1 : 1));
  expect(
    await f.db.query(
      "SELECT record_key, body, pk_hash, body_sha256 FROM records ORDER BY pk_hash",
    ),
  ).toEqual(expected);
  const digest = createHash("sha256");
  for (const row of expected)
    for (const value of [row.pk_hash, row.body_sha256])
      digest.update(Buffer.from([0, 0, 0, 64])).update(value, "ascii");
  expect(result).toMatchObject({
    receipt: { rows: 2, fingerprint: digest.digest("hex") },
  });
});
it("import-preserves-unrelated-operation-staging", async () => {
  const f = await fixture();
  await f.db.batch([
    {
      sql: "INSERT INTO incoming (op, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256, first_o) VALUES ('unrelated','elsewhere','hash','key',1,'run','{}','body-hash',NULL)",
    },
  ]);
  await f.run();
  expect(await f.db.query("SELECT op FROM incoming")).toEqual([
    { op: "unrelated" },
  ]);
  expect(await f.db.query("SELECT * FROM import_snapshot")).toEqual([]);
});
it("does not retain source bodies in the fingerprint stage", async () => {
  const f = await fixture();
  const batch = f.db.batch.bind(f.db);
  f.db.batch = async (statements) => {
    for (const statement of statements.filter((s) =>
      s.sql.startsWith("INSERT OR IGNORE INTO import_snapshot"),
    ))
      expect(
        statement.params?.some(
          (p) => typeof p === "string" && p.includes('"text"'),
        ),
      ).toBe(false);
    return batch(statements);
  };
  expect((await f.run()).kind).toBe("imported");
});

it.each([
  [
    "changed",
    [
      { id: "a", text: "changed" },
      { id: "b", text: "two" },
    ],
  ],
  ["missing", [{ id: "a", text: "one" }]],
  ["added", [{ id: "a", text: "one" }, { id: "b", text: "two" }, { id: "c" }]],
] as const)(
  "import replay rejects %s rows without a receipt",
  async (_name, replay) => {
    const f = await fixture();
    let pass = 0;
    f.source.records = async function* () {
      yield* ++pass === 1
        ? [
            { id: "a", text: "one" },
            { id: "b", text: "two" },
          ]
        : replay;
    };
    expect(await f.run()).toEqual({
      kind: "refused",
      reason: "source_changed",
    });
    expect(await f.db.query("SELECT * FROM import_ledger")).toEqual([]);
  },
);
it("import replay accepts reordered and repeated identical rows", async () => {
  const f = await fixture();
  let pass = 0;
  const values = [
    { id: "a", text: "one" },
    { id: "b", text: "two" },
  ];
  f.source.records = async function* () {
    yield* ++pass === 1 ? values : [values[1]!, values[0]!, values[1]!];
  };
  expect(await f.run()).toMatchObject({
    kind: "imported",
    receipt: { rows: 2 },
  });
  expect(await f.db.query("SELECT count(*) AS n FROM record_changes")).toEqual([
    { n: 2 },
  ]);
});

it("import accepts a collection floor without treating it as a delete", async () => {
  const f = await fixture();
  await f.run();
  await f.db.batch([
    {
      sql: "UPDATE stream_state SET floor_version = '1', floor_o = 1000, floor_r = 'real-run'",
    },
  ]);
  expect((await f.run()).kind).toBe("already-imported");
});

it("an import wakes publish once when it imports, once on replay, and never on a refusal", async () => {
  const f = await fixture();
  const wake = vi.fn();
  Object.assign(f.deps, { recordsCommitted: wake });
  // More rows than one chunk: a wake per chunk would be more than one.
  f.setValues(
    Array.from({ length: IMPORT_CHUNK_ROWS * 2 + 1 }, (_, i) => ({
      id: `row-${i}`,
    })),
  );
  expect((await f.run()).kind).toBe("imported");
  expect(wake).toHaveBeenCalledTimes(1);
  expect((await f.run()).kind).toBe("already-imported");
  expect(wake).toHaveBeenCalledTimes(2);
  Object.assign(f.source, { owner: "0xdef" });
  expect((await f.run()).kind).toBe("refused");
  expect(wake).toHaveBeenCalledTimes(2);
});

it("a committed legacy import still wakes publishing when both result count reads fail", async () => {
  const f = await fixture();
  const wake = vi.fn();
  const warn = vi.fn();
  Object.assign(f.deps, {
    recordsCommitted: wake,
    logger: { info() {}, warn },
  });
  const query = f.db.query.bind(f.db);
  let countReads = 0;
  const spy = vi
    .spyOn(f.db, "query")
    .mockImplementation(async (sql, params) => {
      if (
        sql.startsWith("SELECT count(*) AS n FROM log_tombstones WHERE") &&
        ++countReads > 1
      ) {
        expect(await query("SELECT highest_seq FROM import_ledger")).toEqual([
          { highest_seq: 2 },
        ]);
        throw new Error("fixture count unavailable after commit");
      }
      return query(sql, params);
    });
  try {
    expect(await f.run()).toMatchObject({ kind: "imported", tombstoned: null });
    expect(countReads).toBe(3);
  } finally {
    spy.mockRestore();
  }
  expect(await f.db.query("SELECT highest_seq FROM import_ledger")).toEqual([
    { highest_seq: 2 },
  ]);
  expect(
    await f.db.query("SELECT record_key FROM records ORDER BY record_key"),
  ).toEqual([{ record_key: "a" }, { record_key: "b" }]);
  expect(wake).toHaveBeenCalledTimes(1);
  expect(warn).toHaveBeenCalledTimes(1);
});

it("wakes publishing when scratch cleanup fails after commit", async () => {
  const f = await fixture();
  const wake = vi.fn();
  Object.assign(f.deps, { recordsCommitted: wake });
  const batch = f.db.batch.bind(f.db);
  let cleanupFailures = 0;
  f.db.batch = async (...args: Parameters<typeof batch>) => {
    if (
      cleanupFailures === 0 &&
      args[0].length === 1 &&
      args[0][0]?.sql === "DELETE FROM incoming WHERE op = ?"
    ) {
      cleanupFailures += 1;
      throw new Error("scratch cleanup unavailable");
    }
    return batch(...args);
  };

  await expect(f.run()).resolves.toMatchObject({ kind: "imported" });
  expect(cleanupFailures).toBe(1);
  expect(wake).toHaveBeenCalledTimes(1);
  expect(await f.db.query("SELECT * FROM import_ledger")).toHaveLength(1);
  expect((await f.run()).kind).toBe("already-imported");
  expect(wake).toHaveBeenCalledTimes(2);
});

it("a publish wake that throws does not fail the import", async () => {
  const f = await fixture();
  const warn = vi.fn();
  Object.assign(f.deps, {
    logger: { info() {}, warn },
    recordsCommitted: () => {
      throw new Error("no manager");
    },
  });
  expect((await f.run()).kind).toBe("imported");
  expect(await f.db.query("SELECT record_key FROM records")).toHaveLength(2);
  expect(warn).toHaveBeenCalledTimes(1);
});
