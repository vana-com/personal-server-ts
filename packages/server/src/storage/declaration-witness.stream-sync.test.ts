import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { openLocalDb } from "@opendatalabs/personal-server-ts-core/localdb";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { openBetterSqlite3 } from "../localdb/better-sqlite3-driver.js";
import { localDatabaseFile } from "../localdb/database-file.js";
import { runDeclarationWitness } from "./declaration-witness.js";
import { createSqliteRecordStore } from "./pdpp-records-sqlite-store.js";

// An account switched to stream sync keeps its records in the stream-sync
// database, not in index.db. The witness must read the store the server reads.
const owner = "0x" + "ab".repeat(20);
const sourceId = "https://example.test/source";
const connector = "example-live";
const sibling = "example-export";
const stream = "messages";
const gateway = { url: "https://gateway.example.test", chainId: 14800 };
const network = `vana:${gateway.chainId}:${gateway.url}`;
const nextSchema = {
  type: "object",
  properties: { id: { type: "string" }, count: { type: "integer" } },
  required: ["id", "count"],
  additionalProperties: false,
};
/** A schema no stored record can satisfy. */
const rejectsEveryRecord = { not: {} };

let root: string;
const dbPath = () => join(root, "index.db");

function setMode(answer: "on" | "off" | null, raw?: string): void {
  const dir = join(root, "account-mode");
  mkdirSync(dir, { recursive: true });
  const file = join(dir, `${owner}.json`);
  if (answer === null && raw === undefined) {
    rmSync(file, { force: true });
    return;
  }
  writeFileSync(
    file,
    raw ?? JSON.stringify({ answer, generation: 0, receivedAt: 0 }),
  );
}

function seedDeclarations(): void {
  const db = new Database(join(root, "pdpp-declarations.db"));
  try {
    db.exec(`CREATE TABLE pdpp_current_declarations (
      source_id TEXT NOT NULL, version TEXT NOT NULL, digest TEXT NOT NULL,
      snapshot_json TEXT NOT NULL, document TEXT NOT NULL, accepted_at TEXT NOT NULL,
      is_current INTEGER NOT NULL, origin TEXT NOT NULL, PRIMARY KEY (source_id, version))`);
    db.prepare(
      "INSERT INTO pdpp_current_declarations VALUES (?, 'v1', 'digest', ?, '{}', 'now', 1, 'configured')",
    ).run(
      sourceId,
      JSON.stringify({ source_id: sourceId, streams: [{ name: stream }] }),
    );
  } finally {
    db.close();
  }
}

/** An empty PDPP records database, as a switched owner's index.db is. */
function seedLegacyStore(rows = 0): void {
  const db = new Database(dbPath());
  try {
    const store = createSqliteRecordStore(db);
    store.registerConnection({
      instance: "conn_legacy",
      sourceId,
      method: connector,
      label: "",
    });
    const data = Array.from({ length: rows }, (_, i) => ({
      instance: "conn_legacy",
      stream,
      key: `legacy-${i}`,
      data: { id: `legacy-${i}`, count: i },
      emitted_at: "2026-12-01T00:00:00.000Z",
    }));
    store.ingestBatch(
      data,
      () => "mutable_state",
      () => ["id"],
      { method: connector, generation: 1 },
    );
  } finally {
    db.close();
  }
}

type Row = { connector: string; ns?: string; body: unknown; state?: string };

async function seedStreamSync(
  rows: readonly Row[],
  identity: { owner: string; network: string } = { owner, network },
  path = localDatabaseFile(root, owner, network),
  deleteIntents: readonly string[] = [],
): Promise<void> {
  mkdirSync(join(root, "localdb"), { recursive: true });
  const db = await openLocalDb(openBetterSqlite3(path), {
    ...identity,
    deviceId: "0x" + "01".repeat(20),
  });
  try {
    const connections = new Map<string, Row>();
    for (const row of rows)
      connections.set(controlScope(row.connector, row.ns ?? ""), row);
    const statements = [...connections].map(([id, row]) => ({
      sql: "INSERT INTO connections (connection_id, connector, ns, generation, control_state) VALUES (?, ?, ?, 1, ?)",
      params: [id, row.connector, row.ns ?? "", row.state ?? "active"],
    }));
    rows.forEach((row, i) => {
      const body = JSON.stringify(row.body);
      statements.push({
        sql: "INSERT INTO records (connection_id, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256) VALUES (?, ?, ?, ?, 1, 'r', ?, ?)",
        params: [
          controlScope(row.connector, row.ns ?? ""),
          stream,
          createHash("sha256").update(`${i}`).digest("hex"),
          `key-${i}`,
          body,
          createHash("sha256").update(body).digest("hex"),
        ],
      });
    });
    for (const pending of deleteIntents)
      statements.push({
        sql: "INSERT INTO delete_intents (connector, delete_id, intent) VALUES (?, 'd1', '{}')",
        params: [pending],
      });
    await db.batch(statements);
  } finally {
    await db.close();
  }
}

const valid = (n: number, c = connector): Row[] =>
  Array.from({ length: n }, (_, i) => ({
    connector: c,
    body: { id: `${c}-${i}`, count: i },
  }));

const run = (
  overrides: Partial<Parameters<typeof runDeclarationWitness>[0]> = {},
) =>
  runDeclarationWitness({
    dbPath: dbPath(),
    owner,
    serverConfigPath: join(root, "server.json"),
    connectors: [connector, sibling],
    sourceId,
    stream,
    nextSchema,
    pageSize: 1000,
    budgetMs: 60_000,
    ...overrides,
  });

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "witness-stream-sync-"));
  writeFileSync(join(root, "server.json"), JSON.stringify({ gateway }));
  seedDeclarations();
  seedLegacyStore();
  setMode("on");
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("declaration witness for an owner switched to stream sync", () => {
  it("checks every record the stream-sync reader serves, across the source's connectors", async () => {
    await seedStreamSync([...valid(150), ...valid(30, sibling)]);
    await expect(run()).resolves.toEqual({
      verdict: "pass",
      checked: 180,
      store: "stream_sync",
      storeRows: 180,
    });
  });

  it("fails on a record that does not fit, without disclosing its value", async () => {
    const rows = valid(40);
    rows[17] = { connector, body: { id: "x", count: "PRIVATE_VALUE" } };
    await seedStreamSync(rows);
    const result = await run();
    expect(result).toMatchObject({
      verdict: "fail",
      store: "stream_sync",
      storeRows: 40,
      failure: { instancePath: "/count", keyword: "type" },
      connectionHash: createHash("sha256")
        .update(controlScope(connector, ""))
        .digest("hex"),
    });
    expect(JSON.stringify(result)).not.toContain("PRIVATE_VALUE");
  });

  it("never passes a schema that rejects every record while the store holds records", async () => {
    await seedStreamSync(valid(5));
    await expect(
      run({ nextSchema: rejectsEveryRecord }),
    ).resolves.toMatchObject({
      verdict: "fail",
      checked: 1,
      store: "stream_sync",
    });
  });

  it("refuses a pass that checked nothing while the store holds records", async () => {
    // Rows the reader does not serve (an inactive connection) still count.
    await seedStreamSync(valid(3).map((row) => ({ ...row, state: "absent" })));
    await expect(run()).rejects.toMatchObject({ code: "unverifiable_store" });
  });

  it("refuses a pass while a connection it could not read still holds records", async () => {
    // One readable connection passes; a sibling under another key (foreign)
    // holds a record the new schema rejects. The walk cannot read it.
    await seedStreamSync([
      ...valid(3),
      {
        connector,
        ns: "0123456789abcdef",
        state: "foreign",
        body: { id: "x", count: "PRIVATE_VALUE" },
      },
    ]);
    await expect(run()).rejects.toMatchObject({ code: "unverifiable_store" });
  });

  it("does not count a connector whose delete is pending", async () => {
    // A pending delete hides the connector from every reader.
    await seedStreamSync(
      [...valid(3, sibling), ...valid(2)],
      { owner, network },
      localDatabaseFile(root, owner, network),
      [sibling],
    );
    await expect(run()).resolves.toEqual({
      verdict: "pass",
      checked: 2,
      store: "stream_sync",
      storeRows: 2,
    });
  });

  it("passes with checked: 0 only when the store holds no records for the source", async () => {
    await seedStreamSync(valid(4, "unrelated-connector"));
    await expect(run()).resolves.toEqual({
      verdict: "pass",
      checked: 0,
      store: "stream_sync",
      storeRows: 0,
    });
  });

  it("reads the store by the owner's mode, not the empty legacy store", async () => {
    await seedStreamSync(valid(3));
    setMode("off");
    await expect(run()).resolves.toEqual({
      verdict: "pass",
      checked: 0,
      store: "legacy",
      storeRows: 0,
    });
    setMode("on");
    await expect(run()).resolves.toMatchObject({
      checked: 3,
      store: "stream_sync",
    });
  });

  it.each([
    ["no answer", null, undefined],
    ["an unreadable answer", null, "{not json"],
    ["an answer the server does not parse", null, '{"answer":"on"}'],
  ] as const)(
    "is unavailable with %s, even when records exist",
    async (_, answer, raw) => {
      await seedStreamSync(valid(3));
      setMode(answer, raw);
      await expect(run()).rejects.toMatchObject({ code: "mode_unknown" });
    },
  );

  it("is unavailable when the owner's stream-sync database is missing", async () => {
    await expect(run()).rejects.toMatchObject({ code: "missing_database" });
  });

  it("refuses a database that belongs to another owner", async () => {
    await seedStreamSync(valid(3), { owner: "0x" + "ef".repeat(20), network });
    await expect(run()).rejects.toMatchObject({ code: "unverifiable_store" });
  });

  it("reads the database of the network the server config names", async () => {
    // The server config names another gateway: its database is another file.
    await seedStreamSync(valid(3));
    writeFileSync(
      join(root, "server.json"),
      JSON.stringify({ gateway: { ...gateway, chainId: 1480 } }),
    );
    await expect(run()).rejects.toMatchObject({ code: "missing_database" });
  });

  it("requires the source's connectors and declaration source ID", async () => {
    await seedStreamSync(valid(3));
    await expect(run({ connectors: [] })).rejects.toMatchObject({
      code: "invalid_argument",
    });
    await expect(
      run({ sourceId: undefined, sourceKey: "conn_legacy" }),
    ).rejects.toMatchObject({ code: "invalid_argument" });
  });

  it("returns partial, not pass, when the budget runs out", async () => {
    await seedStreamSync(valid(3));
    await expect(run({ budgetMs: 0 })).resolves.toMatchObject({
      verdict: "partial",
      checked: 0,
      store: "stream_sync",
    });
  });

  it("never writes the stream-sync database", async () => {
    await seedStreamSync(valid(3));
    const path = localDatabaseFile(root, owner, network);
    const db = new Database(path);
    db.pragma("wal_checkpoint(TRUNCATE)");
    db.close();
    const before = readFileSync(path);
    await run();
    expect(readFileSync(path).equals(before)).toBe(true);
  });
});

describe("declaration witness for an owner on the legacy store", () => {
  it("never passes a schema that rejects every record while the store holds records", async () => {
    rmSync(dbPath());
    seedLegacyStore(5);
    setMode("off");
    await expect(
      run({ nextSchema: rejectsEveryRecord }),
    ).resolves.toMatchObject({ verdict: "fail", checked: 1, store: "legacy" });
  });
});

describe("declaration witness walk size", () => {
  it("passes a large stream in bounded time", async () => {
    const count = 20_000;
    const padding = "x".repeat(1_900);
    await seedStreamSync(
      Array.from({ length: count }, (_, i) => ({
        connector,
        body: { id: `${i}${padding}`, count: i },
      })),
    );
    const started = performance.now();
    await expect(run()).resolves.toMatchObject({
      verdict: "pass",
      checked: count,
      storeRows: count,
    });
    const elapsed = performance.now() - started;
    // ~2 KB records, as a 215k-row stream of 422 MB holds. Report the rate so
    // a slowdown is visible; the bound leaves room for a loaded machine.
    console.info(
      `witness: ${count} records in ${Math.round(elapsed)} ms (${Math.round((count / elapsed) * 1000)} records/s)`,
    );
    expect(elapsed).toBeLessThan(30_000);
  }, 120_000);
});
