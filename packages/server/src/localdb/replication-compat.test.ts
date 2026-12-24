import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, expect, it } from "vitest";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { LEGACY_READER_VERSION } from "../../../core/src/localdb/reader-floor.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { DEFAULT_KEY_PIECE_BUDGET } from "../../../core/src/localdb/log-key-pieces.js";
import { closeWorldDrivers, world } from "./log-world.test-utils.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const identity = { owner: "0xabc", network: "test", deviceId: "compat" };
const oldCore = process.env.PS_CORE_PUBLISHED_ROOT;
let root: string | undefined;

async function file() {
  root = await mkdtemp(join(tmpdir(), "ps-replication-compat-"));
  return join(root, "data.sqlite");
}

afterEach(closeWorldDrivers);

afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
});

it("keeps the unactivated database at the reader floor of the published packages on repeated opens", async () => {
  const filename = await file();
  for (let attempt = 0; attempt < 2; attempt++) {
    const db = await openLocalDb(openBetterSqlite3(filename), identity, {
      durableReplication: true,
    });
    try {
      expect(await db.query("PRAGMA user_version")).toEqual([
        { user_version: LEGACY_READER_VERSION },
      ]);
      // The new code can still retain an exact attempt without upgrading the
      // reader floor.
      expect(await db.query("SELECT integrity FROM log_attempts")).toEqual([]);
    } finally {
      await db.close();
    }
  }
});

it.skipIf(!oldCore)(
  "reopens and writes the unactivated store with the published package",
  async () => {
    const oldOpenUrl = pathToFileURL(
      join(oldCore!, "dist/localdb/open.js"),
    ).href;
    const old = (await import(oldOpenUrl)) as {
      openLocalDb: typeof openLocalDb;
    };
    const filename = await file();
    const original = await old.openLocalDb(
      openBetterSqlite3(filename),
      identity,
    );
    const write = (db: SqlDriver, id: string) =>
      db.batch([
        {
          sql: "INSERT INTO records(connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256) VALUES ('c','s',?,?,1,'r','{}','hash')",
          params: [id, id],
        },
      ]);
    try {
      await write(original, "before");
    } finally {
      await original.close();
    }
    const next = await openLocalDb(openBetterSqlite3(filename), identity, {
      durableReplication: true,
    });
    try {
      await write(next, "during");
    } finally {
      await next.close();
    }
    const legacy = await old.openLocalDb(openBetterSqlite3(filename), identity);
    try {
      expect(
        await legacy.query("SELECT pk_hash FROM records ORDER BY pk_hash"),
      ).toEqual([{ pk_hash: "before" }, { pk_hash: "during" }]);
      await write(legacy, "after");
      expect(
        await legacy.query("SELECT COUNT(*) AS count FROM records"),
      ).toEqual([{ count: 3 }]);
    } finally {
      await legacy.close();
    }
  },
);

it.skipIf(!oldCore)(
  "reads a new unswitched publication with the published log reader",
  async () => {
    const readerUrl = pathToFileURL(
      join(
        oldCore!,
        "node_modules/@opendatalabs/personal-server-ts-stream-sync/dist/index.js",
      ),
    ).href;
    const legacy = (await import(readerUrl)) as {
      decodeSegment(bytes: Uint8Array): { kind: string };
    };
    const w = await world({ streams: 1 });
    const writer = await w.device("compat-writer", {
      keyPieceBudget: DEFAULT_KEY_PIECE_BUDGET,
    });
    await writer.run("unswitched", [{ stream: "s0", id: "a" }]);
    await writer.cycle();
    const key = (await w.segmentKeys()).get(1);
    expect(key).toBeDefined();
    const segment = await w.innerBlobs.get(key!);
    expect(legacy.decodeSegment(segment!)).toMatchObject({
      kind: "ok",
      segment: { position: 1 },
    });
  },
);
