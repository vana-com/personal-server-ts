import { afterEach, expect, it } from "vitest";
import {
  isKeyPieces,
  keyPieceName,
  segmentBlobName,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { compactLog } from "../../../core/src/localdb/log-compact.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import { readLogState } from "../../../core/src/localdb/log-state.js";
import { phoneKeyPieceBudget } from "../../../core/src/localdb/log-key-pieces.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import {
  frameLimited,
  SQL_FRAME_BYTES,
} from "./frame-limited-driver.test-utils.js";
import {
  LOG,
  CONTROL,
  CONNECTION_ID,
  CONNECTOR,
  publishFixtureSegment,
  tempDbFile,
  closeWorldDrivers,
  idHash,
  sName,
  world,
  replicaLogFixture,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const size = 17 * 1024 * 1024;
const keyPieceBudget = phoneKeyPieceBudget(32 * 1024 * 1024);

it("replicates two 17 MiB keys in each batch, staging one large value at a time", async () => {
  const phone = frameLimited(openBetterSqlite3(":memory:"));
  const fixture = await world({
    streams: 1,
    database: (id) => (id === "reader" ? phone : openBetterSqlite3(":memory:")),
  });
  const { replication, evidence, segmentAt } = replicaLogFixture(fixture);
  const writer = await fixture.device("writer", {
    keyPieceBudget,
    replication,
  });
  const stageWrites: number[] = [];
  const reader = await fixture.device("reader", {
    keyPieceBudget,
    replication: evidence,
    batch(statements, commit) {
      const staged = statements.filter(({ sql }) =>
        sql.includes("INSERT INTO log_apply_payloads"),
      );
      if (staged.length) stageWrites.push(staged.length);
      return commit(statements);
    },
  });
  const stream = sName(0);
  const ids = ["a".repeat(size), "b".repeat(size)];
  const hashes = (await Promise.all(ids.map(idHash))).sort();
  const wanted = hashes.map((pk_hash) => ({ pk_hash }));

  await writer.run(
    "upsert",
    ids.map((id) => ({ stream, id })),
    {
      full: false,
      observedAt: 1100,
    },
  );
  await writer.cycle();
  const first = await segmentAt(1);
  expect(first.operations).toHaveLength(2);
  expect(
    first.operations.every(
      (op) => op.kind === "upsert-ref" && op.keyRef !== undefined,
    ),
  ).toBe(true);
  await reader.cycle();
  expect(await reader.position()).toBe(1);
  expect(
    await reader.db.query("SELECT pk_hash FROM records ORDER BY pk_hash"),
  ).toEqual(wanted);
  expect(stageWrites).toEqual([1, 1]);

  await writer.run(
    "delete",
    ids.map((id) => ({ stream, id, remove: true })),
    {
      full: false,
      observedAt: 1200,
    },
  );
  await writer.cycle();
  const last = await segmentAt(2);
  expect(last.operations).toHaveLength(2);
  const second = last.operations[1]!;
  if (second.kind !== "delete" || !isKeyPieces(second.key))
    throw new Error("test requires a deletion that carries key pieces");
  const key = `${LOG}/${keyPieceName(second.key.pieces[0]![0])}`;
  const piece = (await fixture.innerBlobs.get(key))!;
  expect(fixture.innerBlobs.delete(key)).toBe(true);
  const missing = await reader.sync.cycle();
  expect(missing.connections[0]?.error).toMatch(/missing typed key piece/);
  expect(await reader.position()).toBe(1);
  expect(
    await reader.db.query("SELECT pk_hash FROM records ORDER BY pk_hash"),
  ).toEqual(wanted);
  expect(await reader.db.query("SELECT pk_hash FROM log_tombstones")).toEqual(
    [],
  );
  expect(await reader.db.query("SELECT id FROM log_apply_payloads")).toEqual(
    [],
  );

  await fixture.innerBlobs.put(
    key,
    piece.map((byte) => byte ^ 1),
  );
  const replaced = await reader.sync.cycle();
  expect(replaced.connections[0]?.error).toMatch(/piece digest/);
  expect(await reader.position()).toBe(1);

  await fixture.innerBlobs.put(key, piece);
  stageWrites.length = 0;
  await reader.cycle();
  expect(await reader.position()).toBe(2);
  expect(await reader.db.query("SELECT pk_hash FROM records")).toEqual([]);
  expect(
    await reader.db.query(
      "SELECT pk_hash FROM log_tombstones ORDER BY pk_hash",
    ),
  ).toEqual(wanted);
  expect(await reader.db.query("SELECT id FROM log_apply_payloads")).toEqual(
    [],
  );
  expect(stageWrites).toEqual([1, 1]);
  expect(phone.frames.largestRequest).toBeLessThan(SQL_FRAME_BYTES);
  expect(phone.frames.largestReply).toBeLessThan(SQL_FRAME_BYTES);
}, 90_000);

it("reopens two compacted bases with large deletion and omission locators", async () => {
  const fixture = await world({ streams: 1 });
  const source = await world({ streams: 1 });
  const { replication, segmentAt } = replicaLogFixture(source);
  const writer = await source.device("writer", {
    keyPieceBudget,
    replication,
  });
  const offline = await fixture.device("offline", {
    keyPieceBudget,
    dbFile: tempDbFile(),
  });
  const stream = sName(0);
  const deleted = "d".repeat(size);
  const omitted = "o".repeat(size);
  const wanted = [
    { pk_hash: await idHash(deleted), bytes: size, rank: 2 },
    { pk_hash: await idHash(omitted), bytes: size, rank: 0 },
  ].sort((a, b) => a.pk_hash.localeCompare(b.pk_hash));

  await writer.run(
    "seed",
    [
      { stream, id: omitted },
      { stream, id: "keep" },
    ],
    { observedAt: 1100 },
  );
  await writer.cycle();

  await writer.run("delete", [{ stream, id: deleted, remove: true }], {
    full: false,
    observedAt: 1200,
  });
  await writer.cycle();
  await writer.run("refresh", [{ stream, id: "keep" }], { observedAt: 1300 });
  await writer.cycle();
  // The legacy reader still accepts historical format-4 fixtures. Reuse the
  // replicated writer's verified wire entries with legacy log declarations.
  fixture.gateway.write(CONTROL, source.gateway.versions.get(CONTROL)![0]!);
  for (const name of source.innerBlobs.keys()) {
    if (name.startsWith(`${LOG}/v-`) || name.startsWith(`${LOG}/k-`))
      await fixture.innerBlobs.put(name, (await source.innerBlobs.get(name))!);
  }
  for (const position of [1, 2, 3]) {
    await publishFixtureSegment(fixture, await segmentAt(position));
    if (position === 1) await offline.cycle();
  }
  const compactor = await fixture.device("compactor", { keyPieceBudget });
  await compactor.cycle();

  const checkpoint = async () => {
    const log = await readLogState(compactor.deps, CONNECTION_ID);
    const head = (await fixture.segments()).get(log.position)!;
    const spool = openSpool(compactor.db, CONNECTION_ID);
    try {
      const plan = await compactLog(
        compactor.deps,
        {
          connectionId: CONNECTION_ID,
          connector: CONNECTOR,
          ns: "",
          generation: head.generation,
          keyCheck: head.keyCheck,
          scope: LOG,
          log,
        },
        spool,
      );
      for (const object of plan.objects)
        await fixture.innerBlobs.put(
          `${LOG}/${object.name}`,
          await object.read(),
        );
      await publishFixtureSegment(fixture, {
        ...head,
        base: log.position,
        position: log.position + 1,
        snapshot: plan.snapshot,
        refs: [],
        operations: [],
      });
      await compactor.cycle();
      const installed = (await fixture.segments()).get(log.position + 1)!;
      return (await fixture.snapshotParts(installed)).flatMap(
        (part) => part.entries,
      );
    } finally {
      await spool.discard();
    }
  };
  const first = await checkpoint();
  const second = await checkpoint();
  const deletions = second.filter(
    (entry) => entry.kind === "delete" || entry.kind === "omitted",
  );
  expect(deletions).toHaveLength(2);
  expect(deletions.every((entry) => isKeyPieces(entry.key))).toBe(true);
  expect(second).toEqual(first);

  const oldSegments = [...(await fixture.segments()).keys()].filter(
    (position) => position < 5,
  );
  const oldNames = new Set(
    oldSegments.map(
      (position) =>
        `${LOG}/${segmentBlobName(fixture.gateway.versions.get(LOG)![position - 1]!.dataHash)}`,
    ),
  );
  const newPeer = await fixture.device("cold", {
    keyPieceBudget,
    dbFile: tempDbFile(),
    async beforeGet(key) {
      if (oldNames.has(key))
        throw new Error("prefix intentionally unavailable");
    },
  });
  await newPeer.cycle();
  await offline.cycle();
  const cold = await newPeer.restart();
  const returning = await offline.restart();
  for (const peer of [cold, returning]) {
    expect((await readLogState(peer.deps, CONNECTION_ID)).position).toBe(5);
    expect(await peer.db.query("SELECT body FROM records")).toEqual([
      { body: '{"id":"keep"}' },
    ]);
    expect(
      await peer.db.query(
        "SELECT pk_hash, length(record_key) AS bytes, rank FROM log_tombstones ORDER BY pk_hash",
      ),
    ).toEqual(wanted);
  }
}, 90_000);
