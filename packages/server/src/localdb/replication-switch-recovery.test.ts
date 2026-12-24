// A connection's switch to its replicated copy, between the Gateway accepting
// the successor and this device holding its verified genesis view (staged), and
// the ways a publish can wedge behind a failed attempt. The reader always sees
// exactly one complete view.
import { createHash } from "node:crypto";
import { countFencedLogScopes } from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, expect, it } from "vitest";
import { aliasViewCheck } from "../../../core/src/localdb/alias-view.js";
import {
  completePage,
  pinStream,
} from "../../../core/src/localdb/complete-read.js";
import { readAttempt } from "../../../core/src/localdb/log-attempt.js";
import { suppressOwnerRecord } from "../../../core/src/localdb/log-owner-suppression.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { partialPage } from "../../../core/src/localdb/partial-read.js";
import {
  closeWorldDrivers,
  CONNECTOR,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;

/** The legacy connection's complete stream `s0` head, as a read pins it. */
async function legacyHead(device: Fixture["writer"]) {
  const [state] = await device.db.query<{
    head_version: number;
    head_generation: number;
    head_data_hash: string;
  }>(
    "SELECT head_version, head_generation, head_data_hash FROM stream_state WHERE connection_id=? AND stream='s0'",
    [CONTROL],
  );
  return {
    connectionId: CONTROL,
    generation: state!.head_generation,
    stream: "s0",
    version: state!.head_version,
    dataHash: state!.head_data_hash,
  };
}

async function resolved(device: Fixture["writer"], isOwnerView: boolean) {
  const decision = await device.sync.resolver.resolve({
    scope: "pdpp.fixture.s0",
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView,
  });
  if (decision.kind !== "view")
    throw new Error(`read was not served: ${decision.kind}`);
  const body = JSON.parse(await new Response(decision.body).text());
  return (body.data.records as { id: string }[]).map((r) => r.id).sort();
}

it("serves /v1/data reads of a connection from its legacy view while the successor is staged, then from the successor", async () => {
  const { writer } = await cutoverFixture();
  await writer.run("basis", [
    { stream: "s0", id: "a" },
    { stream: "s0", id: "b" },
  ]);
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  expect(
    await writer.db.query(
      "SELECT published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ published: 0 }]);

  // Staged: the legacy row is write-fenced, yet every read guard accepts it.
  const head = await legacyHead(writer);
  const pin = await pinStream(writer.db, CONTROL, "s0");
  const [complete] = await writer.db.query<{ ok: number }>(
    completePage(head, pin, undefined).sql,
    completePage(head, pin, undefined).params,
  );
  expect(complete?.ok).toBe(1);
  const partial = partialPage(head, undefined);
  expect(
    (await writer.db.query<{ ok: number }>(partial.sql, partial.params))[0]?.ok,
  ).toBe(1);
  const check = aliasViewCheck(
    writer.db,
    { connection_id: CONTROL, generation: head.generation } as never,
    [
      {
        stream: "s0",
        installed_version: head.version,
        head_data_hash: head.dataHash,
      },
    ] as never,
    new Map([["s0", pin]]),
  );
  expect(await check()).toBe(true);

  expect(
    await writer.db.query(
      "SELECT published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ published: 0 }]);
  // A read applies the genesis first, then serves the successor's view.
  expect(await resolved(writer, true)).toEqual(["a", "b"]);
  expect(
    await writer.db.query(
      "SELECT published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ published: 1 }]);
});

it("fetches an uncached attachment of a staged legacy connection from its legacy storage", async () => {
  const { writer } = await cutoverFixture();
  const bytes = new Uint8Array([2, 7, 1]);
  const blobId = createHash("sha256").update(bytes).digest("hex");
  await writer.run(
    "with-attachment",
    [{ stream: "s0", id: "a", blobId: `sha256:${blobId}` }],
    {
      blob: { hash: blobId, bytes },
    },
  );
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  // A device that holds the record but never fetched the bytes.
  await writer.db.batch([
    { sql: "UPDATE blobs SET bytes=NULL" },
    { sql: "DELETE FROM blob_refs" },
  ]);
  expect([...((await writer.sync.blobs.get(blobId))?.bytes ?? [])]).toEqual([
    ...bytes,
  ]);
});

it("suppresses an owner-deleted record of the connection readers still see while the successor is staged", async () => {
  const { writer } = await cutoverFixture();
  await writer.run("basis", [{ stream: "s0", id: "a" }]);
  await writer.cycle();
  const seed = await writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  const record = await writer.sync.query.getRecord({
    connectionId: CONTROL,
    stream: "s0",
    recordKey: "a",
  });
  if (!record) throw new Error("legacy record is not readable while staged");
  await suppressOwnerRecord(
    writer.deps,
    { connector: CONNECTOR, connectionId: CONTROL },
    record,
  );
  expect(
    await writer.db.query(
      "SELECT stream FROM log_owner_suppression WHERE connection_id=?",
      [CONTROL],
    ),
  ).toEqual([{ stream: "s0" }]);
});

it("takes a withdrawn provisional genesis back out of the read path, so the legacy view is read again", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("basis", [
    { stream: "s0", id: "a" },
    { stream: "s0", id: "b" },
  ]);
  await fx.writer.cycle();
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  fx.awaitingFinality.add(1);
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await peer.sync.cycle();
  await peer.sync.apply();
  const published = () =>
    peer.db.query("SELECT published FROM log_cutovers WHERE legacy_id=?", [
      CONTROL,
    ]);
  // The peer serves the provisionally accepted genesis.
  expect(await published()).toEqual([{ published: 1 }]);
  expect(await resolved(peer, true)).toEqual(["a", "b"]);

  // The seed writer is revoked before the genesis is final: its preview goes.
  fx.authority.revoked = true;
  await peer.sync.apply();
  expect(
    await peer.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);
  // No genesis view stands: the legacy view is the one complete view.
  expect(await published()).toEqual([{ published: 0 }]);
  expect(await resolved(peer, true)).toEqual(["a", "b"]);
  expect(
    await peer.sync.query.getRecord({
      connectionId: CONTROL,
      stream: "s0",
      recordKey: "a",
    }),
  ).toMatchObject({ recordKey: "a" });
});

it("publishes an owner delete first when the Gateway marked the retained attempt failed", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await fx.writer.sync.apply();
  fx.failed.add(2);
  await fx.writer.run(
    "pending",
    ["doomed", "kept"].map((id) => ({ stream: "s0", id })),
    { full: false },
  );
  await publishLog(fx.writer.deps, seed.lifetime);
  const retained = (await readAttempt(fx.writer.db, seed.lifetime))!;
  expect(retained.position).toBe(2);
  const record = await fx.writer.sync.ownerRecords.getRecord({
    connectionId: seed.lifetime,
    stream: "s0",
    recordKey: "doomed",
  });
  if (!record) throw new Error("Pending record is not visible to its owner");
  await suppressOwnerRecord(
    fx.writer.deps,
    { connector: CONNECTOR, connectionId: seed.lifetime },
    record,
  );

  // The slot is empty and the receipt is retryable: the delete goes first.
  await publishLog(fx.writer.deps, seed.lifetime);
  const sent = fx.sends.at(-1)!;
  expect(sent.attemptId).not.toBe(retained.attemptId);
  expect(sent.suppressionCount).toBe(1);
  await fx.writer.sync.apply();
  expect(
    (
      await fx.writer.db.query<{ record_key: string }>(
        "SELECT record_key FROM log_final_records WHERE connection_id=? ORDER BY record_key",
        [seed.lifetime],
      )
    ).map((row) => row.record_key),
  ).toEqual(["base", "kept"]);
});

it("refuses a seed the Gateway says can never fit its lock budget, and plans a fresh one next time", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  fx.lockLimited.add(1);
  await expect(
    fx.writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).resolves.toEqual({ kind: "refused", code: "gateway-refused" });
  expect(await readAttempt(fx.writer.db, CONTROL)).toBeNull();
  expect(fx.sends).toHaveLength(1);
  await expect(
    fx.writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).resolves.toMatchObject({ kind: "activated" });
});

it("locks the same scopes for a replicated append whatever number of records it carries", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await fx.writer.sync.apply();
  await fx.writer.run(
    "many",
    Array.from({ length: 200 }, (_, i) => ({ stream: "s0", id: `k${i}` })),
    { full: false },
  );
  await publishLog(fx.writer.deps, seed.lifetime);
  const { request } = fx.sends.at(-1)!;
  // One log row, fencing no stream row: more records cannot raise the lock
  // count, so splitting a group could not cure a 422 `batch_lock_limit`.
  expect(request.rows).toHaveLength(1);
  expect(countFencedLogScopes(request.rows, () => false)).toBe(0);
});
