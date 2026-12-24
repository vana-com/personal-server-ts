// Crash points of the replication publish, cutover and delete models
// (docs/formal/replication-*), written against the code. Each test names the
// model state it pins. States an existing test already proves are mapped in
// docs/formal/CRASH-POINT-TESTS.md, not repeated here.
import { zeroHash } from "viem";
import { afterEach, expect, it } from "vitest";
import {
  attemptRefusal,
  readAttempt,
} from "../../../core/src/localdb/log-attempt.js";
import {
  createGatewayStreamLogWriter,
  createReplyLossFault,
} from "../../../core/src/localdb/log-gateway-writer.js";
import { GatewayPublicationRefusedError } from "../../../core/src/localdb/log-publication-refusal.js";
import type { StreamLogAttempt } from "../../../core/src/localdb/log-replication-evidence.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  CONTROL,
  fixtureEvidence,
  LOG,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

const grantLink = () => ({ connector: CONNECTOR, namespace: "" });

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;

/** A switched connection with a finalized genesis; the next append is position 2. */
async function switched(fx: Fixture) {
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await fx.writer.sync.apply();
  return seed;
}

const position = async (device: { db: Fixture["writer"]["db"] }) =>
  (
    await device.db.query<{ position: number }>(
      "SELECT position FROM log_state WHERE connection_id=?",
      [CONNECTION_ID],
    )
  )[0]?.position ?? 0;

const finalKeys = async (device: Fixture["writer"], lifetime: string) =>
  (
    await device.db.query<{ record_key: string }>(
      "SELECT record_key FROM log_final_records WHERE connection_id=? ORDER BY record_key",
      [lifetime],
    )
  ).map((row) => row.record_key);

it("publish crash after retain, before the sent mark: the restart sends the same attempt once", async () => {
  let crash = false;
  const fx = await cutoverFixture({
    async batch(statements, commit) {
      if (
        crash &&
        statements.some(({ sql }) =>
          sql.startsWith("UPDATE log_attempts SET submitted=1"),
        )
      )
        throw new Error("process killed before the sent mark");
      return commit(statements);
    },
  });
  const seed = await switched(fx);
  await fx.writer.run("pending", [{ stream: "s0", id: "kept" }], {
    full: false,
  });
  crash = true;
  await expect(publishLog(fx.writer.deps, seed.lifetime)).rejects.toThrow(
    "process killed before the sent mark",
  );
  expect(fx.sends.map(({ position }) => position)).toEqual([1]);
  const retained = await readAttempt(fx.writer.db, seed.lifetime);
  expect(retained).toMatchObject({ position: 2 });
  expect(
    await fx.writer.db.query("SELECT submitted FROM log_attempts"),
  ).toEqual([{ submitted: 0 }]);

  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  const second = fx.sends.filter(({ position }) => position === 2);
  expect(second).toHaveLength(1);
  // The same id, body bytes and predecessor: the request that was retained.
  expect(second[0]).toEqual(retained);
  expect(fx.attempts.map(({ attemptId }) => attemptId)).toEqual([
    fx.attempts[0]!.attemptId,
    retained!.attemptId,
  ]);
  expect(await finalKeys(reopened, seed.lifetime)).toEqual(["base", "kept"]);
});

it("publish: a transient refusal parks nothing and is resent; a typed refusal parks the attempt", async () => {
  const fx = await cutoverFixture();
  const seed = await switched(fx);
  const { drops, refusals, sends } = fx;
  await fx.writer.run("pending", [{ stream: "s0", id: "kept" }], {
    full: false,
  });
  // 426 and 5xx reach the publisher as an ambiguous reply.
  drops.add(2);
  await publishLog(fx.writer.deps, seed.lifetime);
  const retained = (await readAttempt(fx.writer.db, seed.lifetime))!;
  expect(await attemptRefusal(fx.writer.db, seed.lifetime)).toBeNull();
  await publishLog(fx.writer.deps, seed.lifetime);
  expect(sends.filter(({ position }) => position === 2)).toHaveLength(2);
  expect(fx.attempts.at(-1)!.attemptId).toBe(retained.attemptId);

  // A typed final refusal of the next attempt parks it, across a restart.
  await fx.writer.run("later", [{ stream: "s0", id: "refused" }], {
    full: false,
  });
  refusals.add(3);
  await expect(
    publishLog(fx.writer.deps, seed.lifetime),
  ).rejects.toBeInstanceOf(GatewayPublicationRefusedError);
  expect(await attemptRefusal(fx.writer.db, seed.lifetime)).toBe(403);
  const sent = sends.length;
  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  await reopened.sync.drainReplicationAttempts();
  expect(sends).toHaveLength(sent);
  expect(await attemptRefusal(reopened.db, seed.lifetime)).toBe(403);
});

it("publish: a bare conflict keeps the attempt; only absence plus a newer head replans it", async () => {
  const fx = await cutoverFixture();
  const seed = await switched(fx);
  await fx.writer.run("pending", [{ stream: "s0", id: "kept" }], {
    full: false,
  });
  fx.conflicts.add(2);
  await publishLog(fx.writer.deps, seed.lifetime);
  const retained = (await readAttempt(fx.writer.db, seed.lifetime))!;
  // The Gateway answered a conflict and wrote nothing: no proof of anything.
  expect(fx.attempts.map(({ position }) => position)).toEqual([1]);
  expect((await readAttempt(fx.writer.db, seed.lifetime))?.attemptId).toBe(
    retained.attemptId,
  );
  // Nothing moved: the next pass sends the same bytes, and they are accepted.
  await publishLog(fx.writer.deps, seed.lifetime);
  expect(fx.attempts.at(-1)!.attemptId).toBe(retained.attemptId);
  expect(fx.attempts.map(({ position }) => position)).toEqual([1, 2]);

  // A second conflict at the next position, then another writer's head past
  // the predecessor: only the pair replans.
  await fx.writer.run("later", [{ stream: "s0", id: "later" }], {
    full: false,
  });
  fx.conflicts.add(3);
  await publishLog(fx.writer.deps, seed.lifetime);
  const second = (await readAttempt(fx.writer.db, seed.lifetime))!;
  expect(second.position).toBe(3);
  fx.movedHead.position = 3;
  await publishLog(fx.writer.deps, seed.lifetime);
  expect(fx.sends.at(-1)!.attemptId).not.toBe(second.attemptId);
  expect(await finalKeys(fx.writer, seed.lifetime)).toEqual([
    "base",
    "kept",
    "later",
  ]);
});

it("publish: a dropped attempt is never sent again, across restarts", async () => {
  const fx = await cutoverFixture();
  const seed = await switched(fx);
  fx.drops.add(2);
  await fx.writer.run("pending", [{ stream: "s0", id: "kept" }], {
    full: false,
  });
  await publishLog(fx.writer.deps, seed.lifetime);
  const dropped = (await readAttempt(fx.writer.db, seed.lifetime))!;
  fx.movedHead.position = 2;
  const reopened = await fx.writer.restart();
  await reopened.sync.drainReplicationAttempts();
  // The head moved past the predecessor: the old closure is gone with it.
  expect(await readAttempt(reopened.db, seed.lifetime)).toBeNull();
  expect(
    await reopened.db.query("SELECT 1 FROM log_attempt_objects"),
  ).toHaveLength(0);
  const sent = fx.sends.length;
  const again = await fx.writer.restart();
  await again.sync.drainReplicationAttempts();
  await again.sync.drainReplicationAttempts();
  expect(
    fx.sends
      .slice(sent)
      .every(({ attemptId }) => attemptId !== dropped.attemptId),
  ).toBe(true);
  expect(
    fx.sends.filter(({ attemptId }) => attemptId === dropped.attemptId),
  ).toHaveLength(1);
});

it("delete: a suppression survives a restart and an older write another device publishes late", async () => {
  const fx = await cutoverFixture();
  const seed = await switched(fx);
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  // The peer wrote the record before the owner's delete, and publishes late.
  await peer.run("stale", [{ stream: "s0", id: "base", v: 2 }], {
    full: false,
  });
  // The owner's delete is acknowledged: the suppression is already durable.
  expect(
    await fx.writer.sync.ownerRecordDelete(
      grantLink,
      () => CONNECTOR,
    )({ instance: "handle", stream: "s0", recordKey: "base" }),
  ).toMatchObject({ kind: "deleted" });
  const suppressed = () =>
    fx.writer.db.query(
      "SELECT stream FROM log_owner_suppression WHERE connection_id=?",
      [seed.lifetime],
    );
  expect(await suppressed()).toEqual([{ stream: "s0" }]);

  const reopened = await fx.writer.restart();
  expect(
    await reopened.db.query(
      "SELECT stream FROM log_owner_suppression WHERE connection_id=?",
      [seed.lifetime],
    ),
  ).toEqual([{ stream: "s0" }]);
  await peer.sync.cycle();
  await reopened.sync.apply();
  for (const read of [
    reopened.sync.ownerRecords.getRecord,
    reopened.sync.query.getRecord,
  ])
    expect(
      await read({
        connectionId: seed.lifetime,
        stream: "s0",
        recordKey: "base",
      }),
    ).toBeNull();
  // The delete takes the next slot; both devices end without the record.
  await reopened.sync.cycle();
  await peer.sync.cycle();
  for (const device of [reopened, peer])
    expect(await finalKeys(device, seed.lifetime)).toEqual([]);
}, 120_000);

it("e2e fault hook: a Gateway-accepted write whose reply is lost resolves by the receipt read, once", async () => {
  const w = await world({ streams: 1 });
  const attempts = new Map<number, StreamLogAttempt>();
  const state = { finalizedThrough: 0 };
  const evidence = fixtureEvidence(w, state, attempts);
  const reply = createReplyLossFault();
  const real = createGatewayStreamLogWriter({
    origin: "https://gateway.test",
    signer: { signAddData: async () => zeroHash },
    protocolProof: async () => zeroHash,
    canSubmit: async () => true,
    requestSigner: { signRequest: async () => "e2e" },
    fetch: w.gateway.fetch,
    e2eFaults: reply.faults,
  });
  const writer = await w.device("writer", {
    dbFile: tempDbFile(),
    replication: {
      ...evidence,
      writer: {
        ...real,
        async submit(attempt, signal) {
          attempts.set(attempt.position, attempt);
          return real.submit(attempt, signal);
        },
      },
    },
  });
  const reader = await w.device("reader", { replication: evidence });
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  reply.arm();
  await writer.run("seed", [{ stream: "s0", id: "row", v: 1 }]);
  await writer.sync.publishRun("seed");

  // Accepted at the Gateway; the writer saw no answer and recorded no receipt.
  expect(w.gateway.batches()).toHaveLength(1);
  expect(w.gateway.rowsOf(LOG)).toBe(1);
  expect(await writer.position()).toBe(0);
  expect(await writer.sync.query.getRecord(row)).toBeNull();
  expect(await writer.db.query("SELECT 1 FROM log_attempts")).toHaveLength(1);

  // After a reopen the exact receipt read finds it; nothing is sent again.
  const reopened = await writer.restart();
  await reopened.sync.publishRun("seed");
  expect(w.gateway.batches()).toHaveLength(1);
  state.finalizedThrough = 1;
  await reopened.sync.publishRun("seed");
  await reader.sync.apply();
  expect(w.gateway.batches()).toHaveLength(1);
  expect(w.gateway.rowsOf(LOG)).toBe(1);
  expect(await reopened.db.query("SELECT 1 FROM log_attempts")).toHaveLength(0);
  for (const device of [reopened, reader]) {
    expect(await position(device)).toBe(1);
    expect(await device.sync.query.getRecord(row)).toMatchObject({
      body: '{"id":"row","v":1}',
    });
    expect(
      await device.db.query("SELECT 1 FROM log_final_records"),
    ).toHaveLength(1);
  }
});
