// A device staged its successor and then lost the final conflict for the
// legacy control's next slot to another claimant. The device adopts the
// winner's lifetime; the records it owes read once from it.
import { afterEach, expect, it } from "vitest";
import { clearAttempt } from "../../../core/src/localdb/log-attempt.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import {
  readableId,
  readState,
  successorId,
} from "../../../core/src/localdb/log-cutover-state.js";
import {
  closeWorldDrivers,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;
type Device = Fixture["writer"];

async function finalKeys(device: Device, lifetime: string) {
  return (
    await device.db.query<{ record_key: string }>(
      "SELECT record_key FROM log_final_records WHERE connection_id=? ORDER BY record_key",
      [lifetime],
    )
  ).map((row) => row.record_key);
}

async function ownerKeys(device: Device, lifetime: string, ids: string[]) {
  const out: string[] = [];
  for (const recordKey of ids)
    if (
      await device.sync.ownerRecords.getRecord({
        connectionId: lifetime,
        stream: "s0",
        recordKey,
      })
    )
      out.push(recordKey);
  return out;
}

const watermarks = async (device: Device, ...ids: string[]) =>
  Object.fromEntries(
    await Promise.all(
      ids.map(async (id) => [
        id,
        (
          await device.db.query<{ publish_watermark: number }>(
            "SELECT publish_watermark FROM stream_state WHERE connection_id=? AND stream='s0'",
            [id],
          )
        )[0]?.publish_watermark,
      ]),
    ),
  );

/**
 * A peer plans its own successor from the same legacy basis, but its request
 * is still in flight when this device stages its own.
 */
async function planRival(fx: Fixture) {
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  fx.holds.add(1);
  const planned = await peer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  expect(planned.kind).toBe("retry");
  return { peer, rival: fx.held.at(-1)! };
}

/** The chain keeps the rival's claim: its genesis wins, ours is a final conflict. */
async function rivalWins(
  fx: Fixture,
  peer: Device,
  rival: Fixture["held"][number],
  lost: string,
) {
  fx.awaitingFinality.delete(1);
  const accepted = fx.accept(rival);
  fx.successors.set(CONTROL, {
    lifetime: rival.control.scope,
    acceptance: accepted,
  });
  fx.lose(fx.attempts.find((a) => a.control.scope === lost)!);
  const installed = await peer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (installed.kind !== "activated") throw new Error("Rival not installed");
  await peer.sync.apply();
  return rival.control.scope;
}

async function stage(fx: Fixture, pending: boolean) {
  await fx.writer.run("seed", [{ stream: "s0", id: "a" }]);
  await fx.writer.cycle();
  const rivals = await planRival(fx);
  if (pending)
    await fx.writer.run("pending", [{ stream: "s0", id: "r1" }], {
      full: false,
    });
  // This device's genesis is accepted but not yet final.
  fx.awaitingFinality.add(1);
  const staged = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (staged.kind !== "activated") throw new Error("Cutover failed");
  return { ...rivals, lost: staged.lifetime };
}

it("adopts the winner's lifetime when a peer's successor wins the final conflict, and reads the records staged here once", async () => {
  const fx = await cutoverFixture();
  const { peer, rival, lost } = await stage(fx, true);
  await fx.writer.run("while-staged", [{ stream: "s0", id: "r2" }], {
    full: false,
  });
  const winner = await rivalWins(fx, peer, rival, lost);
  expect(winner).not.toBe(lost);

  await fx.writer.sync.cycle();
  expect(await successorId(fx.writer.db, CONTROL)).toBe(winner);
  await fx.writer.sync.apply();
  // The switch finished: the owner reads the successor, so a delete is not
  // refused as `switch_pending`.
  expect(await readableId(fx.writer.db, CONTROL)).toBe(winner);
  await publishLog(fx.writer.deps, winner);
  await peer.sync.apply();
  expect(await finalKeys(peer, winner)).toEqual(["a", "r1", "r2"]);
  expect(await ownerKeys(fx.writer, winner, ["a", "r1", "r2"])).toEqual([
    "a",
    "r1",
    "r2",
  ]);
});

it("owes the winner what the lost lifetime had already acknowledged", async () => {
  const fx = await cutoverFixture();
  const { peer, rival, lost } = await stage(fx, true);
  await fx.writer.run("while-staged", [{ stream: "s0", id: "r2" }], {
    full: false,
  });
  // The lost lifetime had acknowledged everything staged so far: its
  // watermark is above the legacy one, so only the legacy watermark says
  // which changes the winner's genesis (the legacy basis) does not carry.
  await fx.writer.db.batch([
    {
      sql: `UPDATE stream_state SET publish_watermark=(
          SELECT MAX(seq) FROM record_changes WHERE connection_id=?)
        WHERE connection_id=? AND stream='s0'`,
      params: [lost, lost],
    },
  ]);
  const before = await watermarks(fx.writer, CONTROL, lost);
  expect(before[lost]).toBeGreaterThan(before[CONTROL]!);
  const winner = await rivalWins(fx, peer, rival, lost);

  await fx.writer.sync.cycle();
  expect(await successorId(fx.writer.db, CONTROL)).toBe(winner);
  await fx.writer.sync.apply();
  await publishLog(fx.writer.deps, winner);
  await peer.sync.apply();

  expect(await finalKeys(peer, winner)).toEqual(["a", "r1", "r2"]);
  expect(await ownerKeys(fx.writer, winner, ["a", "r1", "r2"])).toEqual([
    "a",
    "r1",
    "r2",
  ]);
});

it("adopts its own older attempt's lifetime when that attempt wins, without a duplicate", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "a" }]);
  await fx.writer.cycle();
  await fx.writer.run("pending", [{ stream: "s0", id: "r1" }], {
    full: false,
  });
  // The first genesis is in flight when a changed owner suppression replaces
  // the retained request (`createSeedReplicationLifetime`): the device plans
  // a second genesis for the same legacy slot and the Gateway accepts it.
  fx.holds.add(1);
  const planned = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  expect(planned.kind).toBe("retry");
  const older = fx.held.at(-1)!;
  await fx.writer.deps.db.batch(clearAttempt(CONTROL));
  fx.awaitingFinality.add(1);
  const staged = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (staged.kind !== "activated") throw new Error("Cutover failed");
  const lost = staged.lifetime;
  expect(lost).not.toBe(older.control.scope);
  await fx.writer.run("while-staged", [{ stream: "s0", id: "r2" }], {
    full: false,
  });

  // The chain keeps the older attempt, which was accepted first.
  fx.awaitingFinality.delete(1);
  const accepted = fx.accept(older);
  fx.successors.set(CONTROL, {
    lifetime: older.control.scope,
    acceptance: accepted,
  });
  fx.lose(fx.attempts.find((a) => a.control.scope === lost)!);

  await fx.writer.sync.cycle();
  expect(await successorId(fx.writer.db, CONTROL)).toBe(older.control.scope);
  await fx.writer.sync.apply();
  await publishLog(fx.writer.deps, older.control.scope);
  await fx.writer.sync.apply();
  expect(await finalKeys(fx.writer, older.control.scope)).toEqual([
    "a",
    "r1",
    "r2",
  ]);
  expect(
    await ownerKeys(fx.writer, older.control.scope, ["a", "r1", "r2"]),
  ).toEqual(["a", "r1", "r2"]);
});

it("replays the adoption once when the device stops between adopting and installing", async () => {
  let stopInstall = false;
  const fx = await cutoverFixture({
    batch: async (statements, commit) => {
      if (
        stopInstall &&
        statements.some(({ sql }) =>
          sql.startsWith("UPDATE log_cutovers SET lifetime=?, acceptance=?"),
        )
      )
        throw new Error("stopped before the install committed");
      return commit(statements);
    },
  });
  const { peer, rival, lost } = await stage(fx, true);
  await fx.writer.run("while-staged", [{ stream: "s0", id: "r2" }], {
    full: false,
  });
  const winner = await rivalWins(fx, peer, rival, lost);

  stopInstall = true;
  await fx.writer.sync.cycle();
  // The adoption is durable, the install is not: the legacy control is
  // unbound until a later discovery binds it to the winner.
  expect(
    await fx.writer.db.query(
      "SELECT lifetime FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ lifetime: null }]);

  stopInstall = false;
  await fx.writer.sync.cycle();
  await fx.writer.sync.cycle();
  await fx.writer.sync.apply();
  expect(await successorId(fx.writer.db, CONTROL)).toBe(winner);
  await publishLog(fx.writer.deps, winner);
  await peer.sync.apply();
  expect(await finalKeys(peer, winner)).toEqual(["a", "r1", "r2"]);
  expect(await ownerKeys(fx.writer, winner, ["a", "r1", "r2"])).toEqual([
    "a",
    "r1",
    "r2",
  ]);
});

it("does not read the lost lifetime as active once the winner is adopted", async () => {
  const fx = await cutoverFixture();
  const { peer, rival, lost } = await stage(fx, true);
  await rivalWins(fx, peer, rival, lost);

  await fx.writer.sync.cycle();

  expect(
    await fx.writer.db.query(
      `SELECT ${readState("c")} AS state FROM connections c WHERE connection_id=?`,
      [lost],
    ),
  ).toEqual([{ state: "foreign" }]);
});

it("only logs a final conflict that names no successor: the Gateway fences legacy writes at accept, so no legacy append can take the slot", async () => {
  const fx = await cutoverFixture();
  const { rival, lost } = await stage(fx, false);
  expect(rival).toBeDefined();
  fx.awaitingFinality.delete(1);
  fx.lose(fx.attempts.find((a) => a.control.scope === lost)!);
  fx.successors.delete(CONTROL);
  const warnings: string[] = [];
  const warn = fx.writer.deps.logger.warn;
  fx.writer.deps.logger.warn = (...args: unknown[]) => {
    warnings.push(String(args.at(-1)));
    return (warn as (...a: unknown[]) => void)(...args);
  };

  await fx.writer.sync.cycle();
  await fx.writer.sync.cycle();

  // Nothing is undone: the staged lifetime and its write fence stay.
  expect(await successorId(fx.writer.db, CONTROL)).toBe(lost);
  // Said once, not on every cycle.
  expect(
    warnings.filter((line) => line.includes("names no successor")),
  ).toHaveLength(1);
});
