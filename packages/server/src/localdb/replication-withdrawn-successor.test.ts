// The Gateway accepted a device's successor, so legacy writes are refused for
// good, and then finalized its genesis as history only: the writer was no
// longer live (revoked), or the owner deleted the control. A live device keeps
// the connection whole: it carries the legacy fold into the successor as
// ordinary records, and the successor is read once that carry is accepted.
import { afterEach, expect, it } from "vitest";
import {
  readableId,
  successorId,
  isReadRetired,
  isRetired,
} from "../../../core/src/localdb/log-cutover-state.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import {
  closeWorldDrivers,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;
type Device = Fixture["writer"];

async function resolved(device: Device) {
  const decision = await device.sync.resolver.resolve({
    scope: "pdpp.fixture.s0",
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: true,
  });
  if (decision.kind !== "view")
    throw new Error(`read was not served: ${decision.kind}`);
  const body = JSON.parse(await new Response(decision.body).text());
  return (body.data.records as { id: string }[]).map((r) => r.id).sort();
}

const published = (device: Device) =>
  device.db.query("SELECT published FROM log_cutovers WHERE legacy_id=?", [
    CONTROL,
  ]);

async function finalKeys(device: Device, lifetime: string) {
  return (
    await device.db.query<{ record_key: string }>(
      "SELECT record_key FROM log_final_records WHERE connection_id=? ORDER BY record_key",
      [lifetime],
    )
  ).map((row) => row.record_key);
}

/**
 * A writer stages its successor; a live device (`live`) installs it while its
 * genesis is still provisional and applies it. `own` is a record only the
 * writer held when it planned the genesis.
 */
async function stage(
  fx: Fixture,
  own: readonly string[] = [],
  seeds: readonly string[] = ["a", "b"],
  pad?: number,
) {
  await fx.writer.run(
    "seed",
    seeds.map((id) => ({ stream: "s0", id, ...(pad ? { pad } : {}) })),
  );
  await fx.writer.cycle();
  const live = await fx.peer({ dbFile: tempDbFile() });
  await live.sync.apply();
  if (own.length)
    await fx.writer.run(
      "own",
      own.map((id) => ({ stream: "s0", id })),
      { full: false },
    );
  fx.awaitingFinality.add(1);
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await live.sync.cycle();
  await live.sync.apply();
  return { live, lifetime: seed.lifetime };
}

/** The writer was not live at finality: the genesis is history only. */
function revoke(fx: Fixture, lifetime: string) {
  fx.awaitingFinality.delete(1);
  fx.authority.revoked = true;
  const genesis = fx.attempts.find((a) => a.control.scope === lifetime)!;
  fx.historyOnly.add(fx.slotKey(genesis.scope, genesis.position));
}

it("does not read a successor as empty after its provisional genesis is finalized as history only", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  expect(await published(live)).toEqual([{ published: 1 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);

  revoke(fx, lifetime);
  await live.sync.apply();

  // The genesis no longer stands: the legacy view reads again until the
  // carried fold is accepted.
  expect(await published(live)).toEqual([{ published: 0 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);

  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await published(live)).toEqual([{ published: 1 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);
  expect(await finalKeys(live, lifetime)).toEqual(["a", "b"]);
});

it("shows a live device's record written after the fence once the carried fold is accepted", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  revoke(fx, lifetime);
  await live.sync.apply();

  // Legacy is fenced: the record goes to the successor lifetime.
  await live.run("after-fence", [{ stream: "s0", id: "b1" }], { full: false });
  expect(await resolved(live)).toEqual(["a", "b"]);
  await publishLog(live.deps, lifetime);
  await live.sync.apply();

  expect(await resolved(live)).toEqual(["a", "b", "b1"]);
  expect(await finalKeys(live, lifetime)).toEqual(["a", "b", "b1"]);
});

it("serves an owner delete once the carried fold is accepted, not as switch_pending", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  revoke(fx, lifetime);
  await live.sync.apply();
  // Until then the legacy view is readable and a delete is pending.
  expect(await successorId(live.db, CONTROL)).toBe(lifetime);
  expect(await readableId(live.db, CONTROL)).toBe(CONTROL);

  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await readableId(live.db, CONTROL)).toBe(lifetime);
});

it("keeps the records the revoked writer held when it planned the genesis", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx, ["own"]);
  revoke(fx, lifetime);
  await live.sync.apply();
  await publishLog(live.deps, lifetime);
  await live.sync.apply();

  expect(await resolved(live)).toEqual(["a", "b", "own"]);
  expect(await finalKeys(live, lifetime)).toEqual(["a", "b", "own"]);
});

it("treats a successor whose control the owner deleted as ended, not as a switch still pending", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  revoke(fx, lifetime);
  await fx.w.tombstone(lifetime);
  await live.sync.apply();

  expect(await isRetired(live.db, lifetime)).toBe(true);
});

// The review of d9464ff86: a withdrawn successor is read only once the whole
// carried fold is in the log, on every device, and every live device carries.

it("reads the legacy view, not an empty successor, when another device's write is applied before this device's carry is final", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  revoke(fx, lifetime);
  await live.sync.apply();
  // Another live device writes after the history-only genesis; its append is
  // accepted and final at position 2 before `live` has sent anything.
  const other = await fx.peer({ dbFile: tempDbFile() });
  await other.sync.cycle();
  await other.sync.apply();
  await other.run("b1", [{ stream: "s0", id: "b1" }], { full: false });
  await publishLog(other.deps, lifetime);
  await live.sync.apply();

  // `live`'s own carry is not in the log: the one complete view is the legacy one.
  expect(await published(live)).toEqual([{ published: 0 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);

  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await published(live)).toEqual([{ published: 1 }]);
  expect(await resolved(live)).toEqual(["a", "b", "b1"]);
});

it("reads the legacy view until a carry of several rounds is final, with applies between the rounds", async () => {
  const fx = await cutoverFixture({}, { partTargetBytes: 3000 });
  const ids = Array.from(
    { length: 60 },
    (_, i) => `r-${String(i).padStart(3, "0")}`,
  );
  const { live, lifetime } = await stage(fx, [], ids, 200);
  revoke(fx, lifetime);
  await live.sync.apply();
  expect(await resolved(live)).toEqual(ids);

  const heads = async () =>
    (
      await live.db.query<{ complete: number }>(
        "SELECT complete FROM log_final_heads WHERE connection_id=?",
        [lifetime],
      )
    ).map((row) => row.complete);
  // Round one lands; the carry then stops (a lost send), and an apply runs.
  fx.drops.add(3);
  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  let rounds = 1;
  while ((await published(live))[0]!.published === 0) {
    if (rounds++ > 40) throw new Error("the carry did not finish");
    // Between rounds the legacy view is the one complete view, and a carried
    // stream is not yet said to be complete.
    expect(await resolved(live)).toEqual(ids);
    expect((await heads()).every((complete) => complete === 0)).toBe(true);
    await publishLog(live.deps, lifetime);
    await live.sync.apply();
  }
  expect(rounds).toBeGreaterThan(2);
  expect(await resolved(live)).toEqual(ids);
  expect(await heads()).toEqual([1]);
});

it("carries the genesis fold on a device that never held the legacy connection", async () => {
  const fx = await cutoverFixture();
  const { lifetime } = await stage(fx);
  revoke(fx, lifetime);
  // A fresh install: no legacy connection, no other device carries.
  const fresh = await fx.peer({ dbFile: tempDbFile() });
  await fresh.sync.cycle();
  await fresh.sync.apply();
  await publishLog(fresh.deps, lifetime);
  await fresh.sync.apply();

  expect(await published(fresh)).toEqual([{ published: 1 }]);
  expect(await resolved(fresh)).toEqual(["a", "b"]);
});

it("does not bring back a record the revoked writer deleted before it planned the genesis", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [
    { stream: "s0", id: "a" },
    { stream: "s0", id: "b" },
    { stream: "s0", id: "gone" },
  ]);
  await fx.writer.cycle();
  const live = await fx.peer({ dbFile: tempDbFile() });
  await live.sync.apply();
  expect(await resolved(live)).toEqual(["a", "b", "gone"]);
  await fx.writer.run("drop", [{ stream: "s0", id: "gone", remove: true }], {
    full: false,
  });
  fx.awaitingFinality.add(1);
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  revoke(fx, seed.lifetime);
  await live.sync.cycle();
  await live.sync.apply();
  await publishLog(live.deps, seed.lifetime);
  await live.sync.apply();

  expect(await resolved(live)).toEqual(["a", "b"]);
});

it("reads a deleted successor as gone on a device that installs it after the tombstone", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [
    { stream: "s0", id: "a" },
    { stream: "s0", id: "b" },
  ]);
  await fx.writer.cycle();
  const late = await fx.peer({ dbFile: tempDbFile() });
  await late.sync.apply();
  fx.awaitingFinality.add(1);
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  revoke(fx, seed.lifetime);
  await fx.w.tombstone(seed.lifetime);
  await late.sync.cycle();
  await late.sync.apply();

  expect(await isRetired(late.db, seed.lifetime)).toBe(true);
  expect(await isReadRetired(late.db, CONTROL)).toBe(true);
});

it("resumes a carry after a restart in the middle of it, and reads the successor only when it is final", async () => {
  const fx = await cutoverFixture({}, { partTargetBytes: 3000 });
  const ids = Array.from(
    { length: 60 },
    (_, i) => `r-${String(i).padStart(3, "0")}`,
  );
  const { live, lifetime } = await stage(fx, [], ids, 200);
  revoke(fx, lifetime);
  await live.sync.apply();
  fx.drops.add(3);
  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await published(live)).toEqual([{ published: 0 }]);

  const again = await live.restart();
  expect(await published(again)).toEqual([{ published: 0 }]);
  expect(await resolved(again)).toEqual(ids);
  for (let rounds = 0; rounds < 40; rounds++) {
    if ((await published(again))[0]!.published === 1) break;
    await publishLog(again.deps, lifetime);
    await again.sync.apply();
  }
  expect(await published(again)).toEqual([{ published: 1 }]);
  expect(await resolved(again)).toEqual(ids);
});

it("owes a carry round again when it finalizes history only, and reads the successor once a later one is final", async () => {
  const fx = await cutoverFixture();
  const { live, lifetime } = await stage(fx);
  revoke(fx, lifetime);
  // This device's first carry round (position 2) finalizes history only.
  const genesis = fx.attempts.find((a) => a.control.scope === lifetime)!;
  fx.historyOnly.add(fx.slotKey(genesis.scope, 2));
  await live.sync.apply();
  await publishLog(live.deps, lifetime);
  await live.sync.apply();

  expect(await published(live)).toEqual([{ published: 0 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);
  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await published(live)).toEqual([{ published: 1 }]);
  expect(await resolved(live)).toEqual(["a", "b"]);
  expect(await finalKeys(live, lifetime)).toEqual(["a", "b"]);
});

it("keeps a stream complete on a device that switched while another carrier's partial rounds land, even if that carrier stops", async () => {
  const fx = await cutoverFixture({}, { partTargetBytes: 3000 });
  const ids = Array.from(
    { length: 60 },
    (_, i) => `r-${String(i).padStart(3, "0")}`,
  );
  const { live: carrier, lifetime } = await stage(fx, [], ids, 200);
  revoke(fx, lifetime);
  await carrier.sync.apply();
  // A fresh install carries first, to the end, and switches.
  const switched = await fx.peer({ dbFile: tempDbFile() });
  await switched.sync.cycle();
  await switched.sync.apply();
  for (let rounds = 0; rounds < 40; rounds++) {
    if ((await published(switched))[0]!.published === 1) break;
    await publishLog(switched.deps, lifetime);
    await switched.sync.apply();
  }
  expect(await published(switched)).toEqual([{ published: 1 }]);
  const heads = async () =>
    (
      await switched.db.query<{ complete: number }>(
        "SELECT complete FROM log_final_heads WHERE connection_id=?",
        [lifetime],
      )
    ).map((row) => row.complete);
  expect(await heads()).toEqual([1]);
  expect(await resolved(switched)).toEqual(ids);

  // The other carrier sends one round of the same stream, then stops: its
  // later rounds finalize history only (it was revoked).
  await carrier.sync.apply();
  const next = fx.attempts.at(-1)!.position;
  const genesis = fx.attempts.find((a) => a.control.scope === lifetime)!;
  for (let position = next + 2; position < next + 40; position++)
    fx.historyOnly.add(fx.slotKey(genesis.scope, position));
  await publishLog(carrier.deps, lifetime);
  await switched.sync.apply();
  expect(fx.attempts.at(-1)!.position).toBeGreaterThan(next);

  for (let rounds = 0; rounds < 3; rounds++) {
    await publishLog(carrier.deps, lifetime);
    await switched.sync.apply();
  }
  expect(await heads()).toEqual([1]);
  expect(await resolved(switched)).toEqual(ids);
});

// The re-review of c5e009f66, P2s.

it("forgets what the carry said about a stream's completeness once the carry is final", async () => {
  const fx = await cutoverFixture({}, { partTargetBytes: 3000 });
  const ids = Array.from(
    { length: 60 },
    (_, i) => `r-${String(i).padStart(3, "0")}`,
  );
  const { live, lifetime } = await stage(fx, [], ids, 200);
  revoke(fx, lifetime);
  await live.sync.apply();
  const carried = () =>
    live.db.query<{ stream: string }>(
      "SELECT stream FROM log_carry_streams WHERE connection_id=?",
      [lifetime],
    );
  expect((await carried()).length).toBeGreaterThan(0);
  for (let rounds = 0; rounds < 40; rounds++) {
    if ((await published(live))[0]!.published === 1) break;
    await publishLog(live.deps, lifetime);
    await live.sync.apply();
  }
  expect(await published(live)).toEqual([{ published: 1 }]);
  // From here the stream is an ordinary one: nothing of the carry overrides
  // what a later round says about it.
  expect(await carried()).toEqual([]);
  await live.run("later", [{ stream: "s0", id: "later" }], { full: false });
  await publishLog(live.deps, lifetime);
  await live.sync.apply();
  expect(await resolved(live)).toEqual([...ids, "later"].sort());
});

it("reads the successor when the last change a carry owes is one with nothing to publish", async () => {
  const fx = await cutoverFixture({}, { streams: 2 });
  const { lifetime } = await stage(fx);
  // A device that installed the successor writes a record on the second
  // stream and removes it again before the writer is revoked: both changes
  // are owed by the carry, and neither says anything to the log.
  const second = await fx.peer({ dbFile: tempDbFile() });
  await second.sync.cycle();
  await second.sync.apply();
  await second.run("ghost", [{ stream: "s1", id: "ghost" }], {
    full: false,
    selected: ["s1"],
  });
  await second.run("gone", [{ stream: "s1", id: "ghost", remove: true }], {
    full: false,
    selected: ["s1"],
  });
  revoke(fx, lifetime);
  // Another device carries the fold and its round is final.
  const first = await fx.peer({ dbFile: tempDbFile() });
  await first.sync.cycle();
  await first.sync.apply();
  await publishLog(first.deps, lifetime);
  await second.sync.apply();

  await publishLog(second.deps, lifetime);
  await second.sync.apply();
  expect(await published(second)).toEqual([{ published: 1 }]);
  expect(await finalKeys(second, lifetime)).toEqual(["a", "b"]);
});

it.each([
  ["beside a stream with records", ["a", "b"]],
  ["when no stream has a record", []],
])("carries a complete stream that holds no record, %s", async (_, ids) => {
  const fx = await cutoverFixture({}, { streams: 2 });
  const { live, lifetime } = await stage(fx, [], ids);
  const empty = async (device: Device) => {
    const decision = await device.sync.resolver.resolve({
      scope: "pdpp.fixture.s1",
      connection: null,
      cursor: null,
      legacyFile: false,
      isOwnerView: true,
    });
    if (decision.kind !== "view") return decision.kind;
    return JSON.parse(await new Response(decision.body).text()).data.records;
  };
  expect(await empty(live)).toEqual([]);
  revoke(fx, lifetime);
  await live.sync.apply();
  // Its completeness is still owed, so the legacy view is the one to read.
  expect(await published(live)).toEqual([{ published: 0 }]);
  expect(await empty(live)).toEqual([]);

  await live.sync.cycle();
  await live.sync.apply();
  expect(await published(live)).toEqual([{ published: 1 }]);
  expect(await resolved(live)).toEqual(ids);
  expect(await empty(live)).toEqual([]);

  const fresh = await fx.peer({ dbFile: tempDbFile() });
  await fresh.sync.cycle();
  await fresh.sync.apply();
  expect(await resolved(fresh)).toEqual(ids);
  expect(await empty(fresh)).toEqual([]);
});
