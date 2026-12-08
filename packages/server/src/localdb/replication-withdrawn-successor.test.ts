// The Gateway accepted a device's successor, so legacy writes are refused for
// good, and then finalized its genesis as history only: the writer was no
// longer live (revoked), or the owner deleted the control. A live device keeps
// the connection whole: it carries the legacy fold into the successor as
// ordinary records, and the successor is read once that carry is accepted.
import { afterEach, expect, it } from "vitest";
import {
  readableId,
  successorId,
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
async function stage(fx: Fixture, own: readonly string[] = []) {
  await fx.writer.run("seed", [
    { stream: "s0", id: "a" },
    { stream: "s0", id: "b" },
  ]);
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
