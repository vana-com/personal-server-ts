import { afterEach, expect, it, vi } from "vitest";
import { closeWorldDrivers, CONTROL } from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

it("moves a source later in the same session when the first offer found the Gateway down", async () => {
  const fx = await cutoverFixture();
  const offered: string[] = [];
  const app = await fx.w.device("app", {
    cutover: {
      ...fx.writer.deps.cutover!,
      async activateConnection({ connectionId, seedReplicationLifetime }) {
        const result = await seedReplicationLifetime({ connectionId });
        offered.push(result.kind);
      },
    },
  });
  await app.run("seed", [{ stream: "s0", id: "one" }]);
  const moves = () => app.db.query("SELECT legacy_id FROM log_cutovers");

  fx.outage.down = true;
  await app.cycle();
  await vi.waitFor(() => expect(offered).toEqual(["retry"]));
  expect(await moves()).toEqual([]);

  fx.outage.down = false;
  await app.cycle();
  expect(offered).toEqual(["retry"]);

  fx.w.setClock(1000 + 2 * 60_000);
  await app.cycle();
  await vi.waitFor(() => expect(offered).toEqual(["retry", "activated"]));
  expect(await moves()).toEqual([{ legacy_id: CONTROL }]);
  expect(
    await app.db.query(
      "SELECT COUNT(*) AS n FROM records JOIN log_cutovers ON lifetime=connection_id",
    ),
  ).toEqual([{ n: 1 }]);
});

// The Gateway deletes the old lifetime only with, or after, the new one.
it("deletes a moved source's old and new lifetime in one request, from a device that did not move it", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "one" }]);
  await fx.writer.cycle();
  const moved = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (moved.kind !== "activated") throw new Error(moved.kind);
  const peer = await fx.peer();
  await peer.cycle();

  const before = fx.w.gateway.batches().length;
  const deleted = await peer.sync.deleter.requestConnectionDelete(
    CONTROL.slice("pdpp.".length, -1),
  );
  expect(deleted.fenced).toBe(true);
  expect(await peer.sync.deleter.resumeDeletes()).toEqual([]);
  const sent = fx.w.gateway.batches().slice(before);
  expect(
    sent.map(({ body }) => body.rows.map(({ scope }) => scope).sort()),
  ).toEqual([[CONTROL, moved.lifetime].sort()]);
  expect(await peer.db.query("SELECT 1 FROM records")).toEqual([]);
});

type Device = Awaited<ReturnType<typeof cutoverFixture>>["writer"];

const connector = CONTROL.slice("pdpp.".length, -1);

/** What a device holds of the old copy: its state, its records, its tombstone. */
const oldCopy = async ({ db }: Device) => ({
  state: await db.query(
    "SELECT control_state FROM connections WHERE connection_id=?",
    [CONTROL],
  ),
  records: await db.query("SELECT 1 FROM records WHERE connection_id=?", [
    CONTROL,
  ]),
  tombstones: await db.query(
    "SELECT 1 FROM delete_tombstones WHERE connector=? AND ns=''",
    [connector],
  ),
});
const gone = {
  state: [{ control_state: "deleted" }],
  records: [],
  tombstones: [{ 1: 1 }],
};

async function moveFrom(device: Device) {
  const moved = await device.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (moved.kind !== "activated") throw new Error(moved.kind);
}

async function deleteFrom(device: Device) {
  await device.sync.deleter.requestConnectionDelete(connector);
  expect(await device.sync.deleter.resumeDeletes()).toEqual([]);
}

it("keeps a moved source's old copy deleted when a device learns of the delete before the move", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "one" }]);
  await fx.writer.cycle();
  const late = await fx.peer();
  await late.cycle();
  await moveFrom(fx.writer);
  await deleteFrom(fx.writer);

  const lookup = vi
    .spyOn(late.deps.cutover!.reads, "successor")
    .mockResolvedValue(null);
  await late.cycle();
  expect(await oldCopy(late)).toEqual(gone);
  lookup.mockRestore();
  await moveFrom(late);
  expect(await late.db.query("SELECT legacy_id FROM log_cutovers")).toEqual([
    { legacy_id: CONTROL },
  ]);
  expect(await oldCopy(late)).toEqual(gone);
});

it.each(["the device that moved it", "a device that did not move it"])(
  "removes a moved source's old copy from %s when another device deletes the source",
  async (holder) => {
    const fx = await cutoverFixture();
    await fx.writer.run("seed", [{ stream: "s0", id: "one" }]);
    await fx.writer.cycle();
    const peer = await fx.peer();
    await peer.cycle();
    await moveFrom(fx.writer);
    await peer.cycle();
    const [held, deleter] =
      holder === "the device that moved it"
        ? [fx.writer, peer]
        : [peer, fx.writer];
    expect((await oldCopy(held)).records).toHaveLength(1);

    await deleteFrom(deleter);
    await held.cycle();
    expect(await oldCopy(held)).toEqual(gone);
  },
);
