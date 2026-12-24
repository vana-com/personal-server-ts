/**
 * A device with cloud sync off: a finished run is readable here with nothing
 * sent, and turning sync on later publishes all of it (`local-heads.ts`).
 */
import { afterEach, describe, expect, it } from "vitest";
import { streamScope } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

type World = Awaited<ReturnType<typeof world>>;
type Device = Awaited<ReturnType<World["device"]>>;
type Reads = Pick<Device, "sync">;

afterEach(closeWorldDrivers);

const [s0, s1] = [sName(0), sName(1)];
const scopeOf = (stream: string) => streamScope(CONNECTOR, "", stream);
/** The name a scope is listed under. */
const nameOf = (stream: string) => `pdpp.${CONNECTOR}.${stream}`;
const link = () => ({ connector: CONNECTOR, namespace: "" });

const localDevice = (w: World, id = "a") =>
  w.device(id, { dbFile: tempDbFile(), localOnly: true });

/** The scopes a reader is offered. */
async function listed({ sync }: Reads): Promise<string[]> {
  const page = await sync.listing.listScopes({ canRead: () => true });
  return page.map((entry) => entry.scope).sort();
}

/** A whole-stream read: the body, or the refusal's kind. */
async function read({ sync }: Reads, stream: string): Promise<unknown> {
  const decision = await sync.resolver.resolve({
    scope: scopeOf(stream),
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: false,
  });
  return decision.kind === "view"
    ? new Response(decision.body).text()
    : decision.kind;
}

const keys = async ({ sync }: Reads, stream: string) =>
  (
    await sync
      .recordsFor(link)
      .listRecords({ connectionId: CONNECTOR, stream, limit: 100 })
  ).records.map((record) => record.recordKey);

/** Nothing was written to the gateway or the blob store. */
function expectNothingSent(w: World) {
  expect(w.writes()).toEqual({ batches: 0, posts: 0 });
  expect(w.gateway.calls.filter((c) => c.kind === "delete")).toEqual([]);
  expect(w.innerBlobs.keys()).toEqual([]);
}

/** What the log holds, as another device of the owner gets it. */
async function other(w: World, id = "other") {
  const device = await w.device(id);
  await device.cycle();
  return device;
}

const pendingRuns = async (db: Device["db"]) =>
  (
    await db.query<{ n: number }>(
      "SELECT COUNT(*) AS n FROM run_streams WHERE publication_state = 'pending'",
    )
  )[0]!.n;

describe("with cloud sync off", () => {
  it("makes a finished run readable and sends nothing", async () => {
    const w = await world({ streams: 2 });
    const a = await localDevice(w);
    await a.sync.commitLocally();
    expect(await listed(a)).toEqual([]);
    expect((await a.sync.listing.status()).accountHydrated).toBe(true);

    await a.run("run-1", [
      { stream: s0, id: "x", v: 1 },
      { stream: s1, id: "y", v: 1 },
    ]);

    expect(await listed(a)).toEqual([nameOf(s0), nameOf(s1)]);
    expect(await read(a, s0)).toContain('"x"');
    expect(await keys(a, s1)).toEqual(["y"]);
    const status = await a.sync.listing.status();
    expect(status.accountHydrated).toBe(true);
    const history = await a.sync.history.versions({
      scope: scopeOf(s0),
      limit: 10,
      offset: 0,
    });
    expect(history).toMatchObject({ ok: true, value: { total: 1 } });
    expectNothingSent(w);
  });

  it("serves each later run, and moves the view with it", async () => {
    const w = await world({ streams: 1 });
    const a = await localDevice(w);
    const view = async () =>
      (
        await a.db.query<{ version: number }>(
          "SELECT version FROM view_versions WHERE connection_id = ?",
          [CONNECTION_ID],
        )
      )[0]!.version;
    await a.run("run-1", [{ stream: s0, id: "x", v: 1 }]);
    const first = await view();
    await a.run("run-2", [{ stream: s0, id: "z", v: 2 }], { full: false });
    expect(await view()).toBeGreaterThan(first);
    expect(await keys(a, s0)).toEqual(["x", "z"]);
    // Nothing new to commit: a reader is not woken for nothing.
    const settled = await view();
    await a.sync.commitLocally();
    expect(await view()).toBe(settled);
    expectNothingSent(w);
  });

  it("shows what earlier runs stored before the upgrade", async () => {
    const w = await world({ streams: 2 });
    // The released server: sync off, and nothing committed the runs.
    const a = await w.device("a", { dbFile: tempDbFile() });
    await a.run("run-1", [
      { stream: s0, id: "x", v: 1 },
      { stream: s1, id: "y", v: 1 },
    ]);
    expect(await listed(a)).toEqual([]);

    const upgraded = await a.restart({ localOnly: true });
    expect((await upgraded.sync.listing.status()).accountHydrated).toBe(false);
    await upgraded.sync.commitLocally();
    expect(await listed(upgraded)).toEqual([nameOf(s0), nameOf(s1)]);
    expect((await upgraded.sync.listing.status()).accountHydrated).toBe(true);
    expectNothingSent(w);
  });

  it("does not show an incomplete stream as complete", async () => {
    const w = await world({ streams: 2 });
    const a = await localDevice(w);
    await a.run("run-1", [{ stream: s0, id: "x", v: 1 }], {
      covered: [s1],
      full: false,
    });
    const page = await a.sync.listing.listScopes({
      canRead: () => true,
      includeIncomplete: true,
    });
    expect(page.map((entry) => entry.scope)).toContain(nameOf(s0));
    expect(await listed(a)).not.toContain(nameOf(s0));
    expectNothingSent(w);
  });

  it("hides a source its owner deletes", async () => {
    const w = await world({ streams: 1 });
    const a = await localDevice(w);
    await a.run("run-1", [{ stream: s0, id: "x", v: 1 }]);
    expect(await listed(a)).toEqual([nameOf(s0)]);
    await a.sync.deleter.requestConnectionDelete(CONNECTOR);
    expect(await listed(a)).toEqual([]);
    await a.sync.deleter.resumeDeletes();
    expect(await listed(a)).toEqual([]);
    expect(await read(a, s0)).not.toContain('"x"');
    await a.sync.commitLocally();
    expect(await listed(a)).toEqual([]);
  });
});

describe("when cloud sync is turned on later", () => {
  it("uploads every local run, and stays readable until it did", async () => {
    const w = await world({ streams: 2 });
    const a = await localDevice(w);
    await a.run("run-1", [
      { stream: s0, id: "x", v: 1 },
      { stream: s1, id: "y", v: 1 },
    ]);
    await a.run("run-2", [{ stream: s0, id: "z", v: 2 }], { full: false });
    const before = await a.records();
    expectNothingSent(w);

    const on = await a.restart({ localOnly: false });
    expect(await listed(on)).toEqual([nameOf(s0), nameOf(s1)]);
    await a.cycle();

    expect(await pendingRuns(on.db)).toBe(0);
    expect(await a.records()).toEqual(before);
    const b = await other(w);
    expect(await b.rows()).toEqual(await a.rows());
    for (const stream of [s0, s1]) {
      expect(await read(b, stream)).toBe(await read(on, stream));
      expect(await read(on, stream)).toContain('"id"');
    }
    expect(await listed(b)).toEqual(await listed(on));
    // The registry took over: no local head is served beside it.
    expect(
      await on.db.query(
        "SELECT stream FROM stream_versions WHERE kind = 'published' GROUP BY stream ORDER BY stream",
      ),
    ).toEqual([{ stream: s0 }, { stream: s1 }]);

    // And the device goes on like any other.
    await a.run("run-3", [{ stream: s0, id: "x", v: 3 }], { full: false });
    await a.cycle();
    await b.cycle();
    expect(await b.rows()).toEqual(await a.rows());
  });

  it("publishes exactly what a device that never committed locally does", async () => {
    const outcome = async (localOnly: boolean) => {
      const w = await world({ streams: 2 });
      const a = await w.device("a", { dbFile: tempDbFile(), localOnly });
      await a.run("run-1", [
        { stream: s0, id: "x", v: 1 },
        { stream: s0, id: "gone", v: 1 },
        { stream: s1, id: "y", v: 1 },
      ]);
      await a.run("run-2", [{ stream: s0, id: "x", v: 2 }]);
      await a.run("run-3", [{ stream: s1, id: "w", v: 3 }], { full: false });
      await a.restart({ localOnly: false });
      await a.cycle();
      const b = await other(w);
      return {
        segments: [...(await w.segments())],
        author: await a.rows(),
        reader: await b.rows(),
        blobs: [...w.innerBlobs.keys()].sort(),
        writes: w.writes(),
      };
    };
    expect(await outcome(true)).toEqual(await outcome(false));
  });

  it("carries on from what was published before sync was turned off", async () => {
    const w = await world({ streams: 2 });
    const a = await w.device("a", { dbFile: tempDbFile() });
    await a.run("run-1", [
      { stream: s0, id: "x", v: 1 },
      { stream: s0, id: "gone", v: 1 },
      { stream: s1, id: "y", v: 1 },
    ]);
    await a.cycle();
    const b = await other(w);
    const writes = w.writes();
    const blobs = w.innerBlobs.keys().length;

    const off = await a.restart({ localOnly: true });
    await off.sync.commitLocally();
    expect(await listed(off)).toEqual([nameOf(s0), nameOf(s1)]);
    // A full read that no longer finds one record, then an update.
    await a.run("run-2", [{ stream: s0, id: "x", v: 2 }], { covered: [s0] });
    await a.run("run-3", [{ stream: s1, id: "new", v: 3 }], { full: false });
    expect(await read(off, s0)).toContain('"v":2');
    expect(await keys(off, s1)).toEqual(["new", "y"]);
    expect(w.writes()).toEqual(writes);
    expect(w.innerBlobs.keys().length).toBe(blobs);

    const on = await a.restart({ localOnly: false });
    await a.cycle();
    await b.cycle();
    expect(await pendingRuns(on.db)).toBe(0);
    expect(await b.rows()).toEqual(await a.rows());
    // The omission reached the log: the publish still saw it as one.
    expect(await keys(b, s0)).toEqual(["x"]);
    expect(await keys(b, s1)).toEqual(["new", "y"]);
  });

  it("merges with what another device published meanwhile", async () => {
    const w = await world({ streams: 1 });
    const a = await localDevice(w);
    await a.run("run-1", [{ stream: s0, id: "mine", v: 1 }], { full: false });
    const b = await w.device("b");
    await b.run("run-b", [{ stream: s0, id: "theirs", v: 1 }], { full: false });
    await b.cycle();

    const on = await a.restart({ localOnly: false });
    await a.cycle();
    await a.cycle();
    await b.cycle();
    expect(await keys(on, s0)).toEqual(["mine", "theirs"]);
    expect(await b.rows()).toEqual(await a.rows());
    expect(await pendingRuns(on.db)).toBe(0);
  });

  it("keeps the source readable while the registry refuses the upload", async () => {
    const w = await world({ streams: 1 });
    let down = true;
    const a = await w.device("a", {
      dbFile: tempDbFile(),
      localOnly: true,
      beforePut: async () => {
        if (down) throw new Error("storage is down");
      },
    });
    await a.run("run-1", [{ stream: s0, id: "x", v: 1 }]);
    const on = await a.restart({ localOnly: false });
    await on.sync.cycle();
    expect(await listed(on)).toEqual([nameOf(s0)]);
    expect(await keys(on, s0)).toEqual(["x"]);
    down = false;
    await a.cycle();
    expect(await listed(on)).toEqual([nameOf(s0)]);
    expect(await (await other(w)).rows()).toEqual(await a.rows());
  });
});
