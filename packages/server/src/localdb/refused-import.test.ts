import { afterEach, describe, expect, it } from "vitest";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  OWNER,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { RegistryUnavailableError } from "../../../core/src/stream-sync/ports.js";
import { createLocalSync } from "../../../core/src/localdb/index.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { withOrigin } from "../../../core/src/localdb/merge.js";

// A device collects with an older connector while another device, already on a
// newer one, has saved the same source. The older run is accepted here, because
// this device has not heard of the newer version, and refused later.

const STREAMS = [sName(0), sName(1)];
type World = Awaited<ReturnType<typeof world>>;
type Device = Awaited<ReturnType<World["device"]>>;
type Rows = Readonly<Record<string, string>>;

let observed = 1_000_000;

afterEach(closeWorldDrivers);

async function collect(
  device: Device,
  runId: string,
  version: string,
  rows: Rows,
  options: {
    whole?: boolean;
    /** Keys the run deletes. `end` applies them only in a covered stream. */
    deletes?: readonly string[];
  } = {},
) {
  // Runs are observed in the order they begin here, across devices.
  const observedAt = ++observed;
  device.deps.stampClock.refresh(observedAt);
  await device.sync.intake.begin(runId, {
    connector: CONNECTOR,
    artifactDigest: `${CONNECTOR}@${version}`,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: STREAMS,
    wantFull: true,
    connect: true,
    join: true,
    observedAt,
  } as never);
  await device.sync.intake.batch(runId, {
    batch: 0,
    records: STREAMS.flatMap((stream) => [
      ...Object.entries(rows).map(([id, v]) => ({ stream, data: { id, v } })),
      ...(options.deletes ?? []).map((id) => ({
        stream,
        op: "delete",
        key: id,
        data: { id },
      })),
    ]),
  });
  const count = Object.keys(rows).length;
  const report = Object.fromEntries(
    STREAMS.map((stream) => [
      stream,
      {
        stream,
        state_stream: stream,
        required_keys: [],
        hydrated_keys: [],
        considered: count,
        covered: count,
      },
    ]),
  );
  const whole = options.whole ?? false;
  const covered = whole || (options.deletes ?? []).length > 0;
  return () =>
    device.sync.intake.end(runId, {
      wireDialect: "connector-end-evidence/1",
      lastBatch: 0,
      selectedStreams: STREAMS,
      covered: covered ? STREAMS : [],
      done: { status: "succeeded" },
      errors: [],
      checkpoints: {},
      preflightExcludedStreams: [],
      detailCoverage: report,
      invalidDetailCoverageStreams: [],
      wholeStreamEvidence: whole
        ? STREAMS.map((stream) => ({ stream, report: report[stream] }))
        : [],
    } as never);
}

/** What the device holds of each stream, as `key=value` in key order. */
async function shown(device: Device): Promise<readonly string[]> {
  const rows = await device.db.query<{ stream: string; body: string }>(
    "SELECT stream, body FROM records ORDER BY stream, record_key",
  );
  return STREAMS.map((name) =>
    rows
      .filter(({ stream }) => stream === name)
      .map(({ body }) => {
        const { id, v } = JSON.parse(body) as { id: string; v: string };
        return `${id}=${v}`;
      })
      .join(" "),
  );
}
/** An object that a log segment names itself by (`segmentBlobName`). */
const isSegment = (key: string) => key.includes("/s-");
const both = (value: string) => [value, value];

const OLD = "0.3.36";
const NEW = "0.3.38";

/**
 * `behind` holds the source, `updated` saves it again with a newer connector,
 * and `behind` collects once more in between: its run is the newer
 * observation, ends before the other device's save arrives, and is refused by
 * it. Returns with that refusal still to come.
 */
async function overtaken(
  options: {
    whole?: boolean;
    first?: Rows;
    cloud?: Rows;
    refused?: Rows;
    deletes?: readonly string[];
    device?: Parameters<World["device"]>[1];
    /** Saves the updated device makes first, each its own segment of the log. */
    grow?: number;
  } = {},
) {
  const w = await world({ streams: STREAMS.length });
  const updated = await w.device("updated");
  const behind = await w.device("behind", options.device);
  const { whole, deletes } = options;
  await (
    await collect(behind, "first", OLD, options.first ?? { k: "a" }, { whole })
  )();
  await behind.cycle();
  await updated.cycle();
  for (let i = 0; i < (options.grow ?? 0); i += 1) {
    await (
      await collect(updated, `grow-${i}`, OLD, { grown: `${i}` })
    )();
    await updated.cycle();
  }
  await behind.cycle();
  const endCloud = await collect(
    updated,
    "cloud",
    NEW,
    options.cloud ?? { k: "b" },
    { whole },
  );
  const endRefused = await collect(
    behind,
    "refused",
    OLD,
    options.refused ?? { k: "c" },
    { whole, deletes },
  );
  const answer = await endRefused();
  await endCloud();
  await updated.cycle();
  return { w, updated, behind, answer };
}

describe("an import that a newer connector version refuses", () => {
  it("is refused at its end when the newer version is already in the cloud", async () => {
    const w = await world({ streams: STREAMS.length });
    const updated = await w.device("updated");
    const behind = await w.device("behind");
    await (
      await collect(behind, "first", OLD, { k: "a" })
    )();
    await behind.cycle();
    await updated.cycle();
    const end = await collect(behind, "refused", OLD, { k: "c" });
    await (
      await collect(updated, "cloud", NEW, { k: "b" })
    )();
    await updated.cycle();

    expect(await end()).toMatchObject({
      result: "no_checkpoint",
      outcome: "failed",
      updateRequired: true,
      coveredStreams: [],
    });
    expect(await shown(behind)).toEqual(both("k=b"));
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("k=b"));
  });

  it.each([{ whole: true }, { whole: false }])(
    "leaves the cloud's rows on the device when the refusal comes later (whole: $whole)",
    async ({ whole }) => {
      const { behind, updated, answer } = await overtaken({ whole });
      expect(answer).toMatchObject({ updateRequired: false });
      expect(await shown(behind)).toEqual(both("k=c"));

      await behind.cycle();

      expect(await shown(behind)).toEqual(both("k=b"));
      await updated.cycle();
      expect(await shown(updated)).toEqual(both("k=b"));
    },
  );

  it("brings back every row the refused run had taken over, and drops the rows only it had", async () => {
    const { behind, updated, w } = await overtaken({
      first: { k: "a", older: "a", removed: "a" },
      cloud: { k: "b" },
      refused: { k: "c", older: "c", extra: "c" },
      deletes: ["removed"],
    });
    expect(await shown(behind)).toEqual(both("extra=c k=c older=c"));
    await behind.cycle();
    const cloud = both("k=b older=a removed=a");
    expect(await shown(behind)).toEqual(cloud);

    // Nothing of the refused run reaches the cloud afterwards.
    await behind.cycle();
    await updated.cycle();
    expect(await shown(updated)).toEqual(cloud);
    const fresh = await w.device("fresh");
    await fresh.cycle();
    expect(await shown(fresh)).toEqual(cloud);
  });

  it("does not leave the refused run reading as saved", async () => {
    const { behind, answer } = await overtaken({ whole: true });
    expect(answer).toMatchObject({ result: "queued", outcome: "succeeded" });
    await behind.cycle();

    // The answer a host gets when it asks again is the one `end` gives when
    // it meets the newer version itself.
    expect(await behind.sync.intake.end("refused", {} as never)).toMatchObject({
      result: "no_checkpoint",
      outcome: "failed",
      updateRequired: true,
      unconfirmed: true,
      coveredStreams: [],
      provenFullStreams: [],
      streamStatus: { [STREAMS[0]!]: "held", [STREAMS[1]!]: "held" },
    });
    const status = await behind.sync.intake.publicationStatus("refused");
    expect(status.state).not.toBe("published");
    expect(status.streams).toEqual(
      STREAMS.map((name) => ({
        name,
        state: "superseded",
        reason: "connector_update_required",
      })),
    );
  });

  it("keeps showing the stream while the cloud's rows cannot be fetched", async () => {
    let storageDown = false;
    const dbFile = tempDbFile();
    const { behind } = await overtaken({
      device: {
        dbFile,
        beforeGet: async () => {
          if (storageDown) throw new Error("storage is down");
        },
      },
    });
    // The device hears of the newer version, and loses storage before it can
    // read the log again.
    await behind.sync.apply();
    expect(await shown(behind)).toEqual(both("k=c"));
    storageDown = true;
    await expect(behind.cycle()).rejects.toThrow("storage is down");
    expect(await shown(behind)).toEqual(both("k=c"));

    // A new process owes the read still, and publishes nothing before it.
    const next = await behind.restart();
    await next.sync.cycle();
    expect(await shown({ ...behind, db: next.db })).toEqual(both("k=c"));

    storageDown = false;
    await next.sync.cycle();
    expect(await shown({ ...behind, db: next.db })).toEqual(both("k=b"));
  });

  it("publishes what a newer run saw while the refused rows were still shown", async () => {
    let storageDown = false;
    const { behind, updated } = await overtaken({
      refused: { k: "c", extra: "c" },
      device: {
        beforeGet: async () => {
          if (storageDown) throw new Error("storage is down");
        },
      },
    });
    await behind.sync.apply();
    const endNewer = await collect(behind, "newer", NEW, { extra: "c" });
    storageDown = true;
    await expect(behind.cycle()).rejects.toThrow("storage is down");
    await endNewer();
    storageDown = false;
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("extra=c k=b"));
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("extra=c k=b"));
  });

  it("shows the cloud's rows on a device that loads its sources progressively", async () => {
    const { behind } = await overtaken({
      device: { progressiveFirstLoad: true },
    });
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("k=b"));
    expect(await behind.db.query("SELECT stream FROM stream_partial")).toEqual(
      [],
    );
  });

  it("gets the rows back from a snapshot the log was folded into since", async () => {
    let foldedAtTheDebt = 0;
    // The log folds after 27 small segments; one of these lengths puts
    // the fold exactly at the position where the device owes the read.
    for (let grow = 24; grow <= 27; grow += 1) {
      let storageDown = false;
      const { behind, updated, w } = await overtaken({
        first: { k: "a", older: "a" },
        refused: { k: "c", older: "c" },
        grow,
        device: {
          beforeGet: async () => {
            if (storageDown) throw new Error("storage is down");
          },
        },
      });
      await behind.sync.apply();
      storageDown = true;
      await expect(behind.cycle()).rejects.toThrow("storage is down");
      const owedAt = await behind.position();
      await (
        await collect(updated, "after", NEW, { after: "1" })
      )();
      await updated.cycle();
      storageDown = false;
      await behind.cycle();

      const segments = await w.segments();
      const head = segments.get(Math.max(...segments.keys()))!;
      if (head.snapshot && head.base === owedAt) foldedAtTheDebt += 1;
      expect(await shown(behind)).toEqual(
        both(`after=1 grown=${grow - 1} k=b older=a`),
      );
      expect(await behind.rows()).toEqual(await updated.rows());
      await closeWorldDrivers();
    }
    expect(foldedAtTheDebt).toBeGreaterThan(0);
  }, 60_000);

  it("does not leave a run reading as saved that its own changed key refused", async () => {
    // No other device and no older version: the planner refuses at publish a
    // primary key that changed, though an earlier build's `end` accepted it.
    const w = await world({ streams: STREAMS.length });
    const device = await w.device("only");
    await (
      await collect(device, "first", OLD, { k: "a" })
    )();
    await device.cycle();
    const same = keyedBy(device, ["id", "v"]);
    const keyed = same.sync;
    const end = await collect(same, "keyed", NEW, { k: "b" }, { whole: true });
    expect(await endedByEarlierBuild(device, ["id", "v"], end)).toMatchObject({
      updateRequired: false,
      coveredStreams: STREAMS,
    });
    await keyed.cycle();
    expect(await shown(device)).toEqual(both("k=a"));
    expect(await keyed.intake.end("keyed", {} as never)).toMatchObject({
      result: "no_checkpoint",
      // The newest connector is installed already.
      updateRequired: false,
      coveredStreams: [],
    });
  });

  it("reads nothing again when the refused run had only new keys", async () => {
    const w = await world({ streams: STREAMS.length });
    const device = await w.device("only");
    await (
      await collect(device, "first", OLD, { k: "a" })
    )();
    await device.cycle();
    const keyed = keyedBy(device, ["id", "v"]);
    const before = device.gets.length;
    for (const runId of ["one", "two", "three"]) {
      await endedByEarlierBuild(
        device,
        ["id", "v"],
        await collect(keyed, runId, NEW, { k: "b" }, { whole: true }),
      );
      await keyed.sync.cycle();
      expect(await shown(device)).toEqual(both("k=a"));
    }
    expect(device.gets.length).toBe(before);
  });

  it("gets back a row that only a skipped segment held", async () => {
    // The refused run wrote a key this device did not have, and the log's row
    // for it came after.
    const { behind } = await overtaken({
      cloud: { n: "b" },
      refused: { n: "c" },
    });
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("k=a n=b"));
  });

  it.each(["replaced", "deleted"])(
    "gets back a row that a run with another key %s",
    async (how) => {
      // A key is its values: `v` = "k" names the row that `id` = "k" does.
      const w = await world({ streams: STREAMS.length });
      const device = await w.device("only");
      await (
        await collect(device, "first", OLD, { k: "a" })
      )();
      await device.cycle();
      const keyed = keyedBy(device, ["v"]);
      const observedAt = ++observed;
      device.deps.stampClock.refresh(observedAt);
      await keyed.sync.intake.begin("keyed", {
        connector: CONNECTOR,
        artifactDigest: `${CONNECTOR}@${NEW}`,
        owner: { address: OWNER, leaseId: null },
        wantFull: true,
        observedAt,
      });
      await keyed.sync.intake.batch("keyed", {
        batch: 0,
        records: STREAMS.map((stream) => ({
          stream,
          ...(how === "deleted" ? { op: "delete" as const } : {}),
          data: { id: "z", v: "k" },
        })),
      });
      await endedByEarlierBuild(device, ["v"], () =>
        keyed.sync.intake.end(
          "keyed",
          endRequest({
            lastBatch: 0,
            streams: STREAMS,
            [how === "deleted" ? "deleted" : "live"]: STREAMS,
            provenFullStreams: STREAMS,
          }),
        ),
      );
      expect(await shown(device)).toEqual(both(how === "deleted" ? "" : "z=k"));
      await keyed.sync.cycle();
      expect(await shown(device)).toEqual(both("k=a"));
    },
  );

  it("does not ask for an update after a run that only came too late", async () => {
    const w = await world({ streams: STREAMS.length });
    const device = await w.device("only", { dbFile: tempDbFile() });
    const endLate = await collect(device, "late", NEW, { k: "late" });
    await (
      await collect(device, "newer", NEW, { k: "b" })
    )();
    const answer = await endLate();
    expect(answer).toMatchObject({ updateRequired: false });
    const reasons = await device.db.query(
      "SELECT DISTINCT reason FROM run_streams WHERE run_id = 'late'",
    );
    expect(reasons).toEqual([{ reason: "out_of_order" }]);
    const next = await device.restart();
    await next.sync.cycle();
    expect(await next.sync.intake.end("late", {} as never)).toEqual(answer);
  });

  it("a later import with the newer version starts from the cloud's rows", async () => {
    const { behind, updated } = await overtaken();
    await behind.cycle();
    await (
      await collect(behind, "updated-here", NEW, { k: "d", extra: "d" })
    )();
    await behind.cycle();
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("extra=d k=d"));
  });

  it("loses nothing when both devices run the same version", async () => {
    const w = await world({ streams: STREAMS.length });
    const one = await w.device("one");
    const two = await w.device("two");
    await (
      await collect(two, "first", NEW, { k: "a", older: "a" })
    )();
    await two.cycle();
    await one.cycle();
    const endOne = await collect(one, "one", NEW, { k: "b" });
    const endTwo = await collect(two, "two", NEW, { k: "c", older: "c" });
    await endTwo();
    await endOne();
    await one.cycle();
    await two.cycle();
    await one.cycle();
    expect(await shown(two)).toEqual(both("k=c older=c"));
    expect(await shown(one)).toEqual(both("k=c older=c"));
  });
});

describe("what the refused run deleted and what later runs saw", () => {
  it.each(["one sync later", "after a restart"])(
    "keeps a delete of the person, not the refused run's (%s)",
    async (when) => {
      const dbFile = tempDbFile();
      const { behind, updated, w } = await overtaken({
        first: { k: "a", removed: "a", gone: "a" },
        refused: { k: "c" },
        deletes: ["removed", "gone"],
        device: { dbFile },
      });
      // Like the owner's delete of one record: a run of its own.
      await (
        await collect(behind, "person", NEW, {}, { deletes: ["gone"] })
      )();
      let device: Device = behind;
      if (when === "after a restart") {
        const next = await behind.restart();
        device = { ...behind, db: next.db, sync: next.sync } as Device;
      }
      await device.sync.cycle();
      expect(await shown(device)).toEqual(both("k=b removed=a"));
      await device.sync.cycle();
      await updated.cycle();
      expect(await shown(updated)).toEqual(both("k=b removed=a"));
      const fresh = await w.device("fresh");
      await fresh.cycle();
      expect(await shown(fresh)).toEqual(both("k=b removed=a"));
    },
  );

  it.each([true, false])(
    "publishes a row a newer run saw again before the refusal (whole: %s)",
    async (whole) => {
      const { behind, updated, w } = await overtaken({
        refused: { k: "c", extra: "c" },
      });
      await (
        await collect(behind, "newer", NEW, { extra: "c", k: "d" }, { whole })
      )();
      await behind.cycle();
      await behind.cycle();
      expect(await shown(behind)).toEqual(both("extra=c k=d"));
      expect((await behind.sync.intake.publicationStatus("newer")).state).toBe(
        "published",
      );
      await updated.cycle();
      expect(await shown(updated)).toEqual(both("extra=c k=d"));
      const fresh = await w.device("fresh");
      await fresh.cycle();
      expect(await shown(fresh)).toEqual(both("extra=c k=d"));
    },
  );
});

const person = (instance: string) =>
  instance === "handle" ? { connector: CONNECTOR, namespace: "" } : null;
/** The person deletes one record of every stream, as the app does. */
async function deleteAsPerson(
  device: Device,
  key: string,
  sync: Device["sync"] = device.sync,
) {
  device.deps.stampClock.refresh(++observed);
  const remove = sync.ownerRecordDelete(
    person,
    (connector, version) => `${connector}@${version ?? OLD}`,
  );
  const results = [];
  for (const stream of STREAMS)
    results.push(
      (await remove({ instance: "handle", stream, recordKey: key })).kind,
    );
  return results;
}

/** The device with a connector that changed the key of every stream. */
const keyedBy = (device: Device, primaryKey: readonly string[]) =>
  ({
    ...device,
    sync: createLocalSync(device.deps, {
      resolveArtifact: async () => ({
        connector: CONNECTOR,
        version: NEW,
        streams: STREAMS.map((name) => ({
          name,
          semantics: "mutable_state" as const,
          primaryKey: [...primaryKey],
          coverageStrategy: "full_inventory" as const,
        })),
      }),
    }),
  }) as Device;

/**
 * Ends a run with a changed key as a build before `key_changed` did: it was
 * accepted, its key became the stream's own, and only publish refused it.
 */
async function endedByEarlierBuild<T>(
  device: Device,
  primaryKey: readonly string[],
  end: () => Promise<T>,
): Promise<T> {
  const published = await device.db.query<{
    stream: string;
    version: number;
    primary_key: string;
  }>("SELECT stream, version, primary_key FROM stream_versions");
  const key = JSON.stringify(primaryKey);
  await device.db.batch([
    { sql: "UPDATE stream_versions SET primary_key = ?", params: [key] },
    { sql: "UPDATE stream_state SET primary_key = ?", params: [key] },
  ]);
  const answer = await end();
  await device.db.batch(
    published.map((row) => ({
      sql: "UPDATE stream_versions SET primary_key = ? WHERE stream = ? AND version = ?",
      params: [row.primary_key, row.stream, row.version],
    })),
  );
  expect(
    await device.db.query(
      "SELECT DISTINCT rs.decision, s.primary_key FROM run_streams rs JOIN stream_state s ON s.stream = rs.stream WHERE rs.publication_state = 'pending'",
    ),
  ).toEqual([{ decision: "publish", primary_key: key }]);
  return answer;
}

describe("a record the person deletes under an older connector version", () => {
  const rows = { k: "a", secret: "a" };
  async function twoDevices(
    options: Parameters<World["device"]>[1] = {},
    publishWhileCollecting = false,
  ) {
    const w = await world({
      streams: STREAMS.length,
      publishWhileCollecting,
    });
    const updated = await w.device("updated");
    const behind = await w.device("behind", options);
    await (
      await collect(behind, "first", OLD, rows, { whole: true })
    )();
    await behind.cycle();
    await updated.cycle();
    const everywhere = async (
      value: string,
      device: Device = behind,
      sync: Device["sync"] = device.sync,
    ) => {
      for (let i = 0; i < 2; i += 1) {
        await sync.cycle();
        expect(await shown(device)).toEqual(both(value));
      }
      await updated.cycle();
      expect(await shown(updated)).toEqual(both(value));
      const fresh = await w.device("fresh");
      await fresh.cycle();
      expect(await shown(fresh)).toEqual(both(value));
    };
    return { w, updated, behind, everywhere };
  }

  it.each([false, true])(
    "is gone everywhere when another device saved with a newer one meanwhile (publish while collecting: %s)",
    async (publishWhileCollecting) => {
      const { w, updated, behind, everywhere } = await twoDevices(
        {},
        publishWhileCollecting,
      );
      const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
      expect(await deleteAsPerson(behind, "secret")).toEqual(both("deleted"));
      await endCloud();
      await updated.cycle();
      await everywhere("k=b");
      // Older clients read the segment as any other: the newer version stays.
      const segments = await w.segments();
      const head = segments.get(Math.max(...segments.keys()))!;
      expect(head.operations.map(({ kind }) => kind)).toEqual(both("delete"));
      expect(head.streams.map(({ profile }) => profile.version)).toEqual(
        both(NEW),
      );
    },
  );

  it("is accepted when the device already knows the newer version", async () => {
    const { updated, behind, everywhere } = await twoDevices();
    await (
      await collect(updated, "cloud", NEW, { k: "b" })
    )();
    await updated.cycle();
    await behind.cycle();
    expect(await deleteAsPerson(behind, "secret")).toEqual(both("deleted"));
    await everywhere("k=b");
  });

  it("is accepted when a newer version wrote the stream's cursor", async () => {
    const { behind, everywhere } = await twoDevices();
    await behind.db.batch([
      {
        sql: "UPDATE stream_state SET cursor_version = ?, needs_full = 0",
        params: [NEW],
      },
      {
        sql: "UPDATE connections SET checkpoint = ?",
        params: [
          JSON.stringify(Object.fromEntries(STREAMS.map((s) => [s, 1]))),
        ],
      },
    ]);
    expect(await deleteAsPerson(behind, "secret")).toEqual(both("deleted"));
    await everywhere("k=a");
  });

  it("is kept through a restart when it was made offline", async () => {
    const { updated, behind, everywhere } = await twoDevices({
      dbFile: tempDbFile(),
    });
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    const online = { ...behind.deps.registry };
    const offline = async () => {
      throw new RegistryUnavailableError("offline");
    };
    Object.assign(behind.deps.registry, {
      read: offline,
      listControlRows: offline,
      listOwnerRows: offline,
      listStreamRows: offline,
    });
    expect(await deleteAsPerson(behind, "secret")).toEqual(both("deleted"));
    await endCloud();
    await updated.cycle();
    Object.assign(behind.deps.registry, online);
    const next = await behind.restart();
    await everywhere("k=b", { ...behind, db: next.db } as Device, next.sync);
  });

  it("is accepted after the log refused another key for the stream", async () => {
    const { behind, everywhere } = await twoDevices();
    const keyed = keyedBy(behind, ["id", "v"]);
    await endedByEarlierBuild(
      behind,
      ["id", "v"],
      await collect(keyed, "keyed", NEW, { k: "b" }, { whole: true }),
    );
    await keyed.sync.cycle();
    expect(await shown(behind)).toEqual(both("k=a secret=a"));
    expect(await deleteAsPerson(behind, "secret", keyed.sync)).toEqual(
      both("deleted"),
    );
    await everywhere("k=a", behind, keyed.sync);
  });

  it("is asked for again while an import with another key is still being saved", async () => {
    const { behind, everywhere } = await twoDevices();
    const keyed = keyedBy(behind, ["v"]);
    await endedByEarlierBuild(
      behind,
      ["v"],
      await collect(keyed, "keyed", NEW, { k: "b" }, { whole: true }),
    );
    behind.deps.stampClock.refresh(++observed);
    const remove = keyed.sync.ownerRecordDelete(
      person,
      (connector, version) => `${connector}@${version ?? OLD}`,
    );
    const request = {
      instance: "handle",
      stream: STREAMS[0]!,
      recordKey: "b",
    };
    expect(await remove(request)).toMatchObject({
      kind: "refused",
      code: "import_not_published",
      retryable: true,
    });
    // The import is refused at publish, and its row goes with it.
    await keyed.sync.cycle();
    expect(await remove(request)).toEqual({ kind: "not_found" });
    await everywhere("k=a secret=a", behind, keyed.sync);
  });

  it("does not let an import delete with an older version", async () => {
    const { updated, behind } = await twoDevices();
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    const [stream] = STREAMS;
    // The same request, and every way to ask for the exemption.
    const request = {
      connector: CONNECTOR,
      artifactDigest: `${CONNECTOR}@${OLD}`,
      owner: { address: OWNER, leaseId: null },
      selectedStreams: [stream],
      streams: [{ name: stream, resumed: true }],
      observedAt: ++observed,
      ownerDelete: true,
    };
    behind.deps.stampClock.refresh(observed);
    const begin = behind.sync.intake.begin as (
      ...args: unknown[]
    ) => Promise<unknown>;
    await begin(
      "import",
      request,
      { ownerDelete: true },
      { ownerDelete: true },
    );
    await behind.sync.intake.batch("import", {
      batch: 0,
      records: [
        {
          stream: stream!,
          op: "delete",
          key: "secret",
          data: { id: "secret" },
        },
      ],
    });
    await behind.sync.intake.end("import", {
      wireDialect: "connector-end-evidence/1",
      lastBatch: 0,
      selectedStreams: [stream],
      done: { status: "succeeded", recordsEmitted: 1 },
      errors: [],
      checkpoints: {},
      preflightExcludedStreams: [],
      detailCoverage: {},
      invalidDetailCoverageStreams: [],
      wholeStreamEvidence: [],
    } as never);
    await endCloud();
    await updated.cycle();
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("k=b secret=a"));
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=b secret=a"));
  });

  /**
   * An older build refused the person's delete here, and hides the record. A
   * refused import has then taken over `k`, and the log is still to be read.
   */
  async function hiddenByAnOlderBuild(beforeGet?: (key: string) => void) {
    const { updated, behind } = await twoDevices({
      dbFile: tempDbFile(),
      beforeGet: async (key: string) => beforeGet?.(key),
    } as never);
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    await deleteAsPerson(behind, "secret");
    const ids = (
      await behind.db.query<{ run_id: string }>(
        "SELECT run_id FROM runs WHERE run_id <> 'first'",
      )
    ).map(({ run_id }) => run_id);
    // Those builds did not mark the run.
    await behind.db.batch([
      {
        sql: "UPDATE runs SET begin_response = json_remove(begin_response, '$.ownerDelete')",
        params: [],
      },
    ]);
    await endCloud();
    await updated.cycle();
    await behind.sync.apply();
    for (const [i, id] of ids.entries())
      await removeAsOlderBuildsDid(behind, id, [STREAMS[i]!]);
    await behind.db.batch([{ sql: "DELETE FROM record_changes", params: [] }]);
    const next = await behind.restart();
    const device = {
      ...behind,
      deps: next.deps,
      db: next.db,
      sync: next.sync,
    } as Device;
    await device.sync.cycle();
    expect(await shown(device)).toEqual(both("k=b"));
    const endNext = await collect(updated, "next", "0.3.40", { k: "d" });
    await (
      await collect(device, "refused", NEW, { k: "c" })
    )();
    await endNext();
    await updated.cycle();
    return { updated, device };
  }

  it("stays hidden, unsent, where an older build had refused it", async () => {
    const { updated, device } = await hiddenByAnOlderBuild();
    // The refused import makes the device read the log again. The record stays
    // hidden, and what that import took over comes back.
    await device.sync.cycle();
    expect(await shown(device)).toEqual(both("k=d"));
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=d secret=a"));
  });

  it.each([false, true])(
    "stays hidden when the read of the log stops half way, and the retry takes the newest rows (an import in between: %s)",
    async (imported) => {
      let blocked = (_key: string) => false;
      const { updated, device } = await hiddenByAnOlderBuild((key) => {
        if (blocked(key)) throw new Error("storage is down");
      });
      await device.sync.apply();
      const first = device.puts.find((key) => isSegment(key))!;
      blocked = (key) => isSegment(key) && key !== first;
      await device.sync.cycle().catch(() => {});
      // Only the oldest segment was read.
      expect(await shown(device)).toEqual(both("k=a"));
      if (imported)
        await (
          await collect(device, "newer", "0.3.40", { k: "e" })
        )();
      blocked = () => false;
      await device.sync.cycle();
      const k = imported ? "e" : "d";
      expect(await shown(device)).toEqual(both(`k=${k}`));
      await updated.cycle();
      expect(await shown(updated)).toEqual(both(`k=${k} secret=a`));
    },
  );

  it("is sent as the person's after a refused import that deleted it too", async () => {
    const { w, updated, behind } = await twoDevices();
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    await deleteAsPerson(behind, "secret");
    await (
      await collect(behind, "refused", OLD, {}, { deletes: ["secret"] })
    )();
    await endCloud();
    await updated.cycle();
    await behind.cycle();
    const segments = await w.segments();
    const head = segments.get(Math.max(...segments.keys()))!;
    expect(head.operations).toHaveLength(2);
    for (const operation of head.operations)
      expect(operation).toMatchObject({
        kind: "delete",
        stamp: { r: expect.stringMatching(/^behind-/) },
      });
  });

  it("is still sent after a refused import that listed the record again", async () => {
    const { updated, behind } = await twoDevices();
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    await deleteAsPerson(behind, "secret");
    await (
      await collect(behind, "refused", OLD, { k: "c", secret: "c" })
    )();
    await endCloud();
    await updated.cycle();
    // The refused rows cannot be settled: the first segment is gone.
    const first = behind.puts.find((key) => isSegment(key))!;
    const get = behind.deps.blobs.get;
    behind.deps.blobs.get = async (key: string) =>
      key === first ? null : get(key);
    for (let i = 0; i < 4; i += 1) await behind.cycle().catch(() => {});
    expect(await shown(behind)).toEqual(both("k=b"));
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=b"));
  });

  it("deletes the whole source too", async () => {
    const { updated, behind } = await twoDevices();
    const endCloud = await collect(updated, "cloud", NEW, { k: "b" });
    await endCloud();
    await updated.cycle();
    await behind.sync.deleter.requestConnectionDelete(CONNECTOR);
    await behind.cycle();
    await updated.sync.cycle();
    expect(await shown(behind)).toEqual(both(""));
    expect(await shown(updated)).toEqual(both(""));
  });
});

describe("while the log cannot be read again", () => {
  async function owing(refusesKey: (key: string) => boolean) {
    const state = { down: false, registryDown: false };
    const result = await overtaken({
      first: { k: "a", older: "a" },
      refused: { k: "c", older: "c", extra: "c" },
      device: {
        dbFile: tempDbFile(),
        beforeGet: async (key: string) => {
          if (state.down && refusesKey(key)) throw new Error("storage is down");
        },
      } as never,
    });
    await result.behind.sync.apply();
    state.down = true;
    return { ...result, state };
  }

  it("counts a segment that is missing or damaged, and one that only does not answer", async () => {
    for (const fault of ["missing", "damaged"] as const) {
      const { behind, updated } = await owing(() => false);
      const name = behind.puts.find((key) => isSegment(key))!;
      const get = behind.deps.blobs.get;
      behind.deps.blobs.get = async (key: string) =>
        key !== name
          ? get(key)
          : fault === "missing"
            ? null
            : new Uint8Array([1, 2, 3]);
      let failed = 0;
      for (let i = 0; i < 4; i += 1)
        await behind.cycle().catch(() => (failed += 1));
      expect(failed).toBe(2);
      expect(await shown(behind)).toEqual(both("extra=c k=b older=c"));
      // The debt ended: nothing is fetched any more.
      const before = behind.gets.length;
      await behind.cycle();
      expect(behind.gets.length).toBe(before);
      // A later import that sees a kept row saves it as its own.
      await (
        await collect(behind, "newer", NEW, { extra: "c" })
      )();
      await behind.cycle();
      await updated.cycle();
      expect(await shown(updated)).toEqual(both("extra=c k=b older=a"));
      await closeWorldDrivers();
    }
  });

  it("still accepts an import, and publishes it once the log is back", async () => {
    const { behind, updated, state } = await owing(() => true);
    await expect(behind.cycle()).rejects.toThrow("storage is down");
    const online = behind.deps.registry.read;
    behind.deps.registry.read = async () => {
      throw new RegistryUnavailableError("offline");
    };
    const end = await collect(behind, "newer", NEW, { extra: "c", mine: "d" });
    await end();
    behind.deps.registry.read = online;
    expect(await shown(behind)).toEqual(both("extra=c k=c mine=d older=c"));
    state.down = false;
    await behind.cycle();
    const all = both("extra=c k=b mine=d older=a");
    expect(await shown(behind)).toEqual(all);
    await updated.cycle();
    expect(await shown(updated)).toEqual(all);
  });

  it("goes on without an old segment that is gone for good, and deletes nothing shown", async () => {
    let first = "";
    const { behind, updated, state } = await owing((key) => key === first);
    first = behind.puts.find((key) => isSegment(key))!;
    let failed = 0;
    for (let i = 0; i < 4; i += 1)
      await behind.cycle().catch(() => (failed += 1));
    expect(failed).toBeLessThan(3);
    // The newer segment was read. The rows of the lost one stay as they are.
    expect(await shown(behind)).toEqual(both("extra=c k=b older=c"));
    await (
      await collect(behind, "newer", NEW, { mine: "d" })
    )();
    await behind.cycle();
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=b mine=d older=a"));
    expect(state.down).toBe(true);
  });

  it("does not trip a second publish when the read fails once", async () => {
    const { behind, updated, state } = await owing(() => true);
    await (
      await collect(behind, "newer", NEW, { mine: "d" })
    )();
    const publish = () => publishLog(behind.deps, CONNECTION_ID);
    const results = await Promise.allSettled([publish(), publish(), publish()]);
    // Two reads fail for good reason. After the third the publish goes on.
    expect(results.map(({ status }) => status)).toEqual([
      "rejected",
      "rejected",
      "fulfilled",
    ]);
    for (const result of results)
      if (result.status === "rejected")
        expect(String(result.reason)).toContain("storage");
    state.down = false;
    await behind.cycle();
    const all = both("k=b mine=d older=a");
    expect(await shown(behind)).toEqual(all);
    await updated.cycle();
    expect(await shown(updated)).toEqual(all);
  });

  it("sends the other changes of a source that keeps a leftover row", async () => {
    let first = "";
    const { behind, updated } = await owing((key) => key === first);
    first = behind.puts.find((key) => isSegment(key))!;
    for (let i = 0; i < 4; i += 1) await behind.cycle().catch(() => {});
    // `older` is such a row. A change of its key still waits.
    await behind.db.batch(
      withOrigin("local", [
        {
          sql: "UPDATE records SET body_sha256 = 'pending' WHERE record_key = 'older'",
          params: [],
        },
      ]),
    );
    await (
      await collect(behind, "newer", NEW, { mine: "d" })
    )();
    await behind.cycle();
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=b mine=d older=a"));
  });

  it("a row that an import no longer lists can return, until the next full import", async () => {
    // The refused run deleted `gone`. The log still holds it, and the next
    // import cannot drop what this device does not have.
    const state = { down: false };
    const { behind, updated } = await overtaken({
      first: { k: "a", gone: "a" },
      refused: { k: "c" },
      deletes: ["gone"],
      device: {
        beforeGet: async () => {
          if (state.down) throw new Error("storage is down");
        },
      },
    });
    await behind.sync.apply();
    state.down = true;
    for (let i = 0; i < 3; i += 1) await behind.cycle().catch(() => {});
    await (
      await collect(behind, "full", NEW, { k: "d" }, { whole: true })
    )();
    await behind.cycle();
    expect(await shown(behind)).toEqual(both("k=d"));
    state.down = false;
    await behind.cycle();
    await updated.cycle();
    // The cloud and every device agree on it.
    expect(await shown(updated)).toEqual(both("gone=a k=d"));
    expect(await shown(behind)).toEqual(both("gone=a k=d"));
    await (
      await collect(behind, "full-again", NEW, { k: "d" }, { whole: true })
    )();
    await behind.cycle();
    await updated.cycle();
    expect(await shown(behind)).toEqual(both("k=d"));
    expect(await shown(updated)).toEqual(both("k=d"));
  });

  it("survives an older build in between", async () => {
    const { behind, updated, state } = await owing(() => true);
    await expect(behind.cycle()).rejects.toThrow("storage is down");
    // An older build knows neither the debt nor the withdrawn rows, and clears
    // the mark with its next complete apply.
    await behind.db.batch([
      { sql: "UPDATE connections SET apply_partial = 0", params: [] },
    ]);
    state.down = false;
    await (
      await collect(behind, "newer", NEW, { extra: "c" })
    )();
    const next = await behind.restart();
    await next.sync.cycle();
    const all = both("extra=c k=b older=a");
    expect(await shown({ ...behind, db: next.db })).toEqual(all);
    await updated.cycle();
    expect(await shown(updated)).toEqual(all);
  });
});

/** What a build before this one did with a refused run: its rows go, the rest stays. */
async function removeAsOlderBuildsDid(
  device: Device,
  runId: string,
  streams: readonly string[] = STREAMS,
) {
  const [run] = await device.db.query<{ o: number }>(
    "SELECT o FROM runs WHERE run_id = ?",
    [runId],
  );
  await device.db.batch(
    withOrigin(
      "purge",
      streams.flatMap((stream) => [
        {
          sql: "DELETE FROM records WHERE connection_id = ? AND stream = ? AND stamp_o = ? AND stamp_r = ?",
          params: [CONNECTION_ID, stream, run!.o, runId],
        },
        {
          sql: "UPDATE records SET seen_o = NULL, seen_r = NULL WHERE connection_id = ? AND stream = ? AND seen_o = ? AND seen_r = ?",
          params: [CONNECTION_ID, stream, run!.o, runId],
        },
        {
          sql: `UPDATE run_streams SET decision = 'refused', reason = 'connector_update_required',
                  publication_state = 'superseded', publication_reason = 'connector_update_required'
                WHERE run_id = ? AND stream = ?`,
          params: [runId, stream],
        },
      ]),
    ),
  );
}

describe("a device that an older build left with an empty source", () => {
  it("gets its rows back on a sync, with no import and nothing new in the cloud", async () => {
    const { behind, updated } = await overtaken({
      first: { k: "a", removed: "a" },
      deletes: ["removed"],
      device: { dbFile: tempDbFile() },
    });
    await behind.sync.apply();
    await removeAsOlderBuildsDid(behind, "refused");
    expect(await shown(behind)).toEqual(both(""));

    const next = await behind.restart();
    const device = { ...behind, db: next.db };
    await next.sync.cycle();
    expect(await shown(device)).toEqual(both("k=b removed=a"));
    expect(await next.sync.intake.end("refused", {} as never)).toMatchObject({
      updateRequired: true,
      coveredStreams: [],
    });

    // The read is owed once: the next process does not repeat it.
    const later = await behind.restart();
    const before = behind.gets.length;
    await later.sync.cycle();
    expect(behind.gets.length).toBe(before);
    await updated.cycle();
    expect(await shown(updated)).toEqual(both("k=b removed=a"));
  });

  it("gets them back when only a delta with nothing in it arrives", async () => {
    const { behind } = await overtaken({ device: { dbFile: tempDbFile() } });
    await behind.sync.apply();
    await removeAsOlderBuildsDid(behind, "refused");
    const next = await behind.restart();
    await next.sync.applyDelta({
      since: "1",
      cursor: "1",
      reset: false,
      gone: [],
      rows: [],
      serversChanged: false,
    } as never);
    expect(await shown({ ...behind, db: next.db })).toEqual(both("k=b"));
  });

  it("does not read the log again for a run its own end refused", async () => {
    const w = await world({ streams: STREAMS.length });
    const updated = await w.device("updated");
    const behind = await w.device("behind", { dbFile: tempDbFile() });
    await (
      await collect(updated, "cloud", NEW, { k: "b" })
    )();
    await updated.cycle();
    await behind.cycle();
    await (
      await collect(behind, "refused", OLD, { k: "c" })
    )();
    const next = await behind.restart();
    const before = behind.gets.length;
    await next.sync.cycle();
    expect(behind.gets.length).toBe(before);
    expect(await shown({ ...behind, db: next.db })).toEqual(both("k=b"));
  });
});
