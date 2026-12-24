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
import { createLocalSync } from "../../../core/src/localdb/index.js";
import { dropRunRows, withOrigin } from "../../../core/src/localdb/merge.js";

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
  options: { whole?: boolean; deletes?: readonly string[] } = {},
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
  return () =>
    device.sync.intake.end(runId, {
      wireDialect: "connector-end-evidence/1",
      lastBatch: 0,
      selectedStreams: STREAMS,
      covered: whole ? STREAMS : [],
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
    // primary key that changed, though `end` accepted it.
    const w = await world({ streams: STREAMS.length });
    const device = await w.device("only");
    await (
      await collect(device, "first", OLD, { k: "a" })
    )();
    await device.cycle();
    const keyed = createLocalSync(device.deps, {
      resolveArtifact: async () => ({
        connector: CONNECTOR,
        version: NEW,
        streams: STREAMS.map((name) => ({
          name,
          semantics: "mutable_state" as const,
          primaryKey: ["id", "v"],
          coverageStrategy: "full_inventory" as const,
        })),
      }),
    });
    const same = { ...device, sync: keyed } as Device;
    const end = await collect(same, "keyed", NEW, { k: "b" }, { whole: true });
    expect(await end()).toMatchObject({ updateRequired: false });
    await keyed.cycle();
    expect(await shown(device)).toEqual(both("k=a"));
    expect(await keyed.intake.end("keyed", {} as never)).toMatchObject({
      result: "no_checkpoint",
      updateRequired: true,
      coveredStreams: [],
    });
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

/** What a build before this one did with a refused run: its rows go, the rest stays. */
async function removeAsOlderBuildsDid(device: Device, runId: string) {
  const [run] = await device.db.query<{ o: number }>(
    "SELECT o FROM runs WHERE run_id = ?",
    [runId],
  );
  await device.db.batch(
    withOrigin(
      "purge",
      STREAMS.flatMap((stream) => [
        ...dropRunRows(CONNECTION_ID, stream, run!.o, runId),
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
      device: { dbFile: tempDbFile() },
    });
    await behind.sync.apply();
    await removeAsOlderBuildsDid(behind, "refused");
    expect(await shown(behind)).toEqual(both(""));

    const next = await behind.restart();
    const device = { ...behind, db: next.db };
    await next.sync.cycle();
    expect(await shown(device)).toEqual(both("k=b"));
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
    expect(await shown(updated)).toEqual(both("k=b"));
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
