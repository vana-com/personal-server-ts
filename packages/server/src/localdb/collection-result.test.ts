import { afterEach, expect, it } from "vitest";
import {
  CONNECTOR,
  OWNER,
  closeWorldDrivers,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const [WHOLE, WINDOW] = ["s0", "s1"] as const;
const streams = [WHOLE, WINDOW];
const plain = (stream: string, considered = 1, covered = considered) => ({
  stream,
  state_stream: stream,
  required_keys: [],
  hydrated_keys: [],
  considered,
  covered,
});
const skip = (reason: string, scope: unknown) => ({
  kind: "skip_result",
  scope,
  reason,
});
const onWindow = { kind: "stream", stream: WINDOW };

type World = Awaited<ReturnType<typeof world>>;
type Device = Awaited<ReturnType<World["device"]>>;

/** One import: `s0` is proven whole; `end` says what happened to `s1`. */
async function collect(
  device: Device,
  runId: string,
  end: Record<string, unknown> = {},
  id = "row",
) {
  await device.sync.intake.begin(runId, {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: streams,
    wantFull: true,
    source_account: { kind: "fixture", id: "one" },
    connect: true,
    join: true,
  });
  await device.sync.intake.batch(runId, {
    batch: 0,
    records: streams.map((stream) => ({ stream, data: { id } })),
  });
  return device.sync.intake.end(runId, {
    wireDialect: "connector-end-evidence/1",
    lastBatch: 0,
    selectedStreams: streams,
    covered: [WHOLE],
    done: { status: "succeeded" },
    errors: [],
    checkpoints: { [WHOLE]: "whole", [WINDOW]: "window" },
    preflightExcludedStreams: [],
    detailCoverage: { [WHOLE]: plain(WHOLE), [WINDOW]: plain(WINDOW) },
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [{ stream: WHOLE, report: plain(WHOLE) }],
    ...end,
  });
}

/** What an owner's client is told, by the status and by the listing. */
async function told(device: Device) {
  const status = await device.sync.listing.status();
  const listing = await device.sync.listing.listScopes({
    canRead: () => true,
    includeIncomplete: true,
  });
  const head = status.connections[0]!.streams[WINDOW]!;
  const row = listing.find(({ scope }) => scope.endsWith(`.${WINDOW}`));
  expect(row?.collectionResult).toBe(head.collectionResult);
  // The new field changes neither fact that readers and deletes go by.
  expect(row?.dataStatus).toBe("incomplete");
  expect(head).toMatchObject({ live: true, complete: false });
  expect(status.connections[0]!.streams[WHOLE]).not.toHaveProperty(
    "collectionResult",
  );
  return head.collectionResult;
}

it.each<[string, Record<string, unknown>, string]>([
  ["a capped window read to its end", {}, "no_miss_reported"],
  [
    "no coverage report at all",
    { detailCoverage: {}, covered: [], wholeStreamEvidence: [] },
    "no_miss_reported",
  ],
  [
    "a report without counts",
    {
      detailCoverage: {
        [WINDOW]: {
          stream: WINDOW,
          required_keys: ["a"],
          hydrated_keys: ["a"],
        },
      },
    },
    "no_miss_reported",
  ],
  [
    "a kept record with a new value",
    { errors: [skip("shape_check_unmodeled_value", onWindow)] },
    "no_miss_reported",
  ],
  [
    "an explicit skip",
    { errors: [skip("source_rows_unavailable", onWindow)] },
    "missed",
  ],
  [
    "a skip of the whole run",
    { errors: [skip("source_unavailable", { kind: "run" })] },
    "missed",
  ],
  [
    "a detail gap",
    { errors: [{ kind: "detail_gap", scope: onWindow }] },
    "missed",
  ],
  [
    "counts that differ",
    { detailCoverage: { [WINDOW]: plain(WINDOW, 5, 4) } },
    "missed",
  ],
  [
    "a required key that was not read",
    {
      detailCoverage: {
        [WINDOW]: { ...plain(WINDOW), required_keys: ["a"] },
      },
    },
    "missed",
  ],
  [
    "a stream left out before the run",
    { preflightExcludedStreams: [WINDOW] },
    "missed",
  ],
])("%s: %s", async (_name, end, expected) => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "first");
  await device.cycle();
  await collect(device, "second", end, "row-2");
  // Not uploaded yet: nothing is claimed, so a client keeps its warning.
  const waiting = await device.sync.listing.status();
  expect(
    waiting.connections[0]!.streams[WINDOW]!.collectionResult,
  ).toBeUndefined();
  await device.cycle();
  if (end.covered === undefined) expect(await told(device)).toBe(expected);
  else
    expect(
      (await device.sync.listing.status()).connections[0]!.streams[WINDOW],
    ).toMatchObject({ complete: false, collectionResult: expected });
});

it("a failed run leaves a miss, and a later clean import clears it", async () => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "first");
  await device.cycle();
  await collect(device, "failed", {
    covered: [],
    done: { status: "failed", error: { code: "timeout" } },
    checkpoints: {},
    wholeStreamEvidence: [],
  });
  await device.cycle();
  expect(await told(device)).toBe("missed");
  // The same rows again: a run that changes nothing still answers.
  await collect(device, "again");
  await device.cycle();
  expect(await told(device)).toBe("no_miss_reported");
});

const failedRun = (code = "stream_collection_failed") => ({
  covered: [],
  done: { status: "failed", error: { code } },
  checkpoints: {},
  wholeStreamEvidence: [],
});
const onWhole = { kind: "stream", stream: WHOLE };
const collectionFailed = (scope: unknown) =>
  skip("stream_collection_failed", scope);

it.each<[string, Record<string, unknown>, string, string]>([
  [
    "a run that names one failed stream says nothing against the other",
    { errors: [collectionFailed(onWhole)] },
    "missed",
    "no_miss_reported",
  ],
  [
    "the stream it names is the miss, whatever its counts say",
    { errors: [collectionFailed(onWindow)] },
    "no_miss_reported",
    "missed",
  ],
  [
    "a stream with no counts of its own is still a miss",
    {
      errors: [collectionFailed(onWhole)],
      detailCoverage: { [WHOLE]: plain(WHOLE) },
    },
    "missed",
    "missed",
  ],
  [
    "a stream whose counts differ is still a miss",
    {
      errors: [collectionFailed(onWhole)],
      detailCoverage: { [WINDOW]: plain(WINDOW, 5, 4) },
    },
    "missed",
    "missed",
  ],
  [
    "a stream skipped for another reason is still a miss",
    { errors: [collectionFailed(onWhole), skip("other", onWindow)] },
    "missed",
    "missed",
  ],
  [
    "a failure of the whole run is a miss of every stream",
    { errors: [collectionFailed(onWhole), collectionFailed({ kind: "run" })] },
    "missed",
    "missed",
  ],
  ["a failure that names no stream", { errors: [] }, "missed", "missed"],
  [
    "a run that failed for another reason",
    { ...failedRun("timeout"), errors: [collectionFailed(onWhole)] },
    "missed",
    "missed",
  ],
])("failed run: %s", async (_name, end, whole, window) => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "failed", { ...failedRun(), ...end });
  await device.cycle();
  const { streams: heads } = (await device.sync.listing.status())
    .connections[0]!;
  // A label only: the run proves no stream whole and moves no cursor.
  expect(heads).toMatchObject({
    [WHOLE]: { complete: false, collectionResult: whole },
    [WINDOW]: { complete: false, collectionResult: window },
  });
  const [connection] = await device.db.query<{ checkpoint: string }>(
    "SELECT checkpoint FROM connections",
  );
  expect(JSON.parse(connection!.checkpoint ?? "{}") ?? {}).toEqual({});
});

it("a failed run that names another stream drops no row of a stream it read", async () => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "first", {}, "old");
  await device.cycle();
  await collect(
    device,
    "failed",
    { ...failedRun(), errors: [collectionFailed(onWindow)] },
    "new",
  );
  await device.cycle();
  expect((await device.records()).map((row) => row.split("=")[0])).toEqual([
    "s0/new",
    "s0/old",
    "s1/new",
    "s1/old",
  ]);
});

it("an interrupted run is a miss", async () => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "first");
  await device.cycle();
  await device.begin("stopped", { connect: true });
  await device.sync.intake.abort("stopped", "cancelled");
  await device.cycle();
  expect(await told(device)).toBe("missed");
});

it("with cloud sync off a finished import answers without an upload", async () => {
  const w = await world({ streams: 2 });
  const device = await w.device("desktop", { localOnly: true });
  await collect(device, "first");
  await device.cycle();
  expect(await told(device)).toBe("no_miss_reported");
});

it("another device says it has no evidence, and no rows are lost", async () => {
  const w = await world({ streams: 2 });
  const desktop = await w.device("desktop");
  const web = await w.device("web");
  await collect(desktop, "first", {}, "old");
  await desktop.cycle();
  await collect(desktop, "second", {}, "new");
  await desktop.cycle();
  await web.cycle();
  expect(await told(web)).toBe("not_recorded");
  // The window kept the row the source no longer returned, and its cursor
  // did not move. The proven stream dropped the row it no longer has.
  expect((await web.records()).map((row) => row.split("=")[0])).toEqual([
    "s0/new",
    "s1/new",
    "s1/old",
  ]);
  const [connection] = await desktop.db.query<{ checkpoint: string }>(
    "SELECT checkpoint FROM connections",
  );
  expect(JSON.parse(connection!.checkpoint)).toEqual({ s0: "whole" });
});

it("evidence stored by an earlier version is read, and none stored says nothing", async () => {
  const device = await (await world({ streams: 2 })).device("desktop");
  await collect(device, "first");
  await device.cycle();
  await device.db.batch([{ sql: "UPDATE runs SET raw_end = NULL" }]);
  expect(await told(device)).toBeUndefined();
});
