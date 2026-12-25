import { afterEach, expect, it } from "vitest";
import {
  CONNECTION_ID,
  CONNECTOR,
  OWNER,
  closeWorldDrivers,
  world,
} from "./log-world.test-utils.js";

const streams = ["s0", "s1"];

afterEach(closeWorldDrivers);

it("publishes only upserts from an unfinished stream next to a finished inventory", async () => {
  const w = await world({ streams: 2 });
  const writer = await w.device("writer");
  const reader = await w.device("reader");
  await writer.run(
    "initial",
    [
      { stream: "s0", id: "omitted" },
      { stream: "s1", id: "unread" },
      { stream: "s1", id: "delete-candidate" },
    ],
    { checkpoints: { s0: "initial-0", s1: "initial-1" } },
  );
  await writer.cycle();
  await reader.cycle();
  await writer.sync.intake.begin("partial", {
    connector: CONNECTOR,
    source_account: { kind: "fixture", id: "one" },
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: streams,
    wantFull: true,
    join: true,
  });
  await writer.sync.intake.batch("partial", {
    batch: 0,
    records: [
      { stream: "s0", data: { id: "finished" } },
      { stream: "s1", data: { id: "read" } },
      { stream: "s1", op: "delete", data: { id: "delete-candidate" } },
    ],
  });
  expect(
    await writer.sync.intake.end("partial", {
      wireDialect: "connector-end-evidence/1",
      lastBatch: 0,
      selectedStreams: streams,
      covered: ["s0"],
      done: { status: "succeeded" },
      errors: [],
      checkpoints: { s0: "finished-0", s1: "unsafe-1" },
      preflightExcludedStreams: [],
      detailCoverage: {},
      invalidDetailCoverageStreams: [],
      wholeStreamEvidence: [
        { stream: "s0", report: { considered: 1, covered: 1 } },
      ],
    }),
  ).toMatchObject({
    result: "queued",
    outcome: "partial",
    coveredStreams: ["s0"],
    keptStreams: ["s1"],
    streamStatus: { s0: "succeeded", s1: "held" },
  });
  await writer.cycle();
  await reader.cycle();
  expect(await reader.records()).toEqual([
    's0/finished={"id":"finished"}',
    's1/delete-candidate={"id":"delete-candidate"}',
    's1/read={"id":"read"}',
    's1/unread={"id":"unread"}',
  ]);
  expect(await writer.sync.intake.checkpoint(CONNECTOR)).toMatchObject({
    streams: { s0: { state: "finished-0" }, s1: { state: "initial-1" } },
  });
  expect(
    await writer.db.query(
      "SELECT stream FROM record_tombstones WHERE connection_id = ? AND stream = 's1'",
      [CONNECTION_ID],
    ),
  ).toEqual([]);

  await writer.run(
    "complete",
    [
      { stream: "s0", id: "finished" },
      { stream: "s1", id: "unread" },
    ],
    { checkpoints: { s0: "finished-0", s1: "finished-1" } },
  );
  await writer.cycle();
  await reader.cycle();
  expect(await reader.records()).toEqual([
    's0/finished={"id":"finished"}',
    's1/unread={"id":"unread"}',
  ]);
  expect(
    await reader.db.query(
      "SELECT record_key FROM log_tombstones WHERE connection_id = ? AND stream = 's1' AND record_key = 'read'",
      [CONNECTION_ID],
    ),
  ).toEqual([{ record_key: "read" }]);
  expect(await writer.sync.intake.checkpoint(CONNECTOR)).toMatchObject({
    streams: { s0: { state: "finished-0" }, s1: { state: "finished-1" } },
  });
});

it.each([false, true])(
  "an all-held run publishes its rows only if the source survives (deleted: %s)",
  async (deleted) => {
    const w = await world({ streams: 1 });
    const writer = await w.device("writer");
    await writer.run("initial", [{ stream: "s0", id: "old" }], {
      checkpoints: { s0: "initial" },
    });
    await writer.cycle();
    await writer.sync.intake.begin("held", {
      connector: CONNECTOR,
      artifactDigest: CONNECTOR,
      owner: { address: OWNER, leaseId: null },
      selectedStreams: ["s0"],
      join: true,
    });
    await writer.sync.intake.batch("held", {
      batch: 0,
      records: [
        { stream: "s0", data: { id: "read" } },
        { stream: "s0", op: "delete", data: { id: "old" } },
      ],
    });
    if (deleted) await writer.sync.deleter.requestConnectionDelete(CONNECTOR);
    const result = writer.sync.intake.end("held", {
      wireDialect: "connector-end-evidence/1",
      lastBatch: 0,
      selectedStreams: ["s0"],
      covered: [],
      done: { status: "succeeded" },
      errors: [],
      checkpoints: { s0: "unsafe" },
      preflightExcludedStreams: [],
      detailCoverage: {},
      invalidDetailCoverageStreams: [],
      wholeStreamEvidence: [],
    });
    if (deleted) {
      await expect(result).rejects.toMatchObject({ code: "gone" });
      expect(
        await writer.db.query(
          "SELECT run_id FROM run_rows WHERE run_id = 'held'",
        ),
      ).toEqual([]);
    } else {
      await expect(result).resolves.toMatchObject({
        result: "queued",
        outcome: "retry_pending",
        coveredStreams: [],
        keptStreams: ["s0"],
        unconfirmed: false,
        streamStatus: { s0: "held" },
      });
    }
    await writer.cycle();
    expect(await writer.records()).toEqual(
      deleted ? [] : ['s0/old={"id":"old"}', 's0/read={"id":"read"}'],
    );
    if (!deleted)
      expect(await writer.sync.intake.checkpoint(CONNECTOR)).toMatchObject({
        streams: { s0: { state: "initial" } },
      });
  },
);

it("keeps a newer deletion when an older unfinished run ends", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer");
  const deleter = await w.device("deleter");
  await writer.run("initial", [{ stream: "s0", id: "deleted" }]);
  await writer.cycle();
  await deleter.cycle();
  await writer.sync.intake.begin("held", {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: ["s0"],
    join: true,
  });
  await writer.sync.intake.batch("held", {
    batch: 0,
    records: [
      { stream: "s0", data: { id: "deleted" } },
      { stream: "s0", data: { id: "keep" } },
    ],
  });
  await deleter.run("delete", [{ stream: "s0", id: "deleted", remove: true }], {
    full: false,
    observedAt: 3000,
  });
  await deleter.cycle();
  await writer.cycle();
  await writer.sync.intake.end("held", {
    wireDialect: "connector-end-evidence/1",
    lastBatch: 0,
    selectedStreams: ["s0"],
    covered: [],
    done: { status: "succeeded" },
    errors: [],
    checkpoints: {},
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [],
  });
  expect(await writer.records()).toEqual(['s0/keep={"id":"keep"}']);
});

it("names no kept stream when the held stream sent no upserts", async () => {
  const w = await world({ streams: 2 });
  const writer = await w.device("writer");
  await writer.sync.intake.begin("quiet", {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: streams,
    join: true,
  });
  await writer.sync.intake.batch("quiet", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "finished" } }],
  });
  const reply = await writer.sync.intake.end("quiet", {
    wireDialect: "connector-end-evidence/1",
    lastBatch: 0,
    selectedStreams: streams,
    covered: ["s0"],
    done: { status: "succeeded" },
    errors: [],
    checkpoints: {},
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [],
  });
  expect(reply).toMatchObject({
    coveredStreams: ["s0"],
    streamStatus: { s0: "succeeded", s1: "held" },
  });
  expect(reply).not.toHaveProperty("keptStreams");
});

it("names no kept stream when a newer deletion dropped every held row", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer");
  const deleter = await w.device("deleter");
  await writer.run("initial", [{ stream: "s0", id: "deleted" }]);
  await writer.cycle();
  await deleter.cycle();
  await writer.sync.intake.begin("held", {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: ["s0"],
    join: true,
  });
  await writer.sync.intake.batch("held", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "deleted" } }],
  });
  await deleter.run("delete", [{ stream: "s0", id: "deleted", remove: true }], {
    full: false,
    observedAt: 3000,
  });
  await deleter.cycle();
  await writer.cycle();
  const reply = await writer.sync.intake.end("held", {
    wireDialect: "connector-end-evidence/1",
    lastBatch: 0,
    selectedStreams: ["s0"],
    covered: [],
    done: { status: "succeeded" },
    errors: [],
    checkpoints: {},
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [],
  });
  // Nothing of the run was saved, so it is not a partial run.
  expect(reply).toMatchObject({ outcome: "failed", unconfirmed: true });
  expect(reply).not.toHaveProperty("keptStreams");
  expect(await writer.records()).toEqual([]);
});
