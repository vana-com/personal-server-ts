import { afterEach, expect, it } from "vitest";
import {
  CONNECTION_ID,
  CONNECTOR,
  OWNER,
  closeWorldDrivers,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const streams = ["s0", "s1"];

/** A first, whole read of both streams that ends with `end`'s DONE and coverage. */
async function firstRun(
  options: { stateParents?: Record<string, string[]> },
  end: {
    status: "succeeded" | "failed";
    covered: string[];
    /** Streams the connector skipped with a retryable error. */
    retryableSkips?: string[];
  },
) {
  const w = await world({ streams: 2, ...options });
  const writer = await w.device("writer");
  await writer.sync.intake.begin("first", {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: streams,
    wantFull: true,
    source_account: { kind: "fixture", id: "one" },
    connect: true,
  });
  await writer.sync.intake.batch("first", {
    batch: 0,
    records: [
      { stream: "s0", data: { id: "a" } },
      { stream: "s1", data: { id: "b" } },
    ],
  });
  const reply = await writer.sync.intake.end("first", {
    wireDialect: "connector-end-evidence/1",
    lastBatch: 0,
    selectedStreams: streams,
    covered: end.covered,
    done:
      end.status === "succeeded"
        ? { status: "succeeded" }
        : {
            status: "failed",
            error: { code: "timeout", retryable: false, message: "x" },
          },
    errors: (end.retryableSkips ?? []).map((stream) => ({
      kind: "skip_result",
      scope: { kind: "stream", stream },
      code: "fixture_skip",
      recoveryHint: { retryable: true },
    })),
    checkpoints: { s0: "cursor-0", s1: "cursor-1" },
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [],
  });
  await writer.cycle();
  const complete = Object.fromEntries(
    (
      await writer.db.query<{ stream: string; complete: number }>(
        "SELECT stream, complete FROM stream_state WHERE connection_id = ? ORDER BY stream",
        [CONNECTION_ID],
      )
    ).map((row) => [row.stream, row.complete]),
  );
  const saved = await writer.sync.intake.checkpoint(CONNECTOR);
  return {
    reply,
    complete,
    cursors: Object.keys(saved?.streams ?? {}).sort(),
    records: await writer.records(),
  };
}

it("a completed partial run makes a covered stream with records complete and saves its cursor", async () => {
  const r = await firstRun({}, { status: "succeeded", covered: ["s0"] });
  expect(r.reply).toMatchObject({
    outcome: "partial",
    coveredStreams: ["s0"],
    keptStreams: ["s1"],
  });
  expect(r.complete).toEqual({ s0: 1, s1: 0 });
  expect(r.cursors).toEqual(["s0"]);
  expect(r.records).toEqual(['s0/a={"id":"a"}', 's1/b={"id":"b"}']);
});

it("a failed-DONE run with records leaves every stream incomplete and saves no cursor", async () => {
  const r = await firstRun({}, { status: "failed", covered: ["s0", "s1"] });
  expect(r.complete).toEqual({ s0: 0, s1: 0 });
  expect(r.cursors).toEqual([]);
  // Its records are still saved.
  expect(r.records).toEqual(['s0/a={"id":"a"}', 's1/b={"id":"b"}']);
});

it("a covered child does not become complete while its state parent is held", async () => {
  const r = await firstRun(
    { stateParents: { s1: ["s0"] } },
    { status: "succeeded", covered: ["s1"] },
  );
  expect(r.reply).toMatchObject({ outcome: "partial", coveredStreams: ["s1"] });
  expect(r.complete).toEqual({ s0: 0, s1: 0 });
  expect(r.cursors).toEqual([]);
});

it("a held child keeps its covered state parent incomplete", async () => {
  const r = await firstRun(
    { stateParents: { s1: ["s0"] } },
    { status: "succeeded", covered: ["s0"] },
  );
  expect(r.reply).toMatchObject({ outcome: "partial", coveredStreams: ["s0"] });
  expect(r.complete).toEqual({ s0: 0, s1: 0 });
  expect(r.cursors).toEqual([]);
});

it("a partial run that will retry a skipped stream completes no stream", async () => {
  // s1 was skipped with a retryable error, so the run is a retry even though
  // its outcome is partial: the covered s0 must not become complete.
  const r = await firstRun(
    {},
    { status: "succeeded", covered: ["s0"], retryableSkips: ["s1"] },
  );
  expect(r.reply).toMatchObject({ outcome: "partial", coveredStreams: ["s0"] });
  expect(r.complete).toEqual({ s0: 0, s1: 0 });
});
