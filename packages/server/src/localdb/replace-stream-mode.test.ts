import { afterEach, expect, it } from "vitest";
import {
  CONNECTOR,
  OWNER,
  closeWorldDrivers,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const streams = ["s0", "s1"];

it("replaces a stream read whole in a run that resumes another stream", async () => {
  const w = await world({ streams: 2 });
  const writer = await w.device("writer");
  // s0 saves a cursor, so the next run is incremental; s1 has none of its own.
  await writer.run(
    "initial",
    [
      { stream: "s0", id: "a" },
      { stream: "s1", id: "gone" },
      { stream: "s1", id: "kept" },
    ],
    { checkpoints: { s0: "cursor-0" } },
  );
  await writer.cycle();
  const begun = await writer.sync.intake.begin("second", {
    connector: CONNECTOR,
    artifactDigest: CONNECTOR,
    owner: { address: OWNER, leaseId: null },
    selectedStreams: streams,
    join: true,
  });
  expect(begun).toMatchObject({ start: { collection_mode: "incremental" } });
  await writer.sync.intake.batch("second", {
    batch: 0,
    records: [{ stream: "s1", data: { id: "kept" } }],
  });
  const reply = await writer.sync.intake.end("second", {
    wireDialect: "connector-end-evidence/1",
    source_account: { kind: "fixture", id: "one" },
    lastBatch: 0,
    selectedStreams: streams,
    covered: streams,
    done: { status: "succeeded" },
    errors: [],
    checkpoints: { s0: "cursor-0b" },
    preflightExcludedStreams: [],
    detailCoverage: {},
    invalidDetailCoverageStreams: [],
    wholeStreamEvidence: [
      { stream: "s1", report: { considered: 1, covered: 1 } },
    ],
  });
  expect(reply).toMatchObject({ provenFullStreams: ["s1"] });
  await writer.cycle();
  expect(await writer.records()).toEqual([
    's0/a={"id":"a"}',
    's1/kept={"id":"kept"}',
  ]);
});
