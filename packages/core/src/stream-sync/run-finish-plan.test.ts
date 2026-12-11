import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { StreamObservation } from "./intake.js";
import {
  blockUpward,
  parseEndRequest,
  planRunFinish,
  pruneDownward,
  type RunFinishInput,
  type RunFinishPlan,
  type RunFinishStream,
} from "./run-finish-plan.js";

interface Capture {
  readonly records?: Record<string, { key: unknown; op?: string }[]>;
  readonly skips?: { stream?: string; retryable: boolean }[];
  readonly detailGaps?: { stream: string; retryable: boolean }[];
  readonly detailCoverage?: Record<string, StreamObservation["detailCoverage"]>;
  readonly invalidDetailCoverage?: string[];
  readonly preflightExclusions?: string[];
  readonly failedInDone?: string[];
}

const fixture = JSON.parse(
  readFileSync(
    new URL("../../contracts/run-finish-plan.json", import.meta.url),
    "utf8",
  ),
) as {
  cases: {
    id: string;
    declared: Record<string, RunFinishStream>;
    capture: Capture;
    input: RunFinishInput;
    expect: RunFinishPlan;
  }[];
};

/** The mapping every host makes from what its connector emitted. */
function observe(capture: Capture, stream: string): StreamObservation {
  const records = capture.records?.[stream] ?? [];
  const live = new Map<string, boolean>();
  for (const record of records)
    live.set(JSON.stringify(record.key), record.op !== "delete");
  const skips = (capture.skips ?? []).filter(
    (skip) => skip.stream === undefined || skip.stream === stream,
  );
  const gaps = (capture.detailGaps ?? []).filter((g) => g.stream === stream);
  const report = capture.detailCoverage?.[stream];
  return {
    liveRecord: [...live.values()].some(Boolean),
    explicitDelete: records.some((record) => record.op === "delete"),
    retryableSkip: skips.some((skip) => skip.retryable),
    otherSkip: skips.some((skip) => !skip.retryable),
    preflightExclusion: (capture.preflightExclusions ?? []).includes(stream),
    detailGap:
      gaps.length === 0
        ? "none"
        : gaps.some((gap) => gap.retryable)
          ? "retryable"
          : "fatal",
    invalidDetailCoverage: (capture.invalidDetailCoverage ?? []).includes(
      stream,
    ),
    failedInDone: (capture.failedInDone ?? []).includes(stream),
    ...(report === undefined ? {} : { detailCoverage: report }),
  };
}

describe("run-finish-plan.json", () => {
  it("has unique case ids", () => {
    const ids = fixture.cases.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it.each(fixture.cases)("$id: the observation is the capture's", (c) => {
    for (const [stream, observation] of Object.entries(c.input.streams))
      expect(observation).toEqual(observe(c.capture, stream));
  });

  it.each(fixture.cases)("$id", (c) => {
    expect(planRunFinish(c.input, c.declared)).toEqual(c.expect);
  });
});

describe("blockUpward", () => {
  it("blocks every ancestor whatever the edge order", () => {
    const blocked = new Set(["c"]);
    blockUpward(blocked, [
      ["p", ["g"]],
      ["c", ["p"]],
    ]);
    expect([...blocked].sort()).toEqual(["c", "g", "p"]);
  });
});

describe("pruneDownward", () => {
  it("drops descendants of a missing parent, never other parents", () => {
    const eligible = new Set(["q", "c", "d"]);
    pruneDownward(eligible, [
      ["d", ["c"]],
      ["c", ["p", "q"]],
    ]);
    expect([...eligible]).toEqual(["q"]);
  });
});

describe("parseEndRequest", () => {
  const observation: StreamObservation = {
    liveRecord: true,
    explicitDelete: false,
    retryableSkip: false,
    otherSkip: false,
    preflightExclusion: false,
    detailGap: "none",
    invalidDetailCoverage: false,
    failedInDone: false,
  };
  const body = {
    finish: "completed",
    streams: { items: observation },
    checkpoints: {},
    lastBatch: 0,
  };

  it("accepts an observation body", () => {
    expect(parseEndRequest(body, ["items"])).toBe(body);
  });

  it("accepts an empty or declared finished list", () => {
    for (const finished of [[], ["items"]]) {
      const withFinished = { ...body, finished };
      expect(parseEndRequest(withFinished, ["items"])).toBe(withFinished);
    }
  });

  it.each([
    [
      "the old outcome body",
      { outcome: "succeeded", coveredStreams: [], lastBatch: 0 },
    ],
    ["an unknown finish", { ...body, finish: "retry_pending" }],
    ["an undeclared stream", { ...body, streams: { other: observation } }],
    [
      "a missing flag",
      {
        ...body,
        streams: { items: { ...observation, failedInDone: undefined } },
      },
    ],
    [
      "an unknown gap",
      { ...body, streams: { items: { ...observation, detailGap: "some" } } },
    ],
    ["checkpoints as a list", { ...body, checkpoints: [] }],
    ["no lastBatch", { ...body, lastBatch: undefined }],
    ["proven streams not strings", { ...body, provenFullStreams: [1] }],
    ["finished not a list", { ...body, finished: "items" }],
    ["finished with an undeclared stream", { ...body, finished: ["other"] }],
    ["finished with a duplicate", { ...body, finished: ["items", "items"] }],
  ])("refuses %s", (_, bad) => {
    expect(() => parseEndRequest(bad, ["items"])).toThrow(
      expect.objectContaining({ code: "invalid_request" }),
    );
  });
});

describe("partial retry", () => {
  it("covers a finished stream while another remains retryable", () => {
    const finished = observe({ records: { a: [{ key: "one" }] } }, "a");
    const retrying = observe(
      { skips: [{ stream: "b", retryable: true }] },
      "b",
    );
    const plan = planRunFinish(
      {
        finish: "completed",
        streams: { a: finished, b: retrying },
        checkpoints: {},
      },
      { a: { mode: "incremental" }, b: { mode: "incremental" } },
    );
    expect(plan.outcome).toBe("partial");
    expect(plan.covered).toEqual(["a"]);
  });
});

describe("raw-v1 natural stream completion", () => {
  const clean = observe({}, "A");
  const old: RunFinishInput = {
    finish: "completed",
    streams: {
      A: { ...clean, sourceAnswered: false },
      B: { ...clean, sourceAnswered: true },
    },
    checkpoints: { A: "next-a", B: "next-b" },
  };
  const declared = {
    A: { mode: "full_refresh", coverageStrategy: "full_inventory" },
    B: { mode: "incremental" },
  } as const;

  it("preserves the old coverage rule when finished is absent", () => {
    expect(planRunFinish(old, declared, "raw-v1")).toMatchObject({
      outcome: "partial",
      covered: ["B"],
      provenFull: [],
      candidate: { B: "next-b" },
    });
  });

  it("uses the natural end, not the covered claim, without making whole proof", () => {
    expect(
      planRunFinish({ ...old, finished: ["A"] }, declared, "raw-v1"),
    ).toMatchObject({
      outcome: "partial",
      covered: ["A"],
      provenFull: [],
      candidate: { A: "next-a" },
      streamStatus: { A: "succeeded", B: "held" },
    });
  });

  it("does not give an empty stream new replacement authority after failed DONE", () => {
    const failed: RunFinishInput = {
      finish: "certified_failed_done",
      streams: { A: clean, B: { ...clean, failedInDone: true } },
      checkpoints: { A: "next-a" },
      provenFullStreams: ["A"],
    };
    expect(planRunFinish(failed, declared, "raw-v1").provenFull).toEqual([]);
    expect(
      planRunFinish({ ...failed, finished: ["A"] }, declared, "raw-v1"),
    ).toMatchObject({
      outcome: "partial",
      covered: ["A"],
      provenFull: [],
      candidate: {},
    });
    expect(
      planRunFinish(
        {
          ...failed,
          streams: { ...failed.streams, A: { ...clean, liveRecord: true } },
          finished: ["A"],
        },
        declared,
        "raw-v1",
      ).provenFull,
    ).toEqual(["A"]);
  });

  it("treats an explicitly empty list as none finished", () => {
    expect(
      planRunFinish({ ...old, finished: [] }, declared, "raw-v1"),
    ).toMatchObject({ covered: [], provenFull: [], candidate: {} });
  });

  it.each<Partial<StreamObservation>>([
    { detailGap: "retryable" },
    { detailGap: "fatal" },
    { retryableSkip: true },
    { otherSkip: true },
    { preflightExclusion: true },
    { invalidDetailCoverage: true },
    { failedInDone: true },
  ])("holds a finished stream with %j", (blocker) => {
    const one = { ...clean, ...blocker, explicitDelete: true };
    expect(
      planRunFinish(
        { ...old, streams: { A: one, B: clean }, finished: ["A", "B"] },
        declared,
        "raw-v1",
      ),
    ).toMatchObject({
      covered: ["B"],
      provenFull: [],
      candidate: { B: "next-b" },
      streamStatus: { A: "held", B: "succeeded" },
    });
  });
});
