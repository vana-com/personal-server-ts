import { describe, expect, it } from "vitest";
import {
  assertStreamLogDeclaration,
  streamLogMetadataHash,
  streamLogRunStamps,
} from "./log-metadata.js";
import type { WireOperation } from "@opendatalabs/personal-server-ts-stream-sync";
const scope = "pdpp.example~.~log";
const operations: WireOperation[] = [
  {
    kind: "upsert",
    stream: "items",
    pkHash: "x",
    stamp: { o: 200, r: "run" },
    firstSeen: null,
    value: { id: 1 },
  },
  {
    kind: "complete",
    stream: "items",
    cutoff: { o: 100, r: "older" },
    omitted: [],
  },
];
const declaration = {
  v: 2 as const,
  scope,
  collectedAt: "2026-11-30T00:00:00.000Z",
  runStamps: [100, 200],
};
describe("stream-log metadata", () => {
  it("declares cutoffs, observations and historical copies in numeric order once", () => {
    expect(streamLogRunStamps([...operations, operations[0]!])).toEqual([
      100, 200,
    ]);
    expect(() =>
      assertStreamLogDeclaration(declaration, scope, operations),
    ).not.toThrow();
    expect(() =>
      assertStreamLogDeclaration(
        { ...declaration, runStamps: [50, 100, 200] },
        scope,
        operations,
        [50],
      ),
    ).not.toThrow();
  });
  it("NoReader: rejects a log without a declaration", () => {
    expect(() =>
      assertStreamLogDeclaration(undefined, scope, operations),
    ).toThrow();
  });
  it("Ciphertext: rejects a declaration whose payload carries a larger stamp", () => {
    expect(() =>
      assertStreamLogDeclaration(
        { ...declaration, runStamps: [100] },
        scope,
        operations,
      ),
    ).toThrow();
  });
  it("rejects extra, duplicated, unsorted and malformed declarations", () => {
    for (const change of [
      { runStamps: [100, 200, 300] },
      { runStamps: [100, 100, 200] },
      { runStamps: [200, 100] },
      { scope: "other" },
      { v: 1 },
      { collectedAt: "invalid" },
      { extra: true },
    ]) {
      expect(() =>
        assertStreamLogDeclaration(
          { ...declaration, ...change },
          scope,
          operations,
        ),
      ).toThrow();
    }
  });
  it("commits JCS metadata including ciphertext size", async () => {
    expect(
      await streamLogMetadataHash({ ...declaration, sizeBytes: 321 }),
    ).toBe(
      "0x5872ef7e853bdf479074830d8fd5cdfb65c30052cff5215761e23cc4250b30e1",
    );
  });
});

it("declares the historical first-seen run time copied by an upsert", () => {
  const op = operations[0]!;
  if (op.kind !== "upsert") throw new Error("invalid fixture");
  expect(streamLogRunStamps([{ ...op, firstSeen: 50 }])).toEqual([50, 200]);
});
