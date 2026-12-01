import { expect, it } from "vitest";
import {
  assertStreamLogDeclaration,
  streamLogMetadataHash,
  streamLogRunStamps,
  streamLogRunStampsDigest,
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
    cutoff: { o: 100, r: "old" },
    omitted: [],
  },
];
const declaration = () => ({
  v: 2 as const,
  scope,
  collectedAt: "2026-11-30T00:00:00.000Z",
  maxRunStamp: 200,
  runStampsDigest: streamLogRunStampsDigest([100, 200]),
});
it("commits the sorted unique stamp set with JCS and keccak", () => {
  expect(streamLogRunStampsDigest([])).toBe(
    "0x518674ab2b227e5f11e9084f615d57663cde47bce1ba168b4c19c7ee22a73d70",
  );
  expect(streamLogRunStampsDigest([200, 100, 100])).toBe(
    streamLogRunStampsDigest([100, 200]),
  );
  expect(streamLogRunStampsDigest([100, 200])).not.toBe(
    streamLogRunStampsDigest([100]),
  );
});
it("declares own observations and cutoffs, while copied parts raise only the maximum", () => {
  expect(streamLogRunStamps(operations)).toEqual([100, 200]);
  expect(() =>
    assertStreamLogDeclaration(declaration(), scope, operations),
  ).not.toThrow();
  expect(() =>
    assertStreamLogDeclaration(
      { ...declaration(), maxRunStamp: 300 },
      scope,
      operations,
      300,
    ),
  ).not.toThrow();
  expect(() =>
    assertStreamLogDeclaration(declaration(), scope, operations, 300),
  ).toThrow();
});
it("NoReader: a required declaration cannot be absent", () =>
  expect(() =>
    assertStreamLogDeclaration(undefined, scope, operations),
  ).toThrow());
it("Ciphertext: a lower declaration cannot hide a larger payload stamp", () =>
  expect(() =>
    assertStreamLogDeclaration(
      {
        ...declaration(),
        maxRunStamp: 100,
        runStampsDigest: streamLogRunStampsDigest([100]),
      },
      scope,
      operations,
    ),
  ).toThrow());
it("rejects malformed declarations and incorrect digest or maximum", () => {
  for (const change of [
    { maxRunStamp: 201 },
    { maxRunStamp: -1 },
    { maxRunStamp: 1.5 },
    { runStampsDigest: "0x00" },
    { runStampsDigest: streamLogRunStampsDigest([100]) },
    { scope: "other" },
    { v: 1 },
    { collectedAt: "bad" },
    { extra: true },
  ])
    expect(() =>
      assertStreamLogDeclaration(
        { ...declaration(), ...change },
        scope,
        operations,
      ),
    ).toThrow();
});
it("keeps metadata size independent of the number of distinct stamps", async () => {
  const many = Array.from({ length: 100000 }, (_, i) => i);
  const a = {
    ...declaration(),
    maxRunStamp: 99999,
    runStampsDigest: streamLogRunStampsDigest([0, 99999]),
    sizeBytes: 321,
  };
  const b = { ...a, runStampsDigest: streamLogRunStampsDigest(many) };
  expect(JSON.stringify(a).length).toBe(JSON.stringify(b).length);
  expect(await streamLogMetadataHash(a)).not.toBe(
    await streamLogMetadataHash(b),
  );
});
it("declares historical first-seen run times copied by upserts", () => {
  const op = operations[0]!;
  if (op.kind !== "upsert") throw new Error("fixture");
  expect(streamLogRunStamps([{ ...op, firstSeen: 50 }])).toEqual([50, 200]);
});

it("hashes the constant-size preimage in JCS key order", async () => {
  expect(
    await streamLogMetadataHash({ ...declaration(), sizeBytes: 321 }),
  ).toBe("0x33d8cf94aab13b3483b11fb0fcf7b7e755e6ec0d10495d32f77ab72415803593");
});
