import { expect, it } from "vitest";
import { zeroHash } from "viem";
import type { SignedBatchRow } from "../stream-sync/ports.js";
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
} from "../sync/tombstone.js";
import { checkBatchRoom, lockedScopeCost } from "./batch-commit.js";

const row = (scope: string, tombstone = false) =>
  ({
    scope,
    dataHash: tombstone ? TOMBSTONE_DATA_HASH : zeroHash,
    metadataHash: tombstone ? TOMBSTONE_METADATA_HASH : zeroHash,
  }) as SignedBatchRow;
const policy = { rows: 24, requires: 4, bytes: 100, lockedScopes: 6 };

it("counts the log rows a batch fences the way the Gateway locks them", () => {
  const streams = ["a", "b", "c", "d"].map((stream) =>
    row(`pdpp.fixture~0123456789abcdef.${stream}`),
  );
  expect(lockedScopeCost(streams)).toEqual({ fenced: 1, locked: 5 });
  // A tombstone fences nothing, and a batch that writes the log row itself
  // fences nothing for it.
  expect(lockedScopeCost(streams.map((r) => row(r.scope, true)))).toEqual({
    fenced: 0,
    locked: 4,
  });
  expect(
    lockedScopeCost([...streams, row("pdpp.fixture~0123456789abcdef.~log")]),
  ).toEqual({ fenced: 0, locked: 5 });
});

it("refuses to build a request whose lock budget no send can satisfy", () => {
  const rows = ["a", "b", "c", "d", "e", "f"].map((stream) =>
    row(`pdpp.fixture~0123456789abcdef.${stream}`),
  );
  expect(() =>
    checkBatchRoom(policy, { rows: rows.slice(0, 5), requires: [] }),
  ).not.toThrow();
  expect(() => checkBatchRoom(policy, { rows, requires: [] })).toThrowError(
    expect.objectContaining({ name: "RegistryBatchLockBudgetError" }),
  );
  // No fence: only `rows` limits it. An older gateway sends no budget.
  expect(() =>
    checkBatchRoom(policy, {
      rows: rows.map((r) => row(r.scope, true)),
      requires: [],
    }),
  ).not.toThrow();
  expect(() =>
    checkBatchRoom(
      { ...policy, lockedScopes: undefined },
      { rows, requires: [] },
    ),
  ).not.toThrow();
});
