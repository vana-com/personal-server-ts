import { describe, expect, it } from "vitest";
import {
  RegistryBatchLockLimitError,
  RegistryBatchRouteMissingError,
  type SignedBatchRow,
  type StreamSyncRegistry,
} from "../stream-sync/ports.js";
import { commitFences } from "./delete-batch.js";

describe("commitFences", () => {
  it("waits for every fence chunk before rejecting", async () => {
    let release!: (value: { kind: "committed" }) => void;
    let calls = 0;
    const registry = {
      batchPolicy: () => ({ rows: 1, requires: 0, bytes: 100 }),
      postBatch: async () => {
        calls += 1;
        if (calls === 1) throw new RegistryBatchRouteMissingError("refused");
        return await new Promise<{ kind: "committed" }>((resolve) => {
          release = resolve;
        });
      },
    } as unknown as StreamSyncRegistry;
    const pending = commitFences({
      registry,
      ownerAddress: "owner",
      rows: [{}, {}] as SignedBatchRow[],
    });
    let settled = false;
    void pending
      .finally(() => {
        settled = true;
      })
      .catch(() => undefined);
    await new Promise((resolve) => setImmediate(resolve));
    expect(settled).toBe(false);
    release({ kind: "committed" });
    await expect(pending).rejects.toBeInstanceOf(
      RegistryBatchRouteMissingError,
    );
  });

  it("limits fence posts in flight", async () => {
    let active = 0;
    let maximum = 0;
    const registry = {
      batchPolicy: () => ({ rows: 1, requires: 0, bytes: 100 }),
      postBatch: async () => {
        active += 1;
        maximum = Math.max(maximum, active);
        await Promise.resolve();
        active -= 1;
        return { kind: "committed" };
      },
    } as unknown as StreamSyncRegistry;
    await commitFences({
      registry,
      ownerAddress: "owner",
      rows: Array.from({ length: 10 }, () => ({})) as SignedBatchRow[],
    });
    expect(maximum).toBeLessThanOrEqual(4);
  });
});

describe("commitFences lock budget", () => {
  it("splits a request the gateway refuses for its lock budget until each half fits", async () => {
    const sizes: number[] = [];
    const registry = {
      batchPolicy: () => ({ rows: 8, requires: 0, bytes: 100 }),
      postBatch: async (request: { rows: readonly unknown[] }) => {
        sizes.push(request.rows.length);
        if (request.rows.length > 2)
          throw new RegistryBatchLockLimitError(request.rows.length, 2);
        return { kind: "committed" };
      },
    } as unknown as StreamSyncRegistry;
    const turns = await commitFences({
      registry,
      ownerAddress: "owner",
      rows: Array.from({ length: 8 }, () => ({})) as SignedBatchRow[],
    });
    expect(turns).toEqual(Array(8).fill("committed"));
    expect(sizes).toEqual([8, 4, 2, 2, 4, 2, 2]);
  });
});
