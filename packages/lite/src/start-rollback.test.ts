import type * as SyncModule from "./sync.js";
import { IDBFactory } from "fake-indexeddb";
import { privateKeyToAccount } from "viem/accounts";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

type Built = Awaited<ReturnType<typeof SyncModule.createPsLiteSyncManager>>;
const built = vi.hoisted(() => ({ sync: [] as unknown[], closed: 0 }));
vi.mock("./sync.js", async (original) => {
  const real = await original<typeof SyncModule>();
  return {
    ...real,
    createPsLiteSyncManager: async (
      ...args: Parameters<typeof real.createPsLiteSyncManager>
    ) => {
      const result = await real.createPsLiteSyncManager(...args);
      const close = result.closeStreamSync;
      result.closeStreamSync = () => {
        built.closed += 1;
        return close();
      };
      built.sync.push(result);
      return result;
    },
  };
});

import { startPersonalServer } from "./client.js";
import { createMockPsLiteGateway } from "./test-support/gateway.js";
import type { PsLiteRuntime } from "./runtime.js";

const owner = privateKeyToAccount(`0x${"12".repeat(32)}`);
let ownerSignature: `0x${string}`;
beforeAll(async () => {
  ownerSignature = await signOwnerMasterKey(owner);
});
const failure = new Error("synthetic start failure");
const managers = () => (built.sync as Built[]).map((sync) => sync.syncManager);

function options() {
  return {
    ownerAddress: owner.address,
    ownerSignature,
    gateway: createMockPsLiteGateway(),
    configDefaults: { sync: { enabled: true } },
    dataPointFeed: {
      getDataPoint: async () => null,
      listDataPointsByOwner: async () => ({ dataPoints: [], cursor: null }),
    },
  };
}

const failingRelay = {
  sessionId: "rollback-session",
  tls: false as const,
  webSocketFactory: (): never => {
    throw failure;
  },
};

beforeEach(() => {
  vi.stubGlobal("indexedDB", new IDBFactory());
  built.sync.length = 0;
  built.closed = 0;
});
afterEach(async () => {
  await Promise.all(managers().map((manager) => manager.stop()));
  vi.unstubAllGlobals();
});

describe("a failed start stops what it started", () => {
  it.each([
    ["the relay cannot start", () => ({ relay: failingRelay })],
    [
      "a later part of the runtime cannot be built",
      () => ({
        relay: false as const,
        replicaHost: {
          get platform(): never {
            throw failure;
          },
        },
      }),
    ],
  ])("when %s", async (_name, fault) => {
    await expect(
      startPersonalServer({ ...options(), ...fault() } as never),
    ).rejects.toBe(failure);

    expect(managers()).toHaveLength(1);
    expect(managers()[0].running).toBe(false);
    expect(built.closed).toBe(1);
  });

  it("passes the start error on when cleanup fails too", async () => {
    // Already handled: the runtime's own deactivate does not await stop.
    const rejected = Promise.reject(new Error("synthetic stop failure"));
    rejected.catch(() => {});
    const manager = {
      running: false,
      start: vi.fn(),
      stop: vi.fn(() => rejected),
    };
    await expect(
      startPersonalServer({
        ...options(),
        syncManager: manager as never,
        relay: failingRelay,
      } as never),
    ).rejects.toBe(failure);
    expect(manager.stop).toHaveBeenCalled();
  });

  it.each([false, true])(
    "leaves a supplied runtime active only if it was (%s)",
    async (wasActive) => {
      let active = wasActive;
      const runtime = {
        isAvailable: () => active,
        activate: () => void (active = true),
        deactivate: () => void (active = false),
      } as unknown as PsLiteRuntime;
      await expect(
        startPersonalServer({ runtime, relay: failingRelay }),
      ).rejects.toBe(failure);
      expect(runtime.isAvailable()).toBe(wasActive);
    },
  );

  it("keeps the database open until a retried stop ends the writers", async () => {
    const handle = await startPersonalServer({
      ...options(),
      relay: false,
    } as never);
    const manager = managers()[0];
    const stop = manager.stop;
    const rejected = Promise.reject(new Error("synthetic stop failure"));
    rejected.catch(() => {});
    manager.stop = () => rejected;

    const first = handle.stop();
    await expect(first).rejects.toThrow("Personal Server stop failed");
    expect(built.closed).toBe(0);

    manager.stop = stop;
    await handle.stop();
    expect(manager.running).toBe(false);
    expect(built.closed).toBe(1);
  });
});
