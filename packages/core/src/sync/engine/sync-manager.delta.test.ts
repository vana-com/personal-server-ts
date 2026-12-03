// A change delta as the manager uses it.
//
// The held request's answer can carry what changed after the position the
// manager holds (`since`). When the manager's last clean pass started under
// exactly that position, applying the delta is the whole pass: no server row,
// no listing or control row read. Every other case runs the full
// cycle it ran before. Each test names the mutation of `deltaPass` it pins.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Logger } from "../../logger/index.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import type {
  DeltaApplyResult,
  RegistryChangeDelta,
} from "../../stream-sync/ports.js";
import {
  createSyncManager,
  type ChangePush,
  type SyncManagerOptions,
} from "./sync-manager.js";

const logger = {
  info: vi.fn(),
  error: vi.fn(),
  warn: vi.fn(),
  debug: vi.fn(),
  trace: vi.fn(),
  fatal: vi.fn(),
} as unknown as Logger;

type Handlers = Parameters<ChangePush["subscribe"]>[0];

const APPLIED: DeltaApplyResult = {
  outcome: "applied",
  connections: 1,
  deleted: 0,
  blobGets: 1,
  blobMs: 0,
  applyMs: 0,
};

function delta(
  since: string,
  cursor: string,
  extra: Partial<Extract<RegistryChangeDelta, { reset: false }>> = {},
): RegistryChangeDelta {
  return {
    since,
    cursor,
    reset: false,
    rows: [],
    gone: [],
    serversChanged: false,
    ...extra,
  };
}

function setup(
  opts: {
    applyDelta?: (
      d: RegistryChangeDelta,
      epochs?: ReadonlyMap<string, number>,
    ) => Promise<DeltaApplyResult>;
    captureDeltaEpochs?: () => Promise<ReadonlyMap<string, number>>;
    mode?: () => string;
  } = {},
) {
  let handlers: Handlers | null = null;
  const push: ChangePush = {
    subscribe(h) {
      handlers = h;
      return () => {};
    },
  };
  const cycle = vi.fn<() => Promise<unknown>>(async () => {});
  const applyDelta = vi.fn(opts.applyDelta ?? (async () => APPLIED));
  const canSync = vi.fn(async () => ({ ok: true as const }));
  const manager = createSyncManager(
    {
      logger,
      serverOwner: "0x1111111111111111111111111111111111111111",
      storage: { findUnsynced: () => [] },
    } as unknown as UploadWorkerDeps,
    { logger } as unknown as DownloadWorkerDeps,
    {
      accountStorageMode: {
        read: (opts.mode ?? (() => "switched")) as () => "switched",
      },
      pollInterval: 60_000,
      localSync: {
        cycle,
        applyDelta,
        ...(opts.captureDeltaEpochs && {
          captureDeltaEpochs: opts.captureDeltaEpochs,
        }),
      },
      changeProbe: { read: async () => "m1", intervalMs: 5_000, push },
      canSync,
    } as SyncManagerOptions,
  );
  return {
    manager,
    cycle,
    applyDelta,
    canSync,
    handlers: () => handlers!,
  };
}

type T = ReturnType<typeof setup>;

/** Start and let one timer cycle settle under `position`. */
async function settled(t: T, position = "7") {
  t.manager.start();
  await vi.advanceTimersByTimeAsync(0);
  t.handlers().onHealth(true);
  t.handlers().onPosition(position);
  await vi.advanceTimersByTimeAsync(60_000);
  t.cycle.mockClear();
  t.canSync.mockClear();
}

/** One answer of the held request: its position, then the change. */
async function answer(
  t: T,
  d: RegistryChangeDelta | undefined,
  cursor: string,
) {
  t.handlers().onPosition(cursor);
  t.handlers().onChange(d);
  await vi.advanceTimersByTimeAsync(0);
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("a change delta", () => {
  it("runs a full sync when a queued delta belongs to an older delete epoch", async () => {
    let epoch = 0;
    const capture = vi.fn(async () => new Map([["fixture", epoch]]));
    const t = setup({
      captureDeltaEpochs: capture,
      applyDelta: async (_delta, captured) =>
        captured?.get("fixture") === epoch
          ? APPLIED
          : { outcome: "cycle", reason: "a queued delta predates a delete" },
    });
    await settled(t);
    epoch = 1;
    await answer(t, delta("7", "8"), "8");
    expect(t.applyDelta).toHaveBeenCalledWith(
      expect.anything(),
      new Map([["fixture", 0]]),
      expect.anything(),
    );
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(capture).toHaveBeenCalledTimes(2);
    await t.manager.stop();
  });
  it("the held request asks from the position the last clean pass started under (mutation: since from the push cursor)", async () => {
    const t = setup();
    t.manager.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.handlers().since?.()).toBeUndefined(); // nothing settled yet
    t.handlers().onHealth(true);
    t.handlers().onPosition("7");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(t.handlers().since?.()).toBe("7");
    t.handlers().onPosition("9"); // the push moved; the device did not
    expect(t.handlers().since?.()).toBe("7");
    await t.manager.stop();
  });

  it("does not request deltas until stream sync is switched on", async () => {
    let mode = "switched";
    const t = setup({ mode: () => mode });
    await settled(t);
    expect(t.handlers().since?.()).toBe("7");
    mode = "unswitched";
    expect(t.handlers().since?.()).toBeUndefined();
    mode = "unknown";
    expect(t.handlers().since?.()).toBeUndefined();
    mode = "switched";
    expect(t.handlers().since?.()).toBe("7");
    await t.manager.stop();
  });

  it("from the held position is the whole pass: no cycle, no server read, settled at its cursor (mutation: delta ignored)", async () => {
    const t = setup();
    await settled(t);
    const d = delta("7", "8");
    await answer(t, d, "8");
    expect(t.applyDelta).toHaveBeenCalledWith(d, undefined, expect.anything());
    expect(t.cycle).not.toHaveBeenCalled();
    expect(t.canSync).not.toHaveBeenCalled();
    // Settled at 8: the next answer's delta starts there, and the timer has
    // nothing to repeat.
    expect(t.handlers().since?.()).toBe("8");
    await vi.advanceTimersByTimeAsync(60 * 60_000);
    expect(t.cycle).not.toHaveBeenCalled();
    await t.manager.stop();
  });

  it("does not settle a delta that finishes after stop", async () => {
    let finish!: (result: DeltaApplyResult) => void;
    const pending = new Promise<DeltaApplyResult>((resolve) => {
      finish = resolve;
    });
    const t = setup({ applyDelta: () => pending });
    await settled(t);
    await answer(t, delta("7", "8"), "8");
    expect(t.applyDelta).toHaveBeenCalledOnce();

    const stopping = t.manager.stop();
    finish(APPLIED);
    await stopping;

    expect(t.handlers().since()).toBeUndefined();
  });

  it("from another position runs the cycle (mutation: no since check)", async () => {
    const t = setup();
    await settled(t);
    await answer(t, delta("6", "8"), "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("read at a cursor other than the pushed position runs the cycle (mutation: no cursor check)", async () => {
    const t = setup();
    await settled(t);
    await answer(t, delta("7", "8"), "9");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("before any clean pass runs the cycle", async () => {
    const t = setup();
    t.manager.start();
    await vi.advanceTimersByTimeAsync(0);
    t.cycle.mockClear();
    t.handlers().onHealth(true);
    await answer(t, { since: "7", cursor: "8", reset: true }, "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("a reset runs the cycle (mutation: reset applied)", async () => {
    const t = setup();
    await settled(t);
    await answer(t, { since: "7", cursor: "8", reset: true }, "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("a local apply that hands back runs the cycle in the same pass, and settles from it", async () => {
    const t = setup({
      applyDelta: async () => ({ outcome: "cycle", reason: "a control row" }),
    });
    await settled(t);
    await answer(t, delta("7", "8"), "8");
    expect(t.applyDelta).toHaveBeenCalledTimes(1);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.canSync).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("8");
    await t.manager.stop();
  });

  it("a local apply that throws runs the cycle (mutation: error ends the pass)", async () => {
    const t = setup({
      applyDelta: async () => {
        throw new Error("segment fetch failed");
      },
    });
    await settled(t);
    await answer(t, delta("7", "8"), "8");
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("outside the switched mode runs the cycle (mutation: no mode check)", async () => {
    let mode = "switched";
    const t = setup({ mode: () => mode });
    await settled(t);
    mode = "unknown";
    await answer(t, delta("7", "8"), "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    await t.manager.stop();
  });

  it("while a cycle runs, the delta is dropped and a full follow-up runs", async () => {
    const t = setup();
    await settled(t);
    let release!: () => void;
    t.cycle.mockImplementationOnce(
      () => new Promise<void>((resolve) => (release = resolve)),
    );
    await answer(t, delta("6", "8"), "8"); // a full cycle, held open
    await answer(t, delta("7", "9"), "9"); // arrives while it runs
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(2);
    await t.manager.stop();
  });

  it("a request without a delta that arrives during a cycle makes the follow-up a full pass, whatever delta comes after it (mutation: queued delta kept)", async () => {
    const t = setup();
    await settled(t);
    let release!: () => void;
    t.cycle.mockImplementationOnce(
      () => new Promise<void>((resolve) => (release = resolve)),
    );
    await answer(t, delta("6", "8"), "8"); // a full cycle, held open
    await answer(t, undefined, "9"); // a poke with no delta
    await answer(t, delta("8", "10"), "10"); // would apply on its own
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(2);
    await t.manager.stop();
  });

  it("a poke without a delta (the first answer after a failure) runs the cycle", async () => {
    const t = setup();
    await settled(t);
    await answer(t, undefined, "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("a reset waits for the full listing's persisted completion before advancing since (mutation: full cycle not awaited)", async () => {
    const t = setup();
    await settled(t);
    let persist!: () => void;
    t.cycle.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          persist = resolve;
        }),
    );
    await answer(t, { since: "7", cursor: "8", reset: true }, "8");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    // The held request asks from the position the listing settles at, so a
    // change that lands meanwhile comes back as a delta; nothing is settled
    // yet, and a listing that fails leaves no position (next test).
    expect(t.handlers().since?.()).toBe("8");
    persist();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.handlers().since?.()).toBe("8");
    await t.manager.stop();
  });

  it("a reset whose listing fails settles nothing: the delta that follows it runs the cycle (mutation: the asked-from position settled at the pass's start)", async () => {
    const t = setup();
    await settled(t);
    let fail!: (error: Error) => void;
    t.cycle.mockImplementationOnce(
      () => new Promise<void>((_resolve, reject) => (fail = reject)),
    );
    await answer(t, { since: "7", cursor: "8", reset: true }, "8");
    expect(t.handlers().since?.()).toBe("8");
    fail(new Error("listing failed"));
    await vi.advanceTimersByTimeAsync(0);
    expect(t.handlers().since?.()).toBeUndefined();
    t.cycle.mockClear();
    await answer(t, delta("8", "9"), "9");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("a missing link falls back to a full cycle without applying across the gap", async () => {
    const t = setup();
    await settled(t);
    let release!: () => void;
    t.applyDelta.mockImplementationOnce(
      () =>
        new Promise<DeltaApplyResult>((resolve) => {
          release = () => resolve(APPLIED);
        }),
    );
    await answer(t, delta("7", "8"), "8");
    await answer(t, delta("8", "9"), "9");
    await answer(t, delta("10", "11"), "11");
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.applyDelta.mock.calls.map(([d]) => d.cursor)).not.toContain("11");
    await t.manager.stop();
  });

  it("overlapping answers serialize through persistence (mutation: concurrent cycles)", async () => {
    // Positions have no order here: nothing tells a late answer from a new
    // one. The push sends one request at a time and drops the answer of an
    // abandoned one (change-push.test.ts), so answers reach the manager in the
    // order the gateway gave them.
    const t = setup();
    await settled(t);
    let persist!: () => void;
    t.applyDelta.mockImplementationOnce(
      () =>
        new Promise<DeltaApplyResult>((resolve) => {
          persist = () => resolve(APPLIED);
        }),
    );
    await answer(t, delta("7", "8"), "8");
    await answer(t, delta("7", "9"), "9");
    expect(t.applyDelta).toHaveBeenCalledTimes(1);
    expect(t.cycle).not.toHaveBeenCalled();
    // The second answer waits behind the first pass; the request that follows
    // it asks from the position the follow-up pass will start under.
    expect(t.handlers().since?.()).toBe("9");
    persist();
    await vi.advanceTimersByTimeAsync(0);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("9");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(t.handlers().since?.()).toBe("9");
    expect(t.applyDelta).toHaveBeenCalledTimes(1);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });

  it("a delta that reaches the position the last clean pass started under is already held, and is skipped", async () => {
    const t = setup();
    await settled(t);
    await answer(t, delta("6", "7"), "7");
    expect(t.applyDelta).not.toHaveBeenCalled();
    expect(t.cycle).not.toHaveBeenCalled();
    await t.manager.stop();
  });

  it.each(["delta", "cycle"])(
    "steady idle with healthy push runs no work with the %s path",
    async (path) => {
      const t = setup({
        applyDelta: async () =>
          path === "delta" ? APPLIED : { outcome: "cycle", reason: "disabled" },
      });
      await settled(t);
      await vi.advanceTimersByTimeAsync(60 * 60_000);
      expect(t.applyDelta).not.toHaveBeenCalled();
      expect(t.cycle).not.toHaveBeenCalled();
      expect(t.canSync).not.toHaveBeenCalled();
      await t.manager.stop();
    },
  );

  it("a reset from another database epoch lists again, and the pass settles at the cursor the reset arrived with", async () => {
    // The cursors carry their epoch and have no order: "3" is not lower than
    // "9", it is another database's position. The listing runs after the reset
    // answered, so what it reads is that database at "3" or later.
    const t = setup();
    await settled(t, "9");
    await answer(t, { since: "9", cursor: "3", reset: true }, "3");
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("3");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("3");
    await t.manager.stop();
  });

  it("a reset that arrives during a pass on the old epoch: the next request asks from the new cursor, never the old one", async () => {
    const t = setup();
    await settled(t, "9");
    let release!: () => void;
    t.applyDelta.mockImplementationOnce(
      () =>
        new Promise<DeltaApplyResult>((resolve) => {
          release = () => resolve(APPLIED);
        }),
    );
    await answer(t, delta("9", "10"), "10"); // a pass under the old epoch
    expect(t.handlers().since?.()).toBe("10");
    // The gateway's database was replaced while that pass runs.
    await answer(t, { since: "10", cursor: "3", reset: true }, "3");
    expect(t.handlers().since?.()).toBe("3");
    release();
    await vi.advanceTimersByTimeAsync(0);
    // The old pass ended, and the follow-up lists again from the new cursor.
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("3");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    expect(t.handlers().since?.()).toBe("3");
    await t.manager.stop();
  });

  it("a reset that arrives during a pass that then fails leaves no position to ask from", async () => {
    const t = setup();
    await settled(t, "9");
    let fail!: (error: Error) => void;
    t.applyDelta.mockImplementationOnce(
      () =>
        new Promise<DeltaApplyResult>((_resolve, reject) => {
          fail = reject;
        }),
    );
    t.cycle.mockRejectedValueOnce(new Error("listing failed"));
    await answer(t, delta("9", "10"), "10");
    await answer(t, { since: "10", cursor: "3", reset: true }, "3");
    fail(new Error("segment fetch failed"));
    await vi.advanceTimersByTimeAsync(0);
    expect(t.handlers().since?.()).toBeUndefined();
    await t.manager.stop();
  });

  it("a reset whose listing cannot finish a connection never offers an applied cursor", async () => {
    const t = setup();
    await settled(t);
    t.cycle.mockResolvedValueOnce({
      connections: [
        {
          connectionId: "c",
          error: "unreadable log",
          status: "update_required",
        },
      ],
    });
    await answer(t, { since: "7", cursor: "8", reset: true }, "8");
    expect(t.handlers().since?.()).toBeUndefined();
    expect(t.manager.getStatus().blocked?.reason).toBe("update_required");
    // Keep the existing policy: an unsupported format does not poll forever.
    await vi.advanceTimersByTimeAsync(60_000);
    expect(t.cycle).toHaveBeenCalledTimes(1);
    await t.manager.stop();
  });
});
