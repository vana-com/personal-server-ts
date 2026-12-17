import { afterEach, expect, it, vi } from "vitest";
import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { bootstrapConnections } from "../../../core/src/localdb/bootstrap.js";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import {
  createSaveWorkAdmission,
  shareBackgroundWaitBudget,
  type SaveWorkAdmission,
} from "../../../core/src/localdb/save-work-admission.js";
import { insideQueue } from "../../../core/src/localdb/slot.js";
import {
  createSyncManager,
  type ChangePush,
} from "../../../core/src/sync/engine/sync-manager.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  CONNECTION_ID,
  CONNECTOR,
  CONTROL,
  LOG,
  OWNER,
  closeWorldDrivers,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const HOLD_MS = 10_000;

async function beforeHoldExpires<T>(work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error("Save work did not finish during its hold")),
          HOLD_MS / 2,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function holdSave<T>(
  foreground: SaveWorkAdmission["foreground"],
  work: () => Promise<T>,
): Promise<T> {
  return foreground(() => beforeHoldExpires(work()), { maxHoldMs: HOLD_MS });
}

function barrier() {
  let release!: () => void;
  const reached = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { reached, release };
}

async function alternateLogHeads(sameRecord = false) {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone");
  const stream = sName(0);
  await source.run("seed", [{ stream, id: "seed" }]);
  await source.cycle();
  await phone.cycle();
  await source.run("old", [{ stream, id: "old", v: 1 }], { full: false });
  await source.cycle();
  const older = await phone.deps.registry.listOwnerRows();
  w.gateway.versions.get(LOG)!.pop();
  const peer = await w.device("peer");
  await peer.cycle();
  await peer.run("new", [{ stream, id: sameRecord ? "old" : "new", v: 2 }], {
    full: false,
  });
  await peer.cycle();
  const newer = await phone.deps.registry.listOwnerRows();
  const oldHead = older.find((row) => row.scope === LOG)?.read;
  const newHead = newer.find((row) => row.scope === LOG)?.read;
  if (!oldHead?.found || !newHead?.found) throw new Error("Missing forked log");
  expect(oldHead.version).toBe(newHead.version);
  expect(oldHead.dataHash).not.toBe(newHead.dataHash);
  const apply = (listed: typeof older) =>
    phone.deps.queue.run(CONNECTION_ID, "end", async () => {
      await applyConnection(
        insideQueue(phone.deps, CONNECTION_ID),
        CONNECTION_ID,
        listed,
      );
      return phone.records();
    });
  return { older, newer, apply, phone, expected: await peer.records() };
}

it("admits same-connection applies in queue order when the newer pass has spent its wait budget", async () => {
  const { older, newer, apply, phone, expected } =
    await alternateLogHeads(true);
  vi.useFakeTimers({ toFake: ["performance", "setTimeout", "clearTimeout"] });
  const admission = createSaveWorkAdmission();
  const priorSave = Promise.withResolvers<void>();
  const currentSave = Promise.withResolvers<void>();
  const first = admission.foreground(() => priorSave.promise, {
    maxHoldMs: 30_000,
  });
  const newerPass = shareBackgroundWaitBudget(admission.background)!;
  const spent = newerPass(async () => {});
  const order: string[] = [];
  try {
    await vi.advanceTimersByTimeAsync(10_000);
    await spent;
    const second = admission.foreground(() => currentSave.promise, {
      maxHoldMs: 30_000,
    });
    priorSave.resolve();
    await first;
    const olderApply = admission.background(async () => {
      const records = await apply(older);
      order.push("older");
      return records;
    });
    const newerApply = newerPass(async () => {
      const records = await apply(newer);
      order.push("newer");
      return records;
    });
    // The spent budget admits both immediately. Also drain the red version,
    // which leaves the older apply behind for a fresh ten seconds.
    await vi.advanceTimersByTimeAsync(10_000);
    const [olderRecords, newestRecords] = await Promise.all([
      olderApply,
      newerApply,
    ]);
    currentSave.resolve();
    await second;
    expect({ order, visible: await phone.records() }).toEqual({
      order: ["older", "newer"],
      visible: expected,
    });
    expect(olderRecords).toEqual(newestRecords);
  } finally {
    admission.close();
    priorSave.resolve();
    currentSave.resolve();
    vi.useRealTimers();
  }
});

it("refreshes an equal-position log hint before a rebase can restore stale records", async () => {
  const { older, newer, apply, expected } = await alternateLogHeads();

  await expect(apply(newer)).resolves.toEqual(expected);
  await expect(apply(older)).resolves.toEqual(expected);
});

function admissionWithWakeups() {
  const wakeups = new Set<ReturnType<typeof setTimeout>>();
  const admission = createSaveWorkAdmission({
    clock: {
      now: () => performance.now(),
      setTimeout(callback, ms) {
        const timer = setTimeout(() => {
          wakeups.delete(timer);
          callback();
        }, ms);
        if (ms <= HOLD_MS) wakeups.add(timer);
        return timer;
      },
      clearTimeout(timer) {
        wakeups.delete(timer);
        clearTimeout(timer);
      },
    },
  });
  return { admission, wakeups };
}

it("uses one wait budget when a delta hands back to the full sync cycle", async () => {
  const w = await world({ streams: 1 });
  vi.useFakeTimers({ toFake: ["performance", "setTimeout", "clearTimeout"] });
  const { admission, wakeups } = admissionWithWakeups();
  const phone = await w.device("phone", { saveWorkAdmission: admission });
  let push!: Parameters<ChangePush["subscribe"]>[0];
  const subscribed = barrier();
  const logger = { ...phone.deps.logger, debug: () => {}, error: () => {} };
  const manager = createSyncManager(
    {
      logger,
      storage: { findUnsynced: () => [] },
      serverOwner: OWNER,
    } as never,
    { logger } as never,
    {
      accountStorageMode: { read: () => "switched" },
      localSync: phone.sync,
      changeProbe: {
        read: async () => "1",
        push: {
          subscribe(h) {
            push = h;
            subscribed.release();
            return () => {};
          },
        },
      },
    },
  );
  const save = Promise.withResolvers<void>();
  let held: Promise<void> | undefined;
  let unsubscribe: (() => void) | undefined;
  try {
    manager.start();
    await subscribed.reached;
    push.onPosition("1");
    push.onHealth(true);
    await manager.trigger();
    expect(push.since?.()).toBe("1");
    const enteringFallback = barrier();
    const cycle = phone.sync.cycle;
    vi.spyOn(phone.sync, "cycle").mockImplementation((...args) => {
      const result = cycle(...args);
      enteringFallback.release();
      return result;
    });
    const finished = barrier();
    unsubscribe = manager.subscribeStatus((status) => {
      if (!status.syncing) finished.release();
    });
    held = admission.foreground(() => save.promise, { maxHoldMs: 30_000 });
    const started = performance.now();
    push.onPosition("2");
    push.onChange({
      since: "1",
      cursor: "2",
      reset: false,
      rows: [],
      gone: [],
      serversChanged: true,
    });
    await vi.advanceTimersByTimeAsync(10_000);
    await enteringFallback.reached;
    if (wakeups.size > 0) await vi.advanceTimersByTimeAsync(10_000);
    await finished.reached;
    expect(push.since?.()).toBe("2");
    expect(performance.now() - started).toBeLessThanOrEqual(10_000);
  } finally {
    save.resolve();
    await held;
    unsubscribe?.();
    await manager.stop();
    admission.close();
    vi.useRealTimers();
  }
});

it("refreshes a delayed listing when a direct apply has already processed the rollback", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone", {
    saveWorkAdmission: createSaveWorkAdmission(),
  });
  const stream = sName(0);
  await source.run("seed", [{ stream, id: "seed" }]);
  await source.cycle();
  await phone.cycle();
  await source.run("kept", [{ stream, id: "kept" }], { full: false });
  await source.cycle();
  const expected = await source.records();
  await source.run("stale", [{ stream, id: "stale" }], { full: false });
  await source.cycle();
  expect(await source.position()).toBe(3);

  const listed = barrier();
  const resume = barrier();
  const list = phone.deps.registry.listOwnerRows;
  vi.spyOn(phone.deps.registry, "listOwnerRows").mockImplementationOnce(
    async () => {
      const rows = await list();
      listed.release();
      await resume.reached;
      return rows;
    },
  );
  const delayed = phone.sync.apply();
  try {
    await listed.reached;
    w.gateway.versions.get(LOG)!.pop();
    await applyConnection(phone.deps, CONNECTION_ID);
    expect(await phone.position()).toBe(2);
    expect(await phone.records()).toEqual(expected);
    resume.release();
    await delayed;
    expect(await phone.records()).toEqual(expected);
    expect(await phone.position()).toBe(2);
  } finally {
    resume.release();
    await Promise.allSettled([delayed]);
  }
});

async function rollbackWorld() {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone");
  const stream = sName(0);
  await source.run("seed", [{ stream, id: "seed" }]);
  await source.cycle();
  await phone.cycle();
  await source.run("kept", [{ stream, id: "kept" }], { full: false });
  await source.cycle();
  const expected = await source.records();
  await source.run("stale", [{ stream, id: "stale" }], { full: false });
  await source.cycle();
  expect(await source.position()).toBe(3);
  return { w, phone, expected, stream };
}

function holdListing(
  phone: Awaited<ReturnType<Awaited<ReturnType<typeof world>>["device"]>>,
) {
  const listed = barrier();
  const resume = barrier();
  const list = phone.deps.registry.listOwnerRows;
  const spy = vi
    .spyOn(phone.deps.registry, "listOwnerRows")
    .mockImplementationOnce(async () => {
      const rows = await list();
      listed.release();
      await resume.reached;
      return rows;
    });
  const applying = phone.sync.apply();
  return {
    listed: listed.reached,
    async finish() {
      resume.release();
      try {
        await applying;
      } finally {
        spy.mockRestore();
      }
    },
  };
}

it("keeps rolled-back history out of the device and registry when A resumes before B", async () => {
  const { w, phone, expected } = await rollbackWorld();
  const a = holdListing(phone);
  await a.listed;
  w.gateway.versions.get(LOG)!.pop();
  // Keep both holds active, but release A before B.
  const list = vi.mocked(phone.deps.registry.listOwnerRows);
  const bListed = barrier();
  const bResume = barrier();
  const original = await phone.deps.registry.listOwnerRows();
  list.mockImplementationOnce(async () => {
    bListed.release();
    await bResume.reached;
    return original;
  });
  const b = phone.sync.apply();
  try {
    await bListed.reached;
    await a.finish();
    const visibleAfterA = await phone.records();
    bResume.release();
    await b;
    expect({
      visibleAfterA,
      visibleAfterB: await phone.records(),
      registryPosition: w.gateway.rowsOf(LOG),
    }).toEqual({
      visibleAfterA: expected,
      visibleAfterB: expected,
      registryPosition: 2,
    });
  } finally {
    bResume.release();
    await Promise.allSettled([a.finish(), b]);
  }
});

it("does not skip the reconnected lifetime when an old listing resumes after purge", async () => {
  const { w, phone, stream } = await rollbackWorld();
  const a = holdListing(phone);
  try {
    await a.listed;
    w.gateway.versions.get(LOG)!.pop();
    await w.tombstone(CONTROL);
    await phone.sync.apply();
    expect(await phone.records()).toEqual([]);
    const peer = await w.device("reconnect");
    await peer.run("reconnect", [{ stream, id: "new" }], { connect: true });
    await peer.cycle();
    expect(await peer.position()).toBe(3);
    const expected = await peer.records();
    expect(expected).toHaveLength(1);
    await a.finish();
    const afterDelayed = await phone.records();
    await applyConnection(phone.deps, CONNECTION_ID);
    const afterDirect = await phone.records();
    await phone.cycle();
    expect({
      afterDelayed,
      afterDirect,
      afterCycle: await phone.records(),
    }).toEqual({
      afterDelayed: expected,
      afterDirect: expected,
      afterCycle: expected,
    });
  } finally {
    await Promise.allSettled([a.finish()]);
  }
});

it("replays a current-lifetime head when the same-position cursor holds no segment", async () => {
  const { w, phone, stream } = await rollbackWorld();
  w.gateway.versions.get(LOG)!.pop();
  await w.tombstone(CONTROL);
  await phone.sync.apply();
  const peer = await w.device("reconnect");
  await peer.run("reconnect", [{ stream, id: "new" }], { connect: true });
  await peer.cycle();
  expect(await peer.position()).toBe(3);
  await bootstrapConnections(
    phone.deps,
    await phone.deps.registry.listOwnerRows(),
  );
  await phone.db.batch([
    {
      sql: "DELETE FROM stream_state WHERE connection_id = ?",
      params: [CONNECTION_ID],
    },
    {
      sql: "INSERT OR REPLACE INTO log_state (connection_id, position, base, refs, snapshot) VALUES (?, 3, 3, '[]', NULL)",
      params: [CONNECTION_ID],
    },
  ]);

  await applyConnection(phone.deps, CONNECTION_ID);
  expect(await phone.records()).toEqual(await peer.records());
  expect(await phone.position()).toBe(3);
});

it("uses the listed log tombstone without a redundant read when no segment is held at its position", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone");
  await source.run("seed", [{ stream: sName(0), id: "seed" }]);
  await source.cycle();
  await phone.cycle();
  await w.tombstone(LOG);
  await phone.sync.apply();
  expect(await phone.position()).toBe(2);
  const read = vi.spyOn(phone.deps.registry, "read");
  await phone.sync.apply();
  expect(read.mock.calls.filter(([scope]) => scope === LOG)).toEqual([]);
});

it("uses one wait budget for the polling check and the cycle it starts", async () => {
  const w = await world({ streams: 1 });
  vi.useFakeTimers({
    toFake: [
      "performance",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
    ],
  });
  const { admission, wakeups } = admissionWithWakeups();
  const phone = await w.device("phone", { saveWorkAdmission: admission });
  const logger = { ...phone.deps.logger, debug: () => {}, error: () => {} };
  const manager = createSyncManager(
    {
      logger,
      storage: { findUnsynced: () => [] },
      serverOwner: OWNER,
    } as never,
    { logger } as never,
    {
      accountStorageMode: { read: () => "switched" },
      localSync: phone.sync,
      pollInterval: 60_000,
    },
  );
  const save = Promise.withResolvers<void>();
  let held: Promise<void> | undefined;
  let unsubscribe: (() => void) | undefined;
  try {
    manager.start();
    await manager.trigger();

    const enteringCycle = barrier();
    const cycle = phone.sync.cycle;
    vi.spyOn(phone.sync, "cycle").mockImplementationOnce((...args) => {
      const result = cycle(...args);
      enteringCycle.release();
      return result;
    });
    const finished = barrier();
    unsubscribe = manager.subscribeStatus((status) => {
      if (!status.syncing) finished.release();
    });
    await vi.advanceTimersByTimeAsync(59_999);
    held = admission.foreground(() => save.promise, { maxHoldMs: 30_000 });
    await vi.advanceTimersByTimeAsync(1);
    const started = performance.now();
    await vi.advanceTimersByTimeAsync(10_000);
    await enteringCycle.reached;
    if (wakeups.size > 0) await vi.advanceTimersByTimeAsync(10_000);
    await finished.reached;
    expect(performance.now() - started).toBeLessThanOrEqual(10_000);
  } finally {
    save.resolve();
    await held;
    unsubscribe?.();
    await manager.stop();
    admission.close();
    vi.useRealTimers();
  }
});

it.each([
  ["full", undefined],
  ["scoped", { connections: [CONNECTION_ID] }],
] as const)(
  "holds a %s cycle that returns from its listing during END",
  async (_label, scope) => {
    const w = await world({ streams: 1 });
    const source = await w.device("source");
    const admission = createSaveWorkAdmission();
    const phone = await w.device("phone", {
      dbFile: tempDbFile(),
      saveWorkAdmission: admission,
    });
    const stream = sName(0);
    await source.run("seed", [{ stream, id: "seed" }]);
    await source.cycle();
    await phone.cycle();
    await phone.begin("phone-save", { full: false });
    await phone.sync.intake.batch("phone-save", {
      batch: 0,
      records: [{ stream, data: { id: "phone" } }],
    });

    const listed = barrier();
    const returnListing = barrier();
    const list = phone.deps.registry.listOwnerRows;
    const pausedListing = vi
      .spyOn(phone.deps.registry, "listOwnerRows")
      .mockImplementation(async () => {
        const rows = await list();
        listed.release();
        await returnListing.reached;
        return rows;
      });
    const cycle = phone.sync.cycle(scope);
    try {
      await Promise.race([
        listed.reached,
        cycle.then(() => {
          throw new Error("Account sync settled before its listing");
        }),
      ]);
      await holdSave(phone.sync.intake.prioritizeSave!, async () => {
        const queue = vi.spyOn(phone.deps.queue, "run");
        try {
          returnListing.release();
          await new Promise<void>(setImmediate);
          expect(queue).not.toHaveBeenCalled();
        } finally {
          queue.mockRestore();
        }
        await expect(
          phone.sync.intake.end(
            "phone-save",
            endRequest({
              lastBatch: 0,
              live: [stream],
            }),
          ),
        ).resolves.toMatchObject({ outcome: "succeeded" });
        await phone.sync.publishRun("phone-save");
        await expect(
          phone.sync.intake.publicationStatus("phone-save"),
        ).resolves.toMatchObject({
          state: "published",
        });
      });
      await expect(cycle).resolves.toMatchObject({
        connections: [{ connectionId: CONNECTION_ID, error: null }],
      });
    } finally {
      returnListing.release();
      await Promise.allSettled([cycle]);
      pausedListing.mockRestore();
      admission.close();
    }
  },
);

it("purges a later tombstone before an ordinary control waits for save admission", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone", { dbFile: tempDbFile() });
  await source.run("seed", [{ stream: sName(0), id: "old" }]);
  await source.cycle();
  await phone.cycle();
  expect(await phone.records()).toHaveLength(1);

  const ordinaryScope = controlScope("ordinary", "");
  const active = await phone.deps.registry.read(CONTROL);
  await w.tombstone(CONTROL);
  const deleted = await phone.deps.registry.read(CONTROL);
  const admitted = barrier();
  const admission = createSaveWorkAdmission();
  let bootstrap: Promise<unknown> | undefined;
  const ordinary = () =>
    phone.db.query(
      "SELECT connection_id FROM connections WHERE connection_id = ?",
      [ordinaryScope],
    );
  try {
    await holdSave(admission.foreground, async () => {
      bootstrap = bootstrapConnections(
        {
          ...phone.deps,
          admitBackgroundPhase: (work) => {
            admitted.release();
            return admission.background(work);
          },
        },
        [
          { scope: ordinaryScope, read: { ...active } },
          { scope: CONTROL, read: deleted },
        ],
      );
      await Promise.race([admitted.reached, bootstrap]);
      expect(await phone.records()).toEqual([]);
      expect(await ordinary()).toEqual([]);
    });
    await bootstrap;
    expect(await ordinary()).toEqual([{ connection_id: ordinaryScope }]);
  } finally {
    await Promise.allSettled([bootstrap]);
    admission.close();
  }
});

it("bootstraps several connections within one wait across overlapping save holds", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone");
  await source.run("seed", [{ stream: sName(0), id: "seed" }]);
  await source.cycle();
  const active = await phone.deps.registry.read(CONTROL);
  const scopes = ["first", "second", "third"].map((name) =>
    controlScope(name, ""),
  );

  vi.useFakeTimers({ toFake: ["performance", "setTimeout", "clearTimeout"] });
  const admission = createSaveWorkAdmission();
  const saves: { finished: () => void; held: Promise<void> }[] = [];
  const startSave = () => {
    const save = Promise.withResolvers<void>();
    const held = admission.foreground(() => save.promise, {
      maxHoldMs: 20_000,
    });
    saves.push({ finished: save.resolve, held });
  };
  startSave();
  const requests = scopes.map(() => barrier());
  let requested = 0;
  const admit: SaveWorkAdmission["background"] = (...args) => {
    const admitted = admission.background(...args);
    requests[requested++]?.release();
    return admitted;
  };
  const started = performance.now();
  const bootstrap = bootstrapConnections(
    { ...phone.deps, admitBackgroundPhase: admit },
    scopes.map((scope) => ({ scope, read: { ...active } })),
  ).then((rows) => ({ rows, waited: performance.now() - started }));
  const cleanup = Promise.allSettled([bootstrap]);
  try {
    for (const request of requests) {
      // Let the real SQLite worker finish before advancing the admission clock.
      await request.reached;
      if (vi.getTimerCount() === 1) continue; // Only the save expiry is pending.
      await vi.advanceTimersByTimeAsync(8_000);
      if (request === requests[0]) {
        expect(await phone.sync.declarations.connectors()).toEqual([]);
      }
      startSave();
      saves.at(-2)!.finished();
      await vi.advanceTimersByTimeAsync(2_000);
    }

    const { rows, waited } = await bootstrap;
    expect(rows.map((row) => row.connectionId)).toEqual(scopes);
    expect(waited).toBeLessThanOrEqual(10_000);
  } finally {
    admission.close();
    for (const save of saves) save.finished();
    await Promise.all([cleanup, ...saves.map((save) => save.held)]);
    vi.useRealTimers();
  }
});

it("isolates a malformed control while bootstrapping a tombstone and an ordinary row", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone", { dbFile: tempDbFile() });
  await source.run("seed", [{ stream: sName(0), id: "old" }]);
  await source.cycle();
  await phone.cycle();
  expect(await phone.records()).toHaveLength(1);

  const active = await phone.deps.registry.read(CONTROL);
  if (!active.found) throw new Error("Missing seeded active control");
  await w.tombstone(CONTROL);
  const deleted = await phone.deps.registry.read(CONTROL);
  const malformedScope = controlScope("malformed", "");
  const ordinaryScope = controlScope("ordinary", "");
  const failures = new Map<string, unknown>();
  const admission = createSaveWorkAdmission();
  try {
    const rows = await bootstrapConnections(
      { ...phone.deps, admitBackgroundPhase: admission.background },
      [
        { scope: malformedScope, read: { ...active, version: 0 } },
        { scope: CONTROL, read: deleted },
        { scope: ordinaryScope, read: { ...active } },
      ],
      failures,
    );
    expect(await phone.records()).toEqual([]);
    expect(
      rows.map(({ connectionId, controlState }) => [
        connectionId,
        controlState,
      ]),
    ).toEqual([
      [CONNECTION_ID, "deleted"],
      [ordinaryScope, "active"],
    ]);
    expect([...failures]).toEqual([
      [
        malformedScope,
        expect.objectContaining({
          message: "registry version must be a positive safe integer",
        }),
      ],
    ]);
  } finally {
    admission.close();
  }
});

it("lets the apply already holding the connection finish ahead of END while unrelated work waits", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const admission = createSaveWorkAdmission();
  const fetching = barrier();
  const applyReply = barrier();
  const receipt = barrier();
  let pauseApply = false;
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
    async beforeGet() {
      if (!pauseApply) return;
      fetching.release();
      await applyReply.reached;
    },
  });
  const stream = sName(0);
  await source.run("first", [{ stream, id: "first" }]);
  await source.cycle();
  await phone.cycle();
  await phone.begin("phone-save", { full: false });
  await phone.sync.intake.batch("phone-save", {
    batch: 0,
    records: [{ stream, data: { id: "phone" } }],
  });
  await source.run("second", [{ stream, id: "second" }], { full: false });
  await source.cycle();

  pauseApply = true;
  const applying = applyConnection(phone.deps, CONNECTION_ID);
  const events: string[] = [];
  const incoming = applying.then((result) => {
    events.push("apply");
    return result;
  });
  let saving: Promise<unknown> | undefined;
  let pending: Promise<boolean> | undefined;
  try {
    await Promise.race([
      fetching.reached,
      incoming.then(() => {
        throw new Error(
          "Apply released the connection before the fetch barrier",
        );
      }),
    ]);
    saving = holdSave(admission.foreground, async () => {
      const answer = await phone.sync.intake.end(
        "phone-save",
        endRequest({
          lastBatch: 0,
          live: [stream],
        }),
      );
      events.push("end");
      await receipt.reached;
      return answer;
    });
    void saving.catch(() => {});
    const queries = vi.spyOn(phone.db, "query");
    try {
      pending = phone.sync.hasPendingPublication();
      expect(queries).not.toHaveBeenCalled();
    } finally {
      queries.mockRestore();
    }
    applyReply.release();
    await expect(beforeHoldExpires(incoming)).resolves.toMatchObject({
      kind: "applied",
    });
    receipt.release();
    await expect(saving).resolves.toMatchObject({ outcome: "succeeded" });
    await expect(pending).resolves.toBe(true);
    expect(events).toEqual(["apply", "end"]);
    expect(await phone.records()).toEqual([
      's0/first={"id":"first"}',
      's0/phone={"id":"phone"}',
      's0/second={"id":"second"}',
    ]);
  } finally {
    applyReply.release();
    receipt.release();
    await Promise.allSettled([incoming, saving, pending]);
    admission.close();
  }
});

it("holds a new publication after an admitted apply releases its turn", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const admission = createSaveWorkAdmission();
  const fetching = barrier();
  const applyReply = barrier();
  const successor = Promise.withResolvers<"admission" | "connection turn">();
  let pauseApply = false;
  let watchSuccessor = false;
  const background = admission.background;
  vi.spyOn(admission, "background").mockImplementation(
    <T>(work: () => Promise<T>) => {
      if (watchSuccessor) successor.resolve("admission");
      return background(work);
    },
  );
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
    async beforeGet() {
      if (!pauseApply) return;
      fetching.release();
      await applyReply.reached;
    },
  });
  const stream = sName(0);
  await source.run("first", [{ stream, id: "first" }]);
  await source.cycle();
  await phone.cycle();
  await source.run("second", [{ stream, id: "second" }], { full: false });
  await source.cycle();

  let afterListing = false;
  const list = phone.deps.registry.listOwnerRows;
  const listing = vi
    .spyOn(phone.deps.registry, "listOwnerRows")
    .mockImplementation(async () => {
      const rows = await list();
      afterListing = true;
      return rows;
    });
  let applyTurn: Promise<unknown> | undefined;
  const run = phone.deps.queue.run;
  const queue = vi
    .spyOn(phone.deps.queue, "run")
    .mockImplementation(
      <T>(
        id: string,
        kind: Parameters<typeof run>[1],
        work: () => Promise<T>,
      ) => {
        const result = run(id, kind, work);
        if (afterListing && id === CONNECTION_ID && kind === "publish") {
          applyTurn ??= result;
          if (watchSuccessor) successor.resolve("connection turn");
        }
        return result;
      },
    );
  const publicationTurns = () =>
    queue.mock.calls.filter(
      ([id, kind]) => id === CONNECTION_ID && kind === "publish",
    );
  pauseApply = true;
  const cycle = phone.sync.cycle({ connections: [CONNECTION_ID] });
  try {
    await Promise.race([
      fetching.reached,
      cycle.then(() => {
        throw new Error("Account sync settled before apply fetched the log");
      }),
    ]);
    expect(applyTurn).toBeDefined();
    await holdSave(phone.sync.intake.prioritizeSave!, async () => {
      queue.mockClear();
      watchSuccessor = true;
      applyReply.release();
      await applyTurn;
      await expect(successor.promise).resolves.toBe("admission");
      expect(await phone.records()).toContain('s0/second={"id":"second"}');
      expect(publicationTurns()).toHaveLength(0);
    });
    await expect(cycle).resolves.toMatchObject({
      connections: [{ connectionId: CONNECTION_ID, error: null }],
    });
    expect(publicationTurns().length).toBeGreaterThan(0);
  } finally {
    applyReply.release();
    await Promise.allSettled([cycle]);
    queue.mockRestore();
    listing.mockRestore();
    admission.close();
  }
});

it("an admitted publication and its run-scoped follower settle inside the save hold", async () => {
  const w = await world({ streams: 1 });
  const admission = createSaveWorkAdmission();
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
  });
  await phone.run("save", [{ stream: sName(0), id: "new" }]);
  const submitted = barrier();
  const registryReply = barrier();
  w.gateway.beforeBatch = async () => {
    submitted.release();
    await registryReply.reached;
  };

  const existing = phone.sync.publish();
  let following: Promise<unknown> | undefined;
  let runScoped: Promise<unknown> | undefined;
  try {
    await Promise.race([
      submitted.reached,
      existing.then(() => {
        throw new Error("Publication settled before the registry barrier");
      }),
    ]);
    following = holdSave(phone.sync.intake.prioritizeSave!, async () => {
      const queries = vi.spyOn(phone.db, "query");
      try {
        runScoped = phone.sync.publishRun("save");
        expect(queries).toHaveBeenCalled();
      } finally {
        queries.mockRestore();
      }
      registryReply.release();
      await runScoped;
      return phone.sync.intake.publicationStatus("save");
    });
    await expect(following).resolves.toMatchObject({ state: "published" });
    await expect(existing).resolves.toMatchObject({
      connections: [{ connectionId: CONNECTION_ID, error: null }],
    });
    expect(w.gateway.batches()).toHaveLength(1);
  } finally {
    registryReply.release();
    await Promise.allSettled([existing, following, runScoped]);
    admission.close();
  }
});

it("keeps a queued receipt retry behind a save and lets a run-scoped retry bypass it", async () => {
  const w = await world({ streams: 1 });
  const admission = createSaveWorkAdmission();
  const background = vi.spyOn(admission, "background");
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
  });
  const stream = sName(0);
  const connector = "history";
  const log = logScope(connector, "");
  await phone.run("interrupted", [{ stream, id: "history" }], { connector });
  await phone.sync.publishRun("interrupted");
  const status = await phone.sync.intake.publicationStatus("interrupted");
  const publication = status.streams.find(
    ({ name }) => name === stream,
  )?.publication;
  expect(publication).toBeDefined();

  // Seed the durable state of a save whose commit arrived without its reply.
  await phone.db.batch([
    {
      sql: `UPDATE run_streams SET publication_attempt=?, publication_state='pending',
        published_version=NULL, published_generation=NULL, published_data_hash=NULL,
        published_watermark=NULL WHERE run_id='interrupted'`,
      params: [JSON.stringify({ ...publication, complete: true })],
    },
  ]);
  await phone.run("save", [{ stream, id: "new" }]);
  const read = vi.spyOn(phone.deps.registry, "read");
  const logReads = () => read.mock.calls.filter(([scope]) => scope === log);
  try {
    await holdSave(phone.sync.intake.prioritizeSave!, async () => {
      await phone.sync.deleter.resumeDeletes();
      expect(background).toHaveBeenCalledOnce();
      expect(logReads()).toHaveLength(0);

      await phone.sync.publishRun("save");
      expect(await phone.sync.intake.publicationStatus("save")).toMatchObject({
        state: "published",
      });
      expect(logReads()).toHaveLength(0);

      await expect(phone.sync.publishRun("interrupted")).resolves.toMatchObject(
        {
          connections: [
            {
              published: [
                {
                  outcome: "published",
                  publication: {
                    head: { version: publication!.version },
                    runIds: ["interrupted"],
                  },
                },
              ],
              error: null,
            },
          ],
        },
      );
      expect(logReads()).toHaveLength(1);
    });
    await background.mock.results[0]!.value;
    expect(logReads()).toHaveLength(1);
  } finally {
    read.mockRestore();
    admission.close();
  }
});

it("lets START join delete recovery and finish while a save holds admission", async () => {
  const w = await world({ streams: 1 });
  const admission = createSaveWorkAdmission();
  const eraseStarted = barrier();
  const eraseReply = barrier();
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
    async eraseLegacy() {
      eraseStarted.release();
      await eraseReply.reached;
    },
  });
  await phone.run("seed", [{ stream: sName(0), id: "old" }]);
  await phone.cycle();
  await phone.sync.deleter.requestConnectionDelete(CONNECTOR);
  await eraseStarted.reached;
  const intents = () =>
    phone.db.query("SELECT connector FROM delete_intents WHERE connector=?", [
      CONNECTOR,
    ]);
  let background: Promise<unknown> | undefined;
  let reconnect: Promise<unknown> | undefined;
  const probe = vi.fn(async () => {});
  try {
    expect(await intents()).toEqual([{ connector: CONNECTOR }]);
    await holdSave(admission.foreground, async () => {
      background = admission.background(probe);
      let collecting = false;
      reconnect = phone.begin("reconnect", { connect: true }).then((result) => {
        collecting = true;
        return result;
      });
      await new Promise<void>(setImmediate);
      expect(collecting).toBe(false);
      eraseReply.release();
      await expect(reconnect).resolves.toMatchObject({
        status: "collecting",
      });
      expect(await intents()).toEqual([]);
      expect(probe).not.toHaveBeenCalled();
    });
    await background;
    expect(probe).toHaveBeenCalledOnce();
  } finally {
    eraseReply.release();
    await Promise.allSettled([background, reconnect]);
    admission.close();
  }
});
