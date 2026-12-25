import { sha256 } from "@noble/hashes/sha2";
import { afterEach, expect, it, vi } from "vitest";
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
} from "../../../core/src/sync/tombstone.js";
import { StorageDeferredError } from "../../../core/src/stream-sync/storage-retry.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { leavesUnconfirmed } from "../../../core/src/localdb/publish.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  CONNECTION_ID,
  CONTROL,
  CONNECTOR,
  LOG,
  OWNER,
  closeWorldDrivers,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const request = (connect = false) => ({
  connector: CONNECTOR,
  artifactDigest: CONNECTOR,
  owner: { address: OWNER, leaseId: null },
  connect,
});
const ended = () => endRequest({ lastBatch: 0, live: ["s0"] });

it("does not submit a prepared log batch after delete admission", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer");
  const peer = await w.device("peer");
  await writer.run("first", [{ stream: "s0", id: "first" }]);
  await writer.sync.publishRun("first");
  await writer.run("next", [{ stream: "s0", id: "next" }]);

  const signing = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  // Log signing is after the old final delete check and before the batch.
  vi.spyOn(writer.deps.signer, "signAddData").mockImplementation(
    async ({ scope }) => {
      if (scope === LOG) {
        signing.resolve();
        await release.promise;
      }
      return "0x00";
    },
  );

  const publication = writer.sync.publishRun("next");
  let deletion:
    ReturnType<typeof writer.sync.deleter.requestConnectionDelete> | undefined;
  try {
    await Promise.race([signing.promise, publication]);
    deletion = writer.sync.deleter.requestConnectionDelete(CONNECTOR);
    await vi.waitFor(async () =>
      expect(await writer.sync.deleter.deletesOwed()).toBe(true),
    );
  } finally {
    release.resolve();
  }

  await expect(publication).rejects.toMatchObject({
    code: "connection_stopped",
  });
  expect(await deletion).toMatchObject({ fenced: true });
  await peer.cycle();
  expect(await peer.records()).toEqual([]);
  // Count submissions to see the race even after the delete hid the log.
  expect(
    w.gateway
      .batches()
      .flatMap(({ body }) =>
        body.rows
          .filter(({ scope }) => scope === LOG)
          .map(({ expectedVersion }) => expectedVersion),
      ),
  ).toEqual(["1"]);
  expect(w.gateway.rowsOf(LOG)).toBe(1);
});

it("lets a slow log submission finish when no delete is waiting", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer");
  await writer.run("first", [{ stream: "s0", id: "first" }]);

  const entered = Promise.withResolvers<AbortSignal | undefined>();
  const release = Promise.withResolvers<void>();
  const postBatch = writer.deps.registry.postBatch!.bind(writer.deps.registry);
  vi.spyOn(writer.deps.registry, "postBatch").mockImplementation(
    async (batch, signal) => {
      entered.resolve(signal);
      await release.promise;
      return postBatch(batch, signal);
    },
  );

  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const publication = writer.sync
    .publishRun("first")
    .catch((cause: unknown) => cause);
  try {
    const signal = await entered.promise;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(signal?.aborted).toBe(false);
  } finally {
    vi.useRealTimers();
    release.resolve();
    await publication;
  }
  expect((await writer.sync.intake.publicationStatus("first")).state).toBe(
    "published",
  );
});

function registryHistory(
  w: Awaited<ReturnType<typeof world>>,
  ready = () => true,
  finalized = () => null as string | null,
) {
  return {
    versions: {
      async list(scope: string) {
        const complete = ready();
        return {
          complete,
          versions: complete
            ? (w.gateway.versions.get(scope) ?? []).map((row, index) => ({
                expectedVersion: String(index + 1),
                dataHash: row.dataHash,
                isTombstone: row.dataHash === TOMBSTONE_DATA_HASH,
              }))
            : [],
        };
      },
    },
    finality: {
      async tombstoneState() {
        return { finalized: finalized(), rolledBack: false };
      },
    },
    objects: {
      async deleteBlobVersions() {
        throw new Error("erasure is still awaiting finality");
      },
      async tombstone() {
        throw new Error("erasure is still awaiting finality");
      },
    },
  };
}

it.each([
  { landed: false, rival: true },
  { landed: true, rival: true },
  { landed: true, rival: false },
])(
  "resumes a run when signed history closes its interrupted slot (partial batch landed: $landed, rival: $rival)",
  async ({ landed, rival }) => {
    const w = await world({ streams: 1 });
    let historyReady = false;
    const writer = await w.device("writer", {
      erasure: () => registryHistory(w, () => historyReady),
    });
    await writer.run("first", [{ stream: "s0", id: "first" }]);
    await writer.sync.publishRun("first");
    const first = (await writer.sync.intake.publicationStatus("first"))
      .streams[0]!.publication!;
    if (rival) {
      const peer = await w.device("peer");
      await peer.cycle();
      await peer.run("rival", [{ stream: "s0", id: "rival" }]);
      await peer.sync.publishRun("rival");
    }
    const previousVersion = rival ? 2 : 1;

    await writer.run("unfinished", [{ stream: "s0", id: "unfinished" }]);
    await writer.db.batch([
      {
        sql: "UPDATE run_streams SET publication_attempt=? WHERE run_id='unfinished'",
        params: [
          JSON.stringify(
            landed
              ? { ...first, complete: false }
              : {
                  ...first,
                  version: 2,
                  dataHash: "never-landed",
                  complete: true,
                },
          ),
        ],
      },
    ]);
    expect(await writer.sync.publishRun("unfinished")).toMatchObject({
      connections: [{ published: [{ outcome: "pending" }] }],
    });
    expect(w.gateway.rowsOf(LOG)).toBe(previousVersion);

    historyReady = true;
    await writer.sync.publishRun("unfinished");
    expect(
      await writer.sync.intake.publicationStatus("unfinished"),
    ).toMatchObject({
      state: "published",
      streams: [{ publication: { version: previousVersion + 1 } }],
    });
    expect(w.gateway.rowsOf(LOG)).toBe(previousVersion + 1);
  },
);

it("keeps a newer receipt when signed history confirms an older interrupted batch", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer", {
    erasure: () => registryHistory(w),
  });
  await writer.run("first", [{ stream: "s0", id: "first" }]);
  await writer.sync.publishRun("first");
  const first = (await writer.sync.intake.publicationStatus("first"))
    .streams[0]!.publication!;
  await writer.run("next", [{ stream: "s0", id: "next" }]);
  await writer.sync.publishRun("next");
  const newer = (await writer.sync.intake.publicationStatus("next")).streams[0]!
    .publication!;
  expect(newer.version).toBeGreaterThan(first.version);

  await writer.db.batch([
    {
      sql: "UPDATE run_streams SET publication_attempt=? WHERE run_id='next'",
      params: [JSON.stringify({ ...first, complete: true })],
    },
  ]);
  const report = await writer.sync.publishRun("next");
  expect(await writer.sync.intake.publicationStatus("next")).toMatchObject({
    state: "published",
    streams: [{ publication: newer }],
  });
  expect(report).toMatchObject({
    connections: [
      {
        published: [
          {
            outcome: "published",
            publication: {
              head: {
                version: newer.version,
                generation: newer.generation,
                dataHash: newer.dataHash,
              },
              watermark: newer.watermark,
            },
          },
        ],
      },
    ],
  });
});

// Wait for admission to arm the grace before advancing the virtual clock.
function fakeDeleteGrace() {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const armed = Promise.withResolvers<void>();
  const setTimer = setTimeout;
  const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((
    callback: () => void,
    ms?: number,
  ) => {
    const timer = setTimer(callback, ms);
    if (ms === 5_000) armed.resolve();
    return timer;
  }) as typeof setTimeout);
  return {
    async expire() {
      await armed.promise;
      await vi.advanceTimersByTimeAsync(5_000);
    },
    restore() {
      spy.mockRestore();
      vi.useRealTimers();
    },
  };
}

it.each([
  { timing: "before abort", restart: false },
  { timing: "before abort", restart: true },
  { timing: "after abort", restart: false },
  { timing: "after abort", restart: true },
  { timing: "after abort", restart: false, rollback: true },
])(
  "reconciles a batch committed $timing (restart: $restart, rollback: $rollback)",
  async ({ timing, restart, rollback }) => {
    const w = await world({ streams: 1 });
    const archived = timing === "after abort" && restart;
    let inventoryReady = false;
    let staleLogRead = false;
    const writer = await w.device("writer", {
      dbFile: tempDbFile(),
      deleteRetryMs: { first: 15_000, max: 15_000 },
      ...((restart || rollback) && {
        erasure: () => registryHistory(w, () => inventoryReady),
      }),
    });
    const peer = await w.device("peer");
    await writer.run("first", [{ stream: "s0", id: "first" }]);
    await writer.sync.publishRun("first");
    const read = writer.deps.registry.read.bind(writer.deps.registry);
    const olderLog = await read(LOG);
    const registryRead = vi
      .spyOn(writer.deps.registry, "read")
      .mockImplementation((scope, signal) =>
        staleLogRead && scope === LOG
          ? Promise.resolve(archived ? olderLog : { found: false as const })
          : read(scope, signal),
      );
    await writer.run("next", [{ stream: "s0", id: "next" }]);

    const sent = Promise.withResolvers<AbortSignal | undefined>();
    const tombstoning = Promise.withResolvers<void>();
    const landed = Promise.withResolvers<void>();
    const releaseLog = Promise.withResolvers<void>();
    const releaseTombstone = Promise.withResolvers<void>();
    const postBatch = writer.deps.registry.postBatch!.bind(
      writer.deps.registry,
    );
    vi.spyOn(writer.deps.registry, "postBatch").mockImplementation(
      async (batch, signal) => {
        if (batch.rows.some(({ scope }) => scope === LOG)) {
          if (timing === "after abort") {
            sent.resolve(signal);
            await releaseLog.promise;
          }
          // The server can process an accepted request after the client aborts.
          const reply = await postBatch(batch);
          landed.resolve();
          sent.resolve(signal);
          await releaseLog.promise;
          return reply;
        }
        tombstoning.resolve();
        await releaseTombstone.promise;
        return postBatch(batch, signal);
      },
    );

    const grace = fakeDeleteGrace();
    const publication = writer.sync
      .publishRun("next")
      .catch((cause: unknown) => cause);
    let deletion:
      | ReturnType<typeof writer.sync.deleter.requestConnectionDelete>
      | undefined;
    try {
      try {
        const signal = await sent.promise;
        deletion = writer.sync.deleter.requestConnectionDelete(CONNECTOR);
        await grace.expire();
        expect(signal?.aborted).toBe(true);
      } finally {
        grace.restore();
      }
      await expect(publication).resolves.toMatchObject({
        connections: [
          { published: [{ stream: "s0", outcome: "pending" }], error: null },
        ],
      });
      await tombstoning.promise;
      if (timing === "after abort") {
        expect(w.gateway.rowsOf(LOG)).toBe(1);
        expect(await writer.sync.publish()).toMatchObject({
          connections: [{ published: [{ outcome: "pending" }], error: null }],
        });
        if (!rollback) {
          registryRead.mockClear();
          const statuses = await Promise.all([
            writer.sync.intake.publicationStatus("next"),
            writer.sync.intake.publicationStatus("next"),
          ]);
          expect(statuses).toMatchObject([
            { state: "pending" },
            { state: "pending" },
          ]);
          expect(registryRead).not.toHaveBeenCalled();
        }
      }
      if (rollback) {
        inventoryReady = true;
        releaseTombstone.resolve();
        expect(await deletion).toMatchObject({ fenced: true });
        expect(w.gateway.rowsOf(CONTROL)).toBe(2);
        expect(
          (await writer.sync.publishRun("next")).connections,
        ).toMatchObject([{ published: [{ outcome: "pending" }], error: null }]);
        // A failed tombstone restores the live control row at generation 1.
        w.gateway.versions.get(CONTROL)!.pop();
      }
      releaseLog.resolve();
      await landed.promise;
      if (restart) staleLogRead = true;
      releaseTombstone.resolve();
      expect(await deletion).toMatchObject({ fenced: true });
      const receipt = (db: typeof writer.db) =>
        db.query(
          "SELECT published_version FROM run_streams WHERE run_id='next'",
        );
      let reopened = writer.sync;
      if (restart) {
        // Control sees the tombstone but the ordinary log read lags.
        // A retry stays pending until history is available.
        expect(await writer.sync.publish()).toMatchObject({
          connections: [{ published: [{ outcome: "pending" }], error: null }],
        });
        expect(await receipt(writer.db)).toEqual([{ published_version: null }]);
        if (archived)
          w.gateway.write(LOG, {
            dataHash: TOMBSTONE_DATA_HASH,
            metadataHash: TOMBSTONE_METADATA_HASH,
          });
        inventoryReady = true;
        const restarted = await writer.restart();
        reopened = restarted.sync;
        // No status or publish call triggers recovery here.
        await vi.waitFor(async () => {
          expect(await receipt(restarted.db)).toEqual([
            { published_version: 2 },
          ]);
        });
      } else {
        await writer.sync.publish();
        expect(await receipt(writer.db)).toEqual([{ published_version: 2 }]);
      }
      expect(await reopened.intake.publicationStatus("next")).toMatchObject({
        state: "superseded",
        streams: [{ publication: { version: 2 } }],
      });
      expect(w.gateway.rowsOf(LOG)).toBe(archived ? 3 : 2);
      expect(
        w.gateway
          .batches()
          .flatMap(({ body }) =>
            body.rows.filter(({ scope }) => scope === LOG),
          ),
      ).toHaveLength(2);
      await peer.cycle();
      if (rollback) {
        expect(await peer.records()).toEqual(
          expect.arrayContaining([expect.stringContaining("next")]),
        );
      } else {
        expect(await peer.records()).toEqual([]);
      }
    } finally {
      releaseLog.resolve();
      releaseTombstone.resolve();
      await Promise.allSettled([publication, deletion]);
    }
  },
);

it.each([
  { lateOrder: "after the tombstone", publishFirst: false },
  { lateOrder: "before the tombstone", publishFirst: true },
])(
  "fences an absent control row when the first log reaches the registry $lateOrder",
  async ({ publishFirst }) => {
    const w = await world({ streams: 1 });
    const writer = await w.device("writer", {
      deleteRetryMs: { first: 15_000, max: 15_000 },
      erasure: () => registryHistory(w, undefined, () => "1"),
    });
    const peer = await w.device("peer");
    await writer.run("first", [{ stream: "s0", id: "first" }]);

    const entered = Promise.withResolvers<AbortSignal | undefined>();
    const release = Promise.withResolvers<void>();
    const lateReply = Promise.withResolvers<string>();
    const postBatch = writer.deps.registry.postBatch!.bind(
      writer.deps.registry,
    );
    vi.spyOn(writer.deps.registry, "postBatch").mockImplementation(
      async (batch, signal) => {
        if (!batch.rows.some(({ scope }) => scope === LOG)) {
          if (
            publishFirst &&
            batch.rows.some(
              ({ scope, expectedHeadAbsent }) =>
                scope === CONTROL && expectedHeadAbsent,
            )
          ) {
            release.resolve();
            await lateReply.promise;
          }
          return postBatch(batch, signal);
        }
        entered.resolve(signal);
        // Model a request that the registry processes after the client aborts.
        await release.promise;
        const reply = await postBatch(batch);
        lateReply.resolve(reply.kind);
        return reply;
      },
    );

    const grace = fakeDeleteGrace();
    const publication = writer.sync
      .publishRun("first")
      .catch((cause: unknown) => cause);
    let deletion:
      | ReturnType<typeof writer.sync.deleter.requestConnectionDelete>
      | undefined;
    try {
      try {
        const signal = await entered.promise;
        expect(w.gateway.rowsOf(CONTROL)).toBe(0);
        const lifetime =
          await writer.sync.deleter.readConnectionLifetime(CONNECTOR);
        deletion = writer.sync.deleter.requestConnectionDelete(CONNECTOR, {
          lifetime,
        });
        await grace.expire();
        expect(signal?.aborted).toBe(true);
      } finally {
        grace.restore();
      }
      expect(await deletion).toMatchObject({ fenced: true });
      release.resolve();
      expect((await lateReply.promise) === "committed").toBe(publishFirst);
      expect(w.gateway.rowsOf(CONTROL)).toBe(publishFirst ? 2 : 1);
      expect(w.gateway.rowsOf(LOG)).toBe(publishFirst ? 1 : 0);
      expect(await writer.sync.publishRun("first")).toMatchObject({
        connections: [
          {
            published: [{ outcome: publishFirst ? "published" : "purged" }],
            error: null,
          },
        ],
      });
      const attemptedTombstone = w.gateway
        .batches()
        .find(
          ({ body }) =>
            body.requires.length === 0 &&
            body.rows.some(({ scope }) => scope === CONTROL),
        );
      expect(attemptedTombstone?.body.rows).toMatchObject([
        { scope: CONTROL, expectedVersion: "1", expectedHeadAbsent: true },
      ]);
      await peer.cycle();
      expect(await peer.records()).toEqual([]);
    } finally {
      release.resolve();
      await Promise.allSettled([publication, deletion]);
    }
  },
);

it("does not restore a rolled-back log batch after delete admission", async () => {
  const w = await world({ streams: 1 });
  const writer = await w.device("writer");
  await writer.run("first", [{ stream: "s0", id: "first" }]);
  await writer.sync.publishRun("first");
  await writer.run("next", [{ stream: "s0", id: "next" }]);
  await writer.sync.publishRun("next");
  w.gateway.versions.get(LOG)!.pop();
  const before = w.gateway.batches().length;

  const signing = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  vi.spyOn(writer.deps.signer, "signAddData").mockImplementation(
    async ({ scope }) => {
      if (scope === LOG) {
        signing.resolve();
        await release.promise;
      }
      return "0x00";
    },
  );

  const recovery = writer.sync.apply().catch((cause: unknown) => cause);
  let deletion:
    ReturnType<typeof writer.sync.deleter.requestConnectionDelete> | undefined;
  try {
    await Promise.race([signing.promise, recovery]);
    deletion = writer.sync.deleter.requestConnectionDelete(CONNECTOR);
    await vi.waitFor(async () =>
      expect(await writer.sync.deleter.deletesOwed()).toBe(true),
    );
  } finally {
    release.resolve();
  }

  await recovery;
  expect(await deletion).toMatchObject({ fenced: true });
  expect(
    w.gateway
      .batches()
      .slice(before)
      .flatMap(({ body }) => body.rows)
      .filter(({ scope }) => scope === LOG),
  ).toEqual([]);
  expect(w.gateway.rowsOf(LOG)).toBe(1);
});

it("invalidates an interrupted attachment upload before delete and reconnect can retry it", async () => {
  const w = await world({ streams: 1 });
  let fail = true;
  const d = await w.device("d1", {
    beforePut: async (key) => {
      if (fail && key.includes("/g1-b-"))
        throw new Error("attachment unavailable");
    },
  });
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  const bytes = new Uint8Array([1, 2, 3]);
  const hash = Buffer.from(sha256(bytes)).toString("hex");
  await d.run("r1", [{ stream: "s0", id: "old", blobId: `sha256:${hash}` }], {
    blob: { hash, bytes },
  });
  await expect(publishLog(d.deps, CONNECTION_ID)).rejects.toThrow(
    "attachment unavailable",
  );
  fail = false;
  await d.sync.deleter.requestConnectionDelete(CONNECTOR);
  expect(await d.sync.deleter.resumeDeletes()).toEqual([]);
  expect(await d.db.query("SELECT 1 FROM blobs")).toEqual([]);
  await d.sync.intake.begin("r2", request(true));
  await d.sync.intake.batch("r2", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "new" } }],
  });
  await d.sync.intake.end("r2", ended());
  const results = await publishLog(d.deps, CONNECTION_ID);
  expect(results?.flatMap((r) => r.publication?.runIds ?? [])).toEqual(["r2"]);
  expect((await d.sync.intake.publicationStatus("r2")).state).toBe("published");
});

it("keeps R2's refusal when its end follows R1's commit and another publish waits", async () => {
  const w = await world({ streams: 1 });
  const d = await w.device("d1");
  await d.run("r1", [{ stream: "s0", id: "one" }]);
  await d.sync.intake.begin("r2", request());
  await d.sync.intake.batch("r2", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "two" } }],
  });
  let entered!: () => void;
  const committing = new Promise<void>((r) => {
    entered = r;
  });
  let release!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  let batches = 0;
  w.gateway.beforeBatch = async () => {
    if (++batches === 1) {
      entered();
      await gate;
    } else w.gateway.failFenceAlways(CONTROL);
  };
  const first = d.sync.publish();
  await committing;
  const end = d.sync.intake.end("r2", ended());
  const second = d.sync.publish();
  release();
  await first;
  await end;
  const report = await second;
  expect(
    report.connections
      .flatMap((c) => c.published)
      .some((r) => r.outcome === "deferred"),
  ).toBe(true);
  expect((await d.sync.intake.publicationStatus("r2")).state).toBe("pending");
});

it("reconciles R1's lost commit before replacing the basis changed by R2's end", async () => {
  const w = await world({ streams: 1 });
  let entered!: () => void;
  const uploading = new Promise<void>((r) => {
    entered = r;
  });
  let release!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  let held = false;
  const d = await w.device("d1", {
    beforePut: async () => {
      if (!held) {
        held = true;
        entered();
        await gate;
      }
    },
  });
  await d.run("r1", [{ stream: "s0", id: "one" }]);
  const first = publishLog(d.deps, CONNECTION_ID);
  await uploading;
  await d.sync.intake.begin("r2", request());
  await d.sync.intake.batch("r2", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "two" } }],
  });
  w.gateway.beforeBatch = () => {
    w.gateway.dropNextBatchReply = true;
  };
  release();
  await expect(first).rejects.toThrow(/no reply/);
  w.gateway.beforeBatch = undefined;
  await d.sync.intake.end("r2", ended());
  await publishLog(d.deps, CONNECTION_ID);
  expect(await d.position()).toBe(2);
  expect(d.puts.filter((key) => key.includes("/s-"))).toHaveLength(2);
  expect((await d.sync.intake.publicationStatus("r1")).state).toBe("published");
  expect((await d.sync.intake.publicationStatus("r2")).state).toBe("published");
});

it("reports R1 published when a waiting publish succeeds after the first fence refusal", async () => {
  const w = await world({ streams: 1 });
  const d = await w.device("d1");
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  await d.run("r1", [{ stream: "s0", id: "one" }]);
  let entered!: () => void;
  const committing = new Promise<void>((r) => (entered = r));
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let batches = 0;
  w.gateway.beforeBatch = async () => {
    if (++batches === 1) {
      entered();
      await gate;
      w.gateway.failFenceOnce(CONTROL);
    }
  };
  const first = publishLog(d.deps, CONNECTION_ID);
  await committing;
  const second = publishLog(d.deps, CONNECTION_ID);
  release();
  await first;
  const result = await second;
  expect(await d.sync.intake.publicationStatus("r1")).toMatchObject({
    state: "published",
    streams: [{ publication: { version: 2 } }],
  });
  expect(result?.map((r) => r.outcome)).toEqual(["published"]);
});

it("reports R1 published when reconciliation confirms a lost commit before a refused resend", async () => {
  const w = await world({ streams: 1 });
  const d = await w.device("d1");
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  await d.run("r1", [{ stream: "s0", id: "one" }]);
  let batches = 0;
  w.gateway.beforeBatch = () => {
    if (++batches === 1) w.gateway.dropNextBatchReply = true;
    else w.gateway.failFenceOnce(CONTROL);
  };
  const result = await publishLog(d.deps, CONNECTION_ID);
  expect(await d.sync.intake.publicationStatus("r1")).toMatchObject({
    state: "published",
    streams: [{ publication: { version: 2 } }],
  });
  expect(result?.map((r) => r.outcome)).toEqual(["published"]);
});

it("reports the latest fence refusal after storage backoff recovers", async () => {
  const w = await world({ streams: 1 });
  let down = false;
  const d = await w.device("d1", {
    beforePut: async () => {
      if (down)
        throw new StorageDeferredError(
          180_000,
          new Error("storage unavailable"),
        );
    },
  });
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  await d.run("r1", [{ stream: "s0", id: "one" }]);
  down = true;
  expect(
    (await publishLog(d.deps, CONNECTION_ID))?.map((r) => r.outcome),
  ).toEqual(["backoff"]);
  down = false;
  w.gateway.failFenceOnce(CONTROL);
  expect(
    (await publishLog(d.deps, CONNECTION_ID))?.map((r) => r.outcome),
  ).toEqual(["deferred"]);
  expect((await d.sync.intake.publicationStatus("r1")).state).toBe("pending");
  expect(
    await d.db.query(
      "SELECT publish_blocked_reason FROM run_streams WHERE run_id='r1'",
    ),
  ).toEqual([{ publish_blocked_reason: "deferred" }]);
  expect(
    (await publishLog(d.deps, CONNECTION_ID))?.map((r) => r.outcome),
  ).toEqual(["published"]);
  expect(
    await d.db.query(
      "SELECT publish_blocked_reason FROM run_streams WHERE run_id='r1'",
    ),
  ).toEqual([{ publish_blocked_reason: null }]);
});

it("reports collecting changes replaced, not purged, when delete and reconnect replace their lifetime during upload", async () => {
  const w = await world({ streams: 1, publishWhileCollecting: true });
  let hold = false;
  let entered!: () => void;
  const uploading = new Promise<void>((r) => (entered = r));
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const d = await w.device("d1", {
    beforePut: async () => {
      if (hold) {
        hold = false;
        entered();
        await gate;
      }
    },
  });
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  await d.sync.intake.begin("collecting", request());
  await d.sync.intake.batch("collecting", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "old" } }],
  });
  hold = true;
  const first = publishLog(d.deps, CONNECTION_ID);
  await uploading;
  await d.sync.deleter.requestConnectionDelete(CONNECTOR);
  expect(await d.sync.deleter.resumeDeletes()).toEqual([]);
  await d.sync.intake.begin("new", request(true));
  await d.sync.intake.batch("new", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "new" } }],
  });
  await d.sync.intake.end("new", ended());
  release();
  // The connection is live again: the caller's work is unconfirmed, not settled.
  const outcomes = (await first)?.map((r) => r.outcome);
  expect(outcomes).toEqual(["replaced"]);
  expect(outcomes?.some(leavesUnconfirmed)).toBe(true);
  await publishLog(d.deps, CONNECTION_ID);
  expect((await d.sync.intake.publicationStatus("new")).state).toBe(
    "published",
  );
});

it("reports collecting changes purged, and settled, when the connection is deleted during upload", async () => {
  const w = await world({ streams: 1, publishWhileCollecting: true });
  let hold = false;
  let entered!: () => void;
  const uploading = new Promise<void>((r) => (entered = r));
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const d = await w.device("d1", {
    beforePut: async () => {
      if (hold) {
        hold = false;
        entered();
        await gate;
      }
    },
  });
  await d.run("seed", [{ stream: "s0", id: "seed" }]);
  await publishLog(d.deps, CONNECTION_ID);
  await d.sync.intake.begin("collecting", request());
  await d.sync.intake.batch("collecting", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "old" } }],
  });
  hold = true;
  const first = publishLog(d.deps, CONNECTION_ID);
  await uploading;
  await d.sync.deleter.requestConnectionDelete(CONNECTOR);
  expect(await d.sync.deleter.resumeDeletes()).toEqual([]);
  release();
  // The connection stays deleted: its tombstone was adopted, nothing is owed.
  const outcomes = (await first)?.map((r) => r.outcome);
  expect(outcomes).toEqual(["purged"]);
  expect(outcomes?.some(leavesUnconfirmed)).toBe(false);
});
