import { afterEach, expect, it, vi } from "vitest";
import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { bootstrapConnections } from "../../../core/src/localdb/bootstrap.js";
import { applyConnection } from "../../../core/src/localdb/apply.js";
import {
  createSaveWorkAdmission,
  type SaveWorkAdmission,
} from "../../../core/src/localdb/save-work-admission.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  CONNECTION_ID,
  CONNECTOR,
  CONTROL,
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
          { scope: ordinaryScope, read: active },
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
        { scope: ordinaryScope, read: active },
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
      params: [
        JSON.stringify({ ...publication, complete: true, settled: null }),
      ],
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
