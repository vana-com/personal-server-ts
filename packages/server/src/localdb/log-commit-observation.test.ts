import { afterEach, expect, it, vi } from "vitest";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  controlHashes,
  deriveKeyCheck,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { applyLog } from "../../../core/src/localdb/device-log-apply.js";
import {
  observeLogGeneration,
  readCurrentLog,
} from "../../../core/src/localdb/log-observation.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import { bootstrapConnections } from "../../../core/src/localdb/bootstrap.js";
import { applyRegistryDelta } from "../../../core/src/localdb/delta-apply.js";
import { createGatewayStreamSyncRegistry } from "../../../core/src/stream-sync/registry.js";
import { withRegistryObservations } from "../../../core/src/stream-sync/registry-observation.js";
import { changeCursorFromWire } from "../../../core/src/stream-sync/ports.js";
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

async function fixture() {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const phone = await w.device("phone", { dbFile: tempDbFile() });
  const stream = sName(0);
  await source.run("seed", [{ stream, id: "seed" }]);
  await source.cycle();
  await phone.cycle();
  await source.run("kept", [{ stream, id: "kept" }], { full: false });
  await source.cycle();
  const prefix = await source.records();
  await source.run("old", [{ stream, id: "old" }], { full: false });
  await source.cycle();
  expect(await source.position()).toBe(3);
  return { w, phone, source, stream, prefix };
}

it.each(["restore", "replacement", "tombstone"] as const)(
  "rechecks a %s received during decrypt before landing or reopening",
  async (change) => {
    const { w, phone, stream, prefix } = await fixture();
    const decrypting = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const decrypt = phone.deps.keys.decrypt;
    vi.spyOn(phone.deps.keys, "decrypt").mockImplementationOnce(
      async (...args) => {
        decrypting.resolve();
        await resume.promise;
        return decrypt(...args);
      },
    );
    const applying = applyConnection(phone.deps, CONNECTION_ID);
    const cleanup = Promise.allSettled([applying]);
    try {
      await decrypting.promise;
      let expected = prefix;
      let position = 2;
      if (change === "tombstone") {
        await w.tombstone(CONTROL);
        await phone.deps.registry.read(CONTROL);
        expected = [];
        position = 0;
      } else {
        w.gateway.versions.get(LOG)!.pop();
        if (change === "replacement") {
          const peer = await w.device("replacement");
          await peer.cycle();
          await peer.run("replacement", [{ stream, id: "replacement" }], {
            full: false,
          });
          await peer.cycle();
          expected = await peer.records();
          position = 3;
        }
        await phone.deps.registry.read(LOG);
      }
      resume.resolve();
      await applying;
      const landed = await phone.records();
      const restarted = await phone.restart();
      const registry = createGatewayStreamSyncRegistry({
        ownerAddress: OWNER,
        gatewayUrl: "https://gateway.test",
        fetch: w.gateway.fetch,
      });
      await applyConnection({ ...restarted.deps, registry }, CONNECTION_ID);
      const afterRestart = (
        await restarted.db.query<{
          stream: string;
          record_key: string;
          body: string;
        }>(
          "SELECT stream, record_key, body FROM records ORDER BY stream, record_key",
        )
      ).map((row) => `${row.stream}/${row.record_key}=${row.body}`);
      const [cursor] = await restarted.db.query<{ position: number }>(
        "SELECT position FROM log_state WHERE connection_id = ?",
        [CONNECTION_ID],
      );
      expect({ landed, afterRestart, position: cursor?.position ?? 0 }).toEqual(
        {
          landed: expected,
          afterRestart: expected,
          position,
        },
      );
      if (change === "restore") expect(w.gateway.rowsOf(LOG)).toBe(2);
    } finally {
      resume.resolve();
      await cleanup;
    }
  },
);

it("repairs the empty position-3 cursor even though the current lifetime has reached position 4", async () => {
  const { w, phone, stream } = await fixture();
  w.gateway.versions.get(LOG)!.pop();
  await w.tombstone(CONTROL);
  await phone.sync.apply();
  const peer = await w.device("reconnect");
  await peer.run("reconnect", [{ stream, id: "first" }], { connect: true });
  await peer.cycle();
  await peer.run("next", [{ stream, id: "second" }], { full: false });
  await peer.cycle();
  expect(await peer.position()).toBe(4);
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
  expect(await phone.position()).toBe(4);
});

it.each([
  { copy: false, overlap: "different-head" },
  { copy: true, overlap: "different-head" },
  { copy: true, overlap: "restore" },
  { copy: false, overlap: "same-head" },
  { copy: true, overlap: "same-head" },
  { copy: false, overlap: "none" },
  { copy: true, overlap: "none" },
  { copy: true, overlap: "injected" },
])(
  "handles a long-poll delta with copied=$copy and overlap=$overlap",
  async ({ copy, overlap }) => {
    const { w, phone, source, stream } = await fixture();
    await phone.cycle();
    const answer = Promise.withResolvers<Response>();
    const gateway = createGatewayStreamSyncRegistry({
      ownerAddress: OWNER,
      gatewayUrl: "https://gateway.test",
      fetch: (input, init) =>
        String(input).includes("/v1/data/changes")
          ? answer.promise
          : w.gateway.fetch(input, init),
    });
    const registry =
      overlap === "injected"
        ? withRegistryObservations({
            ...gateway,
            observedHead: undefined,
            async waitForChange(
              ...args: Parameters<NonNullable<typeof gateway.waitForChange>>
            ) {
              const answer = await gateway.waitForChange!(...args);
              const delta = answer.delta;
              return delta && !delta.reset
                ? {
                    ...answer,
                    delta: {
                      ...delta,
                      rows: delta.rows.map(({ scope, read }) => ({
                        scope,
                        read: { ...read },
                      })),
                    },
                  }
                : answer;
            },
          })
        : gateway;
    const c3 = changeCursorFromWire("epoch-position-3");
    const c4 = changeCursorFromWire("epoch-position-4");
    const wait = registry.waitForChange!(c3, 60_000, undefined, c3);
    if (overlap === "different-head")
      await applyConnection({ ...phone.deps, registry }, CONNECTION_ID);
    await source.run("healthy", [{ stream, id: "healthy" }], { full: false });
    await source.cycle();
    if (overlap === "same-head") await registry.read(LOG);
    const head = w.gateway.versions.get(LOG)!.at(-1)!;
    const ambiguous = overlap === "different-head" || overlap === "restore";
    if (overlap === "restore") {
      // The held response already sampled position 4. A later point read of
      // position 3 after a restore carries no snapshot cursor to reveal that.
      w.gateway.versions.get(LOG)!.pop();
      await applyConnection({ ...phone.deps, registry }, CONNECTION_ID);
    }
    answer.resolve(
      Response.json({
        cursor: c4,
        changed: true,
        delta: {
          since: c3,
          cursor: c4,
          reset: false,
          rows: [{ scope: LOG, expectedVersion: 4, ...head }],
          gone: [],
          serversChanged: false,
        },
      }),
    );
    const delta = (await wait).delta!;
    if (delta.reset) throw new Error("Expected log delta");
    const before = w.gateway.calls.length;
    const result = await applyRegistryDelta(
      { ...phone.deps, registry },
      copy
        ? {
            ...delta,
            rows: delta.rows.map((row) => ({ ...row, read: { ...row.read } })),
          }
        : delta,
    );
    expect({
      outcome: result.outcome,
      reads: w.gateway.calls.length - before,
    }).toEqual({
      // The gateway point-read wire has no snapshot cursor. A response to
      // an overlapping request can describe a head before or after the delta.
      outcome: ambiguous ? "cycle" : "applied",
      reads: 0,
    });
    if (ambiguous) {
      await phone.cycle();
      expect(await phone.position()).toBe(overlap === "restore" ? 3 : 4);
      if (overlap === "restore")
        expect(await phone.records()).not.toContainEqual(
          expect.stringContaining("healthy"),
        );
      else expect(await phone.records()).toEqual(await source.records());
      expect(w.gateway.calls.slice(before).map((call) => call.kind)).toEqual([
        "list",
      ]);
    }
  },
);

it.each(["restore", "crash"] as const)(
  "a declaration marker at 3 cannot strand a reopened phone after %s",
  async (order) => {
    const { w, prefix } = await fixture();
    const fresh = await w.device("first-read", { dbFile: tempDbFile() });
    await bootstrapConnections(
      fresh.deps,
      await fresh.deps.registry.listOwnerRows(),
    );
    const write = fresh.db.batch.bind(fresh.db);
    let intercepted = false;
    fresh.db.batch = async (statements) => {
      const marker = statements.some(({ sql }) =>
        sql.includes("FROM (SELECT 1) LEFT JOIN log_declaration_boundaries"),
      );
      if (!intercepted && marker) {
        intercepted = true;
        if (order === "restore") {
          w.gateway.versions.get(LOG)!.pop();
          await fresh.deps.registry.read(LOG);
        }
        const committed = await write(statements);
        if (order === "crash")
          throw new Error("process exited after marker commit");
        return committed;
      }
      return write(statements);
    };
    const applying = applyConnection(fresh.deps, CONNECTION_ID);
    if (order === "crash") {
      await expect(applying).rejects.toThrow(
        "process exited after marker commit",
      );
      w.gateway.versions.get(LOG)!.pop();
    } else {
      await applying.catch(() => {});
    }
    expect(intercepted).toBe(true);
    const reopened = await fresh.restart();
    await applyConnection(reopened.deps, CONNECTION_ID);
    const rows = await reopened.db.query<{ body: string }>(
      "SELECT body FROM records ORDER BY record_key",
    );
    expect(rows.map(({ body }) => body)).toEqual(
      prefix.map((r) => r.split("=")[1]),
    );
  },
);

it.each([
  { recovery: "recommit", crash: false },
  { recovery: "rebase", crash: false },
  { recovery: "rebase", crash: true },
] as const)(
  "a submitted but overtaken row batch cannot $recovery its obsolete data after restart (lost reply $crash)",
  async ({ recovery, crash }) => {
    const { w, stream, prefix } = await fixture();
    if (recovery === "rebase") {
      w.gateway.versions.get(LOG)!.pop();
      const source = await w.device("deletes-from-prefix");
      await source.cycle();
      await source.run(
        "obsolete-delete",
        [{ stream, id: "kept", remove: true }],
        {
          full: false,
          observedAt: 1400,
        },
      );
      await source.cycle();
    }

    // The receiving phone starts at the shared prefix.
    let armed = false;
    let intercepted = false;
    const submitted = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const receiving = await w.device("receiving", {
      dbFile: tempDbFile(),
      async batch(statements, commit) {
        if (
          armed &&
          !intercepted &&
          statements.some(({ sql }) =>
            sql.startsWith("INSERT OR REPLACE INTO log_state"),
          )
        ) {
          intercepted = true;
          submitted.resolve();
          await resume.promise;
          const committed = await commit(statements);
          if (crash) throw new Error("process exited after rows committed");
          return committed;
        }
        return commit(statements);
      },
    });
    const head = w.gateway.versions.get(LOG)!.pop()!;
    await receiving.cycle();
    expect(await receiving.position()).toBe(2);
    w.gateway.versions.get(LOG)!.push(head);
    armed = true;

    const applying = applyConnection(receiving.deps, CONNECTION_ID);
    const drained = Promise.allSettled([applying]);
    let expected = prefix;
    try {
      await Promise.race([
        submitted.promise,
        applying.then(() => {
          throw new Error("No rows-and-cursor batch was submitted");
        }),
      ]);
      w.gateway.versions.get(LOG)!.pop();
      if (recovery === "rebase") {
        const peer = await w.device("writes-replacement");
        await peer.cycle();
        await peer.run("replacement", [{ stream, id: "kept", v: 2 }], {
          full: false,
          observedAt: 1200,
        });
        await peer.cycle();
        await peer.run("append", [{ stream, id: "append" }], {
          full: false,
          observedAt: 1300,
        });
        await peer.cycle();
        expected = await peer.records();
        expect(await peer.position()).toBe(4);
      }
      await receiving.deps.registry.read(LOG);
    } finally {
      resume.resolve();
      await drained;
    }

    if (crash)
      await expect(applying).rejects.toThrow(
        "process exited after rows committed",
      );
    const reopened = await receiving.restart();
    await reopened.sync.cycle();
    const reader = await w.device("after-recovery");
    await reader.cycle();
    expect({
      position: await reader.position(),
      records: await reader.records(),
    }).toEqual({
      position: recovery === "rebase" ? 4 : 2,
      records: expected,
    });
  },
);

it("restores a suffix the receiver confirmed before a later restore", async () => {
  const { w, phone, source } = await fixture();
  await phone.cycle();
  expect(await phone.position()).toBe(3);
  const reopened = await phone.restart();
  w.gateway.versions.get(LOG)!.pop();
  await reopened.sync.cycle();
  const fresh = await w.device("verifies-restore");
  await fresh.cycle();
  expect(await fresh.position()).toBe(3);
  expect(await fresh.records()).toEqual(await source.records());
});

it("replays the restored head after an unconfirmed first-load table swap", async () => {
  const { w, prefix } = await fixture();
  let swapped = false;
  let armed = false;
  const receiver = await w.device("first-load-swap", {
    async batch(statements, commit) {
      if (
        armed &&
        !swapped &&
        statements.some(({ sql }) => sql === "DROP TABLE records")
      ) {
        swapped = true;
        w.gateway.versions.get(LOG)!.pop();
        await receiver.deps.registry.read(LOG);
      }
      return commit(statements);
    },
  });
  const deps = {
    ...receiver.deps,
    bootstrapFirstLoad: true,
    progressiveFirstLoad: true,
  };
  await bootstrapConnections(deps, await deps.registry.listOwnerRows());
  armed = true;
  await applyConnection(deps, CONNECTION_ID);
  expect(swapped).toBe(true);
  expect(await receiver.position()).toBe(2);
  expect(await receiver.records()).toEqual(prefix);
});

it.each(["log alone", "both absent"])(
  "does not accept a delayed absent log reply for %s after the first head arrives",
  async (path) => {
    const w = await world({ streams: 1 });
    const source = await w.device("first-publisher");
    const receiver = await w.device("first-reader");
    await source.run("first", [{ stream: sName(0), id: "seed" }]);
    await source.cycle();
    const controlRead = await receiver.deps.registry.read(CONTROL);
    if (path === "both absent")
      await receiver.db.batch([
        {
          sql: "INSERT INTO connections(connection_id,connector,ns) VALUES (?,?,'')",
          params: [CONNECTION_ID, CONNECTOR],
        },
      ]);
    else
      await bootstrapConnections(
        receiver.deps,
        await receiver.deps.registry.listOwnerRows(),
      );
    const logRows = w.gateway.versions.get(LOG)!;
    w.gateway.versions.delete(LOG);
    const controlRows = w.gateway.versions.get(CONTROL)!;
    if (path === "both absent") w.gateway.versions.delete(CONTROL);

    const sampled = Promise.withResolvers<void>();
    const respond = Promise.withResolvers<void>();
    let held = false;
    const base = receiver.deps.registry;
    const registry = withRegistryObservations({
      ...base,
      observedHead: undefined,
      async read(scope, signal) {
        const row = await base.read(scope, signal);
        if (scope === LOG && !held) {
          held = true;
          expect(row.found).toBe(false);
          sampled.resolve();
          await respond.promise;
        }
        return row;
      },
    });
    const deps = { ...receiver.deps, registry };
    const keyCheck = await deriveKeyCheck((msg) =>
      deps.keys.namespaceHmac(msg),
    );
    const hashes = await controlHashes(
      async (msg) => keccak_256(msg),
      keyCheck,
    );
    const applying =
      path === "both absent"
        ? applyConnection(deps, CONNECTION_ID)
        : deps.queue.run(CONNECTION_ID, "end", () =>
            applyLog(deps, CONNECTION_ID, {
              connector: CONNECTOR,
              ns: "",
              generation: 1,
              keyCheck,
              hashes,
              controlRead,
            }),
          );
    const drained = Promise.allSettled([applying]);
    try {
      await Promise.race([
        sampled.promise,
        applying.then(() => {
          throw new Error("No absent point read");
        }),
      ]);
      w.gateway.versions.set(LOG, logRows);
      if (path === "both absent") w.gateway.versions.set(CONTROL, controlRows);
      await registry.read(LOG);
      respond.resolve();
      if (path === "both absent") {
        await expect(applying).resolves.toEqual({ kind: "applied" });
        expect(await receiver.records()).toEqual(await source.records());
      } else {
        await expect(applying).rejects.toThrow(
          "Registry log or control changed",
        );
      }
    } finally {
      respond.resolve();
      await drained;
    }
  },
);

it("refuses a copied active control when a tombstone was observed before log selection", async () => {
  const { w, phone } = await fixture();
  const old = { ...(await phone.deps.registry.read(CONTROL)) };
  await w.tombstone(CONTROL);
  await phone.deps.registry.read(CONTROL);
  const keyCheck = await deriveKeyCheck((msg) =>
    phone.deps.keys.namespaceHmac(msg),
  );
  const hashes = await controlHashes(async (msg) => keccak_256(msg), keyCheck);
  await expect(
    phone.deps.queue.run(CONNECTION_ID, "end", () =>
      applyLog(phone.deps, CONNECTION_ID, {
        connector: CONNECTOR,
        ns: "",
        generation: 1,
        keyCheck,
        hashes,
        controlRead: old,
      }),
    ),
  ).rejects.toThrow("Registry log or control changed");
  expect(await phone.position()).toBe(1);
});

it("keeps the undo triggers live for a rejected update after a first-load table swap", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source-for-swap");
  let swapped = false;
  let rejectNext = false;
  const receiver = await w.device("receives-swap", {
    async batch(statements, commit) {
      const result = await commit(statements);
      if (
        statements.some(
          ({ sql }) =>
            sql === "ALTER TABLE bootstrap_records RENAME TO records",
        )
      )
        swapped = true;
      if (
        rejectNext &&
        statements.some(({ sql }) =>
          sql.startsWith("INSERT INTO log_apply_journal"),
        )
      ) {
        rejectNext = false;
        w.gateway.versions.get(LOG)!.pop();
        await receiver.deps.registry.read(LOG);
      }
      return result;
    },
  });
  await source.run("seed", [{ stream: sName(0), id: "key", v: 1 }]);
  await source.cycle();
  // Missing one old position takes the full first-load path and its swap.
  await source.run("other", [{ stream: sName(0), id: "other" }], {
    full: false,
  });
  await source.cycle();
  const deps = {
    ...receiver.deps,
    bootstrapFirstLoad: true,
    progressiveFirstLoad: true,
  };
  await bootstrapConnections(deps, await deps.registry.listOwnerRows());
  await applyConnection(deps, CONNECTION_ID);
  expect(swapped).toBe(true);
  const prior = await receiver.records();
  await source.run("update", [{ stream: sName(0), id: "key", v: 2 }], {
    full: false,
  });
  await source.cycle();
  rejectNext = true;
  await applyConnection(deps, CONNECTION_ID);
  expect(rejectNext).toBe(false);
  expect(await receiver.position()).toBe(2);
  expect(await receiver.records()).toEqual(prior);
});

it.each(["active", "deleted"] as const)(
  "retries a delayed %s control sample before changing the connection",
  async (heldState) => {
    const { w, phone, source } = await fixture();
    if (heldState === "deleted") await w.tombstone(CONTROL);
    const sampled = Promise.withResolvers<void>();
    const respond = Promise.withResolvers<void>();
    const base = phone.deps.registry;
    let held = false;
    const registry = withRegistryObservations({
      ...base,
      observedHead: undefined,
      async read(scope, signal) {
        const row = await base.read(scope, signal);
        if (scope === CONTROL && !held) {
          held = true;
          sampled.resolve();
          await respond.promise;
        }
        return row;
      },
    });
    const applying = applyConnection(
      { ...phone.deps, registry },
      CONNECTION_ID,
    );
    const drained = Promise.allSettled([applying]);
    try {
      await Promise.race([
        sampled.promise,
        applying.then(() => {
          throw new Error("No control read was held");
        }),
      ]);
      if (heldState === "active") await w.tombstone(CONTROL);
      else w.gateway.versions.get(CONTROL)!.pop();
      await registry.read(CONTROL);
      respond.resolve();

      await expect(applying).resolves.toEqual({ kind: "applied" });
      if (heldState === "active") {
        expect(await phone.position()).toBe(0);
        expect(await phone.records()).toEqual([]);
      } else {
        expect(await phone.position()).toBe(3);
        expect(await phone.records()).toEqual(await source.records());
      }
    } finally {
      respond.resolve();
      await drained;
    }
  },
);

it("rejects a point read that began before the connection changed generation", async () => {
  const { phone } = await fixture();
  const base = phone.deps.registry;
  const sampled = Promise.withResolvers<void>();
  const respond = Promise.withResolvers<void>();
  const registry = {
    ...base,
    async read(scope: string, signal?: AbortSignal) {
      const row = await base.read(scope, signal);
      sampled.resolve();
      await respond.promise;
      return row;
    },
  };
  const deps = { ...phone.deps, registry };
  observeLogGeneration(deps, CONNECTION_ID, 1);
  const reading = readCurrentLog(deps, CONNECTION_ID, LOG);
  const checked = expect(reading).rejects.toThrow(
    "Registry log or control changed",
  );
  try {
    await sampled.promise;
    observeLogGeneration(deps, CONNECTION_ID, 2);
    respond.resolve();
    await checked;
  } finally {
    respond.resolve();
    await Promise.allSettled([reading]);
  }
});

it("rechecks an absent log when its first head arrives before control finishes", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("first-publisher");
  const phone = await w.device("waiting-for-control");
  await source.run("first", [{ stream: sName(0), id: "seed" }]);
  await source.cycle();
  await phone.db.batch([
    {
      sql: "INSERT INTO connections(connection_id,connector,ns) VALUES (?,?,'')",
      params: [CONNECTION_ID, CONNECTOR],
    },
  ]);
  const logRows = w.gateway.versions.get(LOG)!;
  const controlRows = w.gateway.versions.get(CONTROL)!;
  w.gateway.versions.delete(LOG);
  w.gateway.versions.delete(CONTROL);

  const logSelected = Promise.withResolvers<void>();
  const controlSampled = Promise.withResolvers<void>();
  const respond = Promise.withResolvers<void>();
  const base = phone.deps.registry;
  const registry = withRegistryObservations({
    ...base,
    observedHead: undefined,
    async read(scope, signal) {
      const row = await base.read(scope, signal);
      if (scope === CONTROL && !row.found) {
        controlSampled.resolve();
        await respond.promise;
      }
      return row;
    },
  });
  const query = phone.db.query.bind(phone.db);
  phone.db.query = (async (...args: Parameters<SqlDriver["query"]>) => {
    if (args[0].includes("FROM log_state")) logSelected.resolve();
    return query(...args);
  }) as SqlDriver["query"];
  const applying = applyConnection({ ...phone.deps, registry }, CONNECTION_ID);
  const drained = Promise.allSettled([applying]);
  try {
    await Promise.race([
      Promise.all([controlSampled.promise, logSelected.promise]),
      applying.then(() => {
        throw new Error(
          "The absent log was not selected while control was pending",
        );
      }),
    ]);
    w.gateway.versions.set(LOG, logRows);
    w.gateway.versions.set(CONTROL, controlRows);
    await registry.read(LOG);
    respond.resolve();
    await expect(applying).resolves.toEqual({ kind: "applied" });
    expect(await phone.records()).toEqual(await source.records());
  } finally {
    respond.resolve();
    await drained;
  }
});
