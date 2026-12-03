import { afterEach, expect, it, vi } from "vitest";
import { applyConnection } from "../../../core/src/localdb/apply.js";
import { bootstrapConnections } from "../../../core/src/localdb/bootstrap.js";
import { applyRegistryDelta } from "../../../core/src/localdb/delta-apply.js";
import { createGatewayStreamSyncRegistry } from "../../../core/src/stream-sync/registry.js";
import { changeCursorFromWire } from "../../../core/src/stream-sync/ports.js";
import {
  CONNECTION_ID,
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
])(
  "handles a long-poll delta with copied=$copy and overlap=$overlap",
  async ({ copy, overlap }) => {
    const { w, phone, source, stream } = await fixture();
    await phone.cycle();
    const answer = Promise.withResolvers<Response>();
    const registry = createGatewayStreamSyncRegistry({
      ownerAddress: OWNER,
      gatewayUrl: "https://gateway.test",
      fetch: (input, init) =>
        String(input).includes("/v1/data/changes")
          ? answer.promise
          : w.gateway.fetch(input, init),
    });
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
