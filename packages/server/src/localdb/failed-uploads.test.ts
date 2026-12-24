import { afterEach, expect, it, vi } from "vitest";
import { pino } from "pino";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { failedUploads } from "../../../core/src/localdb/failed-uploads.js";
import {
  AmbiguousRegistryReplyError,
  RegistryRefusedError,
} from "../../../core/src/stream-sync/ports.js";
import { StorageDeferredError } from "../../../core/src/stream-sync/storage-retry.js";
import { syncRoutes, type SyncRouteDeps } from "../routes/sync.js";
import { closeWorldDrivers, world } from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const PRIVATE = "0xprivate-path/and-value";
const HEALTHY = "healthy";
const BROKEN = "broken";
const ANSWER = {
  status: "started",
  message: "Sync triggered",
  pendingSources: [] as string[],
};

type Device = Awaited<ReturnType<Awaited<ReturnType<typeof world>>["device"]>>;

const save = (device: Device, connector: string, runId: string, v = 1) =>
  device.run(runId, [{ stream: "s0", id: "row", v }], {
    connector,
    connect: true,
  });

/** What the owner's client gets from `POST /v1/sync/trigger`. */
async function trigger(device: Device) {
  const app = syncRoutes({
    serverOrigin: "http://localhost",
    serverOwner: `0x${"1".repeat(40)}`,
    accessToken: "test-owner",
    gateway: {} as GatewayClient,
    logger: pino({ level: "silent" }),
    syncManager: null,
    localSync: device.sync as unknown as SyncRouteDeps["localSync"],
  });
  const response = await app.request("/trigger", {
    method: "POST",
    headers: { authorization: "Bearer test-owner" },
  });
  expect(response.status).toBe(202);
  const text = await response.text();
  expect(text).not.toContain("private");
  return JSON.parse(text) as unknown;
}

it.each<[string, () => Error, string]>([
  [
    "storage that gave no answer",
    () => new StorageDeferredError(1, new Error(PRIVATE)),
    "unavailable",
  ],
  [
    "a lost reply",
    () => new AmbiguousRegistryReplyError(PRIVATE),
    "unavailable",
  ],
  ["a refusal", () => new RegistryRefusedError(PRIVATE, 403), "refused"],
  ["any other error", () => new Error(PRIVATE), "failed"],
])(
  "a trigger names the source stopped by %s, and only until it uploads",
  async (_name, error, reason) => {
    let broken = true;
    const device = await (
      await world({ streams: 1 })
    ).device("desktop", {
      beforePut: async (key) => {
        if (broken && key.includes(BROKEN)) throw error();
      },
    });
    await save(device, HEALTHY, "one");
    await save(device, BROKEN, "two");
    expect(await trigger(device)).toEqual({
      ...ANSWER,
      failedSources: [{ connector: BROKEN, reason }],
      pendingSources: [BROKEN],
    });
    broken = false;
    expect(await trigger(device)).toEqual(ANSWER);
  },
);

/** A pass that threw, for a connection that holds data to upload or not. */
const threw = (connector: string) => ({
  connections: [
    {
      connectionId: `pdpp.${connector}~`,
      published: [],
      error: PRIVATE,
    },
  ],
});

it("a source whose pass failed after its upload is not named", async () => {
  const device = await (await world({ streams: 1 })).device("desktop");
  await save(device, BROKEN, "one");
  expect(await failedUploads(device.deps, threw(BROKEN))).toHaveLength(1);
  await device.cycle();
  expect(await failedUploads(device.deps, threw(BROKEN))).toEqual([]);
});

it("a source that is being deleted is not named", async () => {
  const device = await (await world({ streams: 1 })).device("desktop");
  await save(device, BROKEN, "one");
  await device.db.batch([
    {
      sql: "INSERT INTO delete_intents (connector, delete_id, intent) VALUES (?, 'd', '{}')",
      params: [BROKEN],
    },
  ]);
  expect(await failedUploads(device.deps, threw(BROKEN))).toEqual([]);
});

it("with cloud sync off a trigger names nothing", async () => {
  const device = await (
    await world({ streams: 1 })
  ).device("desktop", { localOnly: true });
  await save(device, HEALTHY, "one");
  expect(await trigger(device)).toEqual(ANSWER);
  expect(device.puts).toEqual([]);
});

it("a cycle that cannot tell which sources failed still ends and reports", async () => {
  const device = await (
    await world({ streams: 1 })
  ).device("desktop", {
    beforePut: async (key) => {
      if (key.includes(BROKEN)) throw new Error(PRIVATE);
    },
  });
  await save(device, HEALTHY, "one");
  await save(device, BROKEN, "two");
  const warn = vi.spyOn(device.deps.logger, "warn");
  const query = device.db.query.bind(device.db);
  vi.spyOn(device.db, "query").mockImplementation((sql, params) =>
    sql.startsWith("SELECT connector FROM connections WHERE connection_id=?")
      ? Promise.reject(new Error("the read failed"))
      : query(sql, params),
  );
  const report = await device.sync.cycle();
  expect(report).not.toHaveProperty("failedUploads");
  expect(report?.connections.map(({ error }) => error !== null).sort()).toEqual(
    [false, true],
  );
  expect(warn).toHaveBeenCalledWith(
    { error: new Error("the read failed") },
    "stream sync: could not tell which sources did not upload",
  );
  // The source still counts as holding data, although no failure names it.
  expect(await trigger(device)).toEqual({
    ...ANSWER,
    pendingSources: [BROKEN],
  });
});

it("a first import held back as deferred is not named as failed and still counts as pending", async () => {
  const device = await (await world({ streams: 1 })).device("desktop");
  await save(device, HEALTHY, "one");
  await device.run(
    "two",
    [
      { stream: "s0", id: "row" },
      { stream: "s0", id: 7, remove: true },
    ],
    { connector: BROKEN, connect: true, full: false },
  );
  // The log cannot say this delete, so nothing of the stream is published.
  await device.db.query(
    "UPDATE record_changes SET pk_values = NULL WHERE op = 'remove'",
  );
  const report = await device.cycle();
  expect(
    report.connections
      .flatMap(({ published }) => published)
      .map(({ outcome }) => outcome),
  ).toContain("deferred");
  expect(report.failedUploads).toBeUndefined();
  expect(await trigger(device)).toEqual({
    ...ANSWER,
    pendingSources: [BROKEN],
  });
});

it("an upload in rounds counts as pending until its last round", async () => {
  const seen: (readonly string[])[] = [];
  const device = await (
    await world({ streams: 1, partTargetBytes: 1024 })
  ).device("desktop", {
    beforePut: async (key) => {
      if (key.includes(HEALTHY)) seen.push(await device.sync.pendingSources());
    },
  });
  await device.run(
    "one",
    Array.from({ length: 40 }, (_, id) => ({ stream: "s0", id, pad: 200 })),
    { connector: HEALTHY, connect: true },
  );
  expect(await trigger(device)).toEqual(ANSWER);
  expect(seen.length).toBeGreaterThan(2);
  expect(seen.every((sources) => sources.includes(HEALTHY))).toBe(true);
});

it("an answer that cannot say what is left leaves it out", async () => {
  const device = await (await world({ streams: 1 })).device("desktop");
  await save(device, HEALTHY, "one");
  vi.spyOn(device.sync, "pendingSources").mockRejectedValue(new Error(PRIVATE));
  const { pendingSources: _none, ...answer } = ANSWER;
  expect(await trigger(device)).toEqual(answer);
});

it.each([true, false])(
  "a source whose import stored nothing has nothing pending (cloud sync off: %s)",
  async (localOnly) => {
    const device = await (
      await world({ streams: 1 })
    ).device("desktop", { localOnly });
    await device.run("one", [], {
      connector: HEALTHY,
      connect: true,
      covered: [],
      full: false,
    });
    expect(await trigger(device)).toEqual(ANSWER);
  },
);

it("with cloud sync off a source is pending until its rows are readable here", async () => {
  const device = await (
    await world({ streams: 1 })
  ).device("desktop", { localOnly: true });
  await save(device, HEALTHY, "one");
  await device.db.batch([{ sql: "DELETE FROM local_heads", params: [] }]);
  expect(await device.sync.pendingSources()).toEqual([HEALTHY]);
  expect(await trigger(device)).toEqual(ANSWER);
});
