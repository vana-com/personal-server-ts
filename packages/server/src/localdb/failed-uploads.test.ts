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
const ANSWER = { status: "started", message: "Sync triggered" };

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
  expect(await trigger(device)).toEqual(ANSWER);
});
