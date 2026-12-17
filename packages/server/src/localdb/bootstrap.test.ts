import { testStampClock } from "../../../core/src/test-utils/stamp-clock.js";
import { createMemoryStreamSyncBlobs } from "../../../core/src/stream-sync/memory-registry.js";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  controlHashes,
  controlScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { syncBeforeBegin } from "../../../core/src/localdb/sync-before-begin.js";
import { bootstrapConnections } from "../../../core/src/localdb/bootstrap.js";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import { purgeConnection } from "../../../core/src/localdb/purge.js";
import { connectionQueue } from "../../../core/src/localdb/queue.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { streamSyncHashes } from "../../../core/src/stream-sync/crypto.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import {
  RegistryUnavailableBeforeWriteError,
  RegistryUnavailableError,
  type StreamSyncRegistry,
} from "../../../core/src/stream-sync/ports.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

vi.mock("../../../core/src/localdb/device-apply.js", () => ({
  applyConnection: vi.fn(),
}));
vi.mock("../../../core/src/localdb/purge.js", () => ({
  purgeConnection: vi.fn(),
}));

const connector = "sample";
const scope = controlScope(connector, "");
const identity = { owner: "0xabc", network: "test", deviceId: "device-b" };
const dirs: string[] = [];
const databases: SqlDriver[] = [];

async function fresh() {
  const dir = mkdtempSync(join(process.cwd(), ".bootstrap-test-"));
  dirs.push(dir);
  const db = openBetterSqlite3(join(dir, "local.sqlite"));
  databases.push(db);
  return openLocalDb(db, identity);
}

function deps(db: SqlDriver, registry: StreamSyncRegistry): LocalSyncDeps {
  const unused = async (): Promise<never> => {
    throw new Error("unexpected port");
  };
  return {
    db,
    registry,
    queue: connectionQueue(),
    ownerAddress: "0xabc",
    blobs: {
      governor: createMemoryStreamSyncBlobs().governor,
      get: unused,
      put: unused,
    },
    keys: {
      namespaceHmac: async () => new Uint8Array(32).fill(7),
      encrypt: unused,
      encryptPart: unused,
      decrypt: unused,
    },
    signer: { signAddData: unused },
    logger: { info() {}, warn() {} },
    stampClock: testStampClock(() => 1000),
    now: () => 1000,
    newOp: () => "bootstrap-op",
  };
}

function registryWith(read: ControlRead): StreamSyncRegistry {
  return {
    read: vi.fn(async () => read),
    listControlRows: vi.fn(async () => [{ scope, read }]),
    listStreamRows: vi.fn(async () => []),
    post: vi.fn(async () => ({ kind: "committed" as const })),
  };
}

beforeEach(() => {
  vi.mocked(applyConnection).mockReset();
  vi.mocked(purgeConnection).mockReset();
  // The sibling interfaces are intentionally unbuilt. Exercise their queue
  // contracts while leaving their own implementation to their slices.
  vi.mocked(applyConnection).mockImplementation((d, id) =>
    d.queue.run(id, "apply", async () => []),
  );
  vi.mocked(purgeConnection).mockImplementation(
    (d, id, deleted, _evidence, install = []) =>
      d.queue.run(id, "purge", async () => {
        await d.db.batch([
          { sql: "UPDATE write_ctx SET origin = 'purge' WHERE id = 1" },
          ...install,
          { sql: "DELETE FROM records WHERE connection_id = ?", params: [id] },
          {
            sql: "DELETE FROM run_rows WHERE run_id IN (SELECT run_id FROM runs WHERE connection_id = ?)",
            params: [id],
          },
          {
            sql: "DELETE FROM blob_refs WHERE connection_id = ?",
            params: [id],
          },
          {
            sql: "UPDATE connections SET control_state = 'deleted', checkpoint = NULL WHERE connection_id = ?",
            params: [id],
          },
          {
            sql: "UPDATE stream_state SET last_delete_version = ? WHERE connection_id = ?",
            params: [deleted.controlVersion, id],
          },
          { sql: "UPDATE write_ctx SET origin = 'local' WHERE id = 1" },
        ]);
      }),
  );
});

afterEach(async () => {
  for (const db of databases.splice(0)) await db.close();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
});

describe("local database bootstrap", () => {
  it("a fresh database sees a remote connection delete at its next bootstrap and keeps no rows", async () => {
    const control = await controlHashes(
      streamSyncHashes.keccak256,
      "0707070707070707",
    );
    const deleted: ControlRead = {
      found: true,
      version: 4,
      deleted: false,
      dataHash: control.tombstoneData,
      metadataHash: control.tombstoneMetadata,
    };
    const registry = registryWith(deleted);
    const db = await fresh();
    // Rows collected locally before the fresh device could reach the registry.
    await db.batch([
      {
        sql: "INSERT INTO connections (connection_id, connector, ns) VALUES (?, ?, '')",
        params: [scope, connector],
      },
      {
        sql: "INSERT INTO records (connection_id, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256) VALUES (?, 'items', 'pk', 'key', 1, 'run', '{}', 'digest')",
        params: [scope],
      },
      {
        sql: "INSERT INTO runs (run_id, connection_id, o, artifact_version, collection_mode, state) VALUES ('run', ?, 1, 'v1', 'full_refresh', 'collecting')",
        params: [scope],
      },
      {
        sql: "INSERT INTO run_rows(run_id,stream,pk_hash,record_key,body,body_sha256) VALUES ('run', 'items', 'pk', 'key', '{}', 'digest')",
      },
    ]);
    const d = deps(db, registry);
    const rows = await bootstrapConnections(d);
    expect(rows).toEqual([
      {
        connectionId: scope,
        connector,
        ns: "",
        generation: 1,
        controlState: "deleted",
        controlVersion: 4,
      },
    ]);
    expect(await db.query("SELECT count(*) AS n FROM records")).toEqual([
      { n: 0 },
    ]);
    expect(await db.query("SELECT count(*) AS n FROM run_rows")).toEqual([
      { n: 0 },
    ]);
    expect(purgeConnection).toHaveBeenCalledTimes(1);
    expect(purgeConnection).toHaveBeenCalledWith(
      expect.objectContaining({ db }),
      scope,
      { controlVersion: 4 },
      expect.anything(),
      expect.any(Array),
    );
    expect(applyConnection).not.toHaveBeenCalled();

    // A device with no local rows still discovers the tombstone and its id.
    const empty = await fresh();
    expect(await bootstrapConnections(deps(empty, registry))).toEqual(rows);
    expect(await empty.query("SELECT count(*) AS n FROM records")).toEqual([
      { n: 0 },
    ]);
    await bootstrapConnections(d);
    expect(purgeConnection).toHaveBeenCalledTimes(1);
    expect(registry.listControlRows).toHaveBeenCalledTimes(3);
  });

  it("purges a remote delete for a device that joined and collected nothing, so a later lifetime is not read as joined", async () => {
    const control = await controlHashes(
      streamSyncHashes.keccak256,
      "0707070707070707",
    );
    const registry = registryWith({
      found: true,
      version: 4,
      deleted: false,
      dataHash: control.tombstoneData,
      metadataHash: control.tombstoneMetadata,
    });
    const db = await fresh();
    // Joined, then stopped before the first batch: only the participation row.
    await db.batch([
      {
        sql: "INSERT INTO connections (connection_id, connector, ns) VALUES (?, ?, '')",
        params: [scope, connector],
      },
      {
        sql: "INSERT INTO connection_participation(connection_id, joined_at) VALUES (?, 1)",
        params: [scope],
      },
    ]);
    await bootstrapConnections(deps(db, registry));
    expect(purgeConnection).toHaveBeenCalledTimes(1);
    expect(purgeConnection).toHaveBeenCalledWith(
      expect.objectContaining({ db }),
      scope,
      { controlVersion: 4 },
      expect.anything(),
      expect.any(Array),
    );
  });

  it("tries every connection and records a failed purge against its own connection", async () => {
    const control = await controlHashes(
      streamSyncHashes.keccak256,
      "0707070707070707",
    );
    const doomed = controlScope("doomed", "");
    const healthy = controlScope("healthy", "");
    const listed = [
      {
        scope: doomed,
        read: {
          found: true,
          version: 4,
          deleted: false,
          dataHash: control.tombstoneData,
          metadataHash: control.tombstoneMetadata,
        } as ControlRead,
      },
      {
        scope: healthy,
        read: {
          found: true,
          version: 2,
          deleted: false,
          dataHash: control.activeData,
          metadataHash: control.activeMetadata,
        } as ControlRead,
      },
    ];
    const db = await fresh();
    await db.batch([
      {
        sql: "INSERT INTO connections (connection_id, connector, ns) VALUES (?, 'doomed', '')",
        params: [doomed],
      },
      {
        sql: "INSERT INTO connection_participation(connection_id, joined_at) VALUES (?, 1)",
        params: [doomed],
      },
    ]);
    vi.mocked(purgeConnection).mockRejectedValue(new Error("purge failed"));
    const d = deps(db, registryWith(listed[1]!.read));

    const failures = new Map<string, unknown>();
    const known = await bootstrapConnections(d, listed, failures);
    expect(known.map((row) => row.connectionId).sort()).toEqual(
      [doomed, healthy].sort(),
    );
    expect([...failures.keys()]).toEqual([doomed]);
    expect(failures.get(doomed)).toEqual(new Error("purge failed"));

    // Without a collector the first failure is thrown, after every connection
    // was tried.
    await expect(bootstrapConnections(d, listed)).rejects.toThrow(
      "purge failed",
    );
    expect(
      (await db.query("SELECT connection_id FROM connections")).length,
    ).toBe(2);
  });

  it("ends participation only when an accepted control installs a new generation", async () => {
    const control = await controlHashes(
      streamSyncHashes.keccak256,
      "0707070707070707",
    );
    const active = (version: number): ControlRead => ({
      found: true,
      version,
      deleted: false,
      dataHash: control.activeData,
      metadataHash: control.activeMetadata,
    });
    const db = await fresh();
    // This device joined lifetime 7 and holds nothing else of it.
    await db.batch([
      {
        sql: "INSERT INTO connections (connection_id, connector, ns, generation, control_state, control_version) VALUES (?, ?, '', 7, 'active', 7)",
        params: [scope, connector],
      },
      {
        sql: "INSERT INTO connection_participation(connection_id, joined_at) VALUES (?, 1)",
        params: [scope],
      },
    ]);
    const joined = async () =>
      (await db.query("SELECT 1 FROM connection_participation")).length;
    // Unchanged and stale controls keep it, whichever path installs them.
    for (const version of [7, 5]) {
      await bootstrapConnections(deps(db, registryWith(active(version))));
      expect(await joined()).toBe(1);
      await syncBeforeBegin(deps(db, registryWith(active(version))), connector);
      expect(await joined()).toBe(1);
    }
    expect(
      await db.query("SELECT generation, control_version FROM connections"),
    ).toEqual([{ generation: 7, control_version: 7 }]);
    // A newer generation ends it with the install.
    await syncBeforeBegin(deps(db, registryWith(active(8))), connector);
    expect(await joined()).toBe(0);
    expect(
      await db.query("SELECT generation, control_version FROM connections"),
    ).toEqual([{ generation: 8, control_version: 8 }]);
  });

  it("uses the cached control when begin is offline and leaves a fresh run generation-unbound", async () => {
    const control = await controlHashes(
      streamSyncHashes.keccak256,
      "0707070707070707",
    );
    const active: ControlRead = {
      found: true,
      version: 7,
      deleted: false,
      dataHash: control.activeData,
      metadataHash: control.activeMetadata,
    };
    const registry = registryWith(active);
    const db = await fresh();
    const d = deps(db, registry);
    const [known] = await bootstrapConnections(d);
    vi.mocked(registry.read).mockRejectedValue(
      new RegistryUnavailableError("registry unreachable: offline"),
    );
    expect(await syncBeforeBegin(d, connector)).toEqual({
      connection: known,
      control: null,
      unreachable: true,
    });
    expect(known).toMatchObject({
      generation: 7,
      controlState: "active",
      controlVersion: 7,
    });
    expect(registry.read).toHaveBeenCalledWith(scope);
    const empty = await fresh();
    expect(await syncBeforeBegin(deps(empty, registry), connector)).toEqual({
      connection: null,
      control: null,
      unreachable: true,
    });
    expect(await empty.query("SELECT count(*) AS n FROM connections")).toEqual([
      { n: 0 },
    ]);
    expect(applyConnection).not.toHaveBeenCalled();

    // A refusal, an unreadable answer or a bad control shape is not "offline".
    for (const failure of [
      new Error("registry read of control failed: 403"),
      new SyntaxError("Unexpected end of JSON input"),
    ]) {
      vi.mocked(registry.read).mockRejectedValueOnce(failure);
      await expect(syncBeforeBegin(d, connector)).rejects.toBe(failure);
    }
    expect(applyConnection).not.toHaveBeenCalled();

    // Apply's own read finding the registry unavailable before it wrote
    // anything does not erase a successful control read. Unavailability after
    // a write, and any other apply failure, still reject.
    vi.mocked(registry.read).mockResolvedValue({ ...active, version: 8 });
    const afterWrite = new RegistryUnavailableError(
      "registry read failed: 503",
    );
    vi.mocked(applyConnection).mockRejectedValueOnce(afterWrite);
    await expect(syncBeforeBegin(d, connector)).rejects.toBe(afterWrite);
    vi.mocked(applyConnection).mockRejectedValueOnce(
      new RegistryUnavailableBeforeWriteError(
        new RegistryUnavailableError("registry listing failed: 503"),
      ),
    );
    expect(await syncBeforeBegin(d, connector)).toMatchObject({
      connection: { generation: 8, controlVersion: 8 },
      unreachable: true,
    });
    expect(applyConnection).toHaveBeenCalledTimes(2);
    vi.mocked(applyConnection).mockRejectedValueOnce(
      new Error("apply: invalid head (wrong_key)"),
    );
    await expect(syncBeforeBegin(d, connector)).rejects.toThrow("wrong_key");
    expect(await syncBeforeBegin(d, connector)).toMatchObject({
      connection: { generation: 8, controlVersion: 8 },
      unreachable: false,
    });
    expect(applyConnection).toHaveBeenCalledTimes(4);
    // The registry listing is apply's to take: bootstrap makes no probe.
    expect(registry.listStreamRows).not.toHaveBeenCalled();
    expect(purgeConnection).not.toHaveBeenCalled();
  });
});
