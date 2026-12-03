/**
 * Boot order of the owner keys (DRK Minimum spec 4.9): `VANA_DRK`, then the
 * stored stanza, then `VANA_MASTER_KEY_SIGNATURE`. Each case boots the real
 * server and checks the keyring the real factories received and `/health`.
 * Keys and wraps come from the SDK wrap vectors (`__fixtures__`).
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer as createHttpServer, type Server } from "node:http";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { deriveMasterKey } from "@opendatalabs/vana-sdk/browser";
import { bytesToHex, getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import * as SyncModule from "@opendatalabs/personal-server-ts-core/sync";
import * as LocalMcpStateModule from "./mcp/local-state.js";
import { createServer, type ServerContext } from "./bootstrap.js";
import { createMemoryDataStorage } from "@opendatalabs/personal-server-ts-core/test-utils";
import type { StorageAdapter } from "@opendatalabs/personal-server-ts-core/storage/adapters";
import { uploadOne } from "../../core/src/sync/workers/upload.js";
import wraps from "./drk/__fixtures__/drk-v1.wraps.json";

vi.mock(
  "@opendatalabs/personal-server-ts-core/sync",
  async (importOriginal) => {
    const actual = await importOriginal<typeof SyncModule>();
    return {
      ...actual,
      createSyncManager: vi.fn(actual.createSyncManager),
    };
  },
);

vi.mock("./mcp/local-state.js", async (importOriginal) => {
  const actual = await importOriginal<typeof LocalMcpStateModule>();
  return {
    ...actual,
    openLocalMcpState: vi.fn(actual.openLocalMcpState),
  };
});

/** Key index 2 of the vectors: the server holding the delegate wrap. */
const SERVER_PRIVATE_KEY = `0x${"00".repeat(31)}02` as Hex;
const OWNER = getAddress(wraps.inputs.owner);
const DRK = `0x${wraps.inputs.drk}` as Hex;
const DRK_ID = wraps.drkId.value;
const SIGNATURE = wraps.capsule.signature as Hex;
const CAPSULE = { nonce: wraps.capsule.wrap.nonce, ct: wraps.capsule.wrap.ct };
const SERVER_WRAP = {
  ...wraps.delegate.server.wrap,
  ct: wraps.delegate.server.ct,
};
/** A master signature by another wallet than the owner. */
const OTHER_SIGNATURE = await privateKeyToAccount(
  `0x${"00".repeat(31)}09`,
).signMessage({ message: "vana-master-key-v1" });
/** The legacy key the signature-only boot uses today. */
const LEGACY_KEY = bytesToHex(deriveMasterKey(SIGNATURE));

let tempDir: string;
let gateway: Server;
let gatewayUrl: string;
let ctx: ServerContext | undefined;

beforeEach(async () => {
  expect(wraps.version).toBe(3);
  vi.clearAllMocks();
  tempDir = await mkdtemp(join(tmpdir(), "bootstrap-drk-"));
  for (const name of [
    "VANA_MASTER_KEY_SIGNATURE",
    "VANA_OWNER_PRIVATE_KEY",
    "VANA_DRK",
    "VANA_DRK_CAPSULE",
    "VANA_STREAM_ROOT",
    "VANA_DRK_ACTIVE",
    "OWNER_ADDRESS",
  ]) {
    vi.stubEnv(name, "");
  }
  gateway = createHttpServer((_request, response) => {
    response.statusCode = 404;
    response.setHeader("Content-Type", "application/json");
    response.end(JSON.stringify({ error: "not found" }));
  });
  await new Promise<void>((resolve) => gateway.listen(0, "127.0.0.1", resolve));
  const address = gateway.address();
  if (!address || typeof address === "string") throw new Error("no port");
  gatewayUrl = `http://127.0.0.1:${address.port}`;
});

afterEach(async () => {
  await ctx?.cleanup();
  ctx = undefined;
  await new Promise((resolve) => gateway.close(resolve));
  await rm(tempDir, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

async function boot(): Promise<ServerContext> {
  ctx = await createServer(
    ServerConfigSchema.parse({
      gateway: { url: gatewayUrl },
      tunnel: { enabled: false },
      sync: { enabled: true },
      logging: { level: "fatal", pretty: false },
    }),
    { serverDir: tempDir, dataDir: join(tempDir, "data") },
  );
  return ctx;
}

async function writeServerKey(): Promise<void> {
  const account = privateKeyToAccount(SERVER_PRIVATE_KEY);
  await writeFile(
    join(tempDir, "key.json"),
    JSON.stringify({
      address: account.address,
      publicKey: account.publicKey,
      privateKey: SERVER_PRIVATE_KEY,
    }),
  );
}

async function health(context: ServerContext) {
  const response = await context.app.request("/health");
  return (await response.json()) as {
    owner: string | null;
    drk: {
      drkId: string;
      active: boolean;
      streamRoot: string;
      restartRequired: boolean;
    } | null;
  };
}

/** The writer flag as a write resolves it. */
function flag(value: boolean | (() => boolean) | undefined): boolean {
  return typeof value === "function" ? value() : (value ?? false);
}

function syncDeps() {
  const calls = vi.mocked(SyncModule.createSyncManager).mock.calls;
  expect(calls.length).toBeGreaterThan(0);
  const [upload, download] = calls.at(-1)!;
  return { upload, download };
}

describe("VANA_DRK", () => {
  it("boots from the DRK, the owner address and the capsule", async () => {
    vi.stubEnv("VANA_DRK", DRK);
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    vi.stubEnv("VANA_DRK_CAPSULE", JSON.stringify(CAPSULE));
    vi.stubEnv("VANA_STREAM_ROOT", "legacy-v1");
    vi.stubEnv("VANA_DRK_ACTIVE", "1");
    const context = await boot();

    const { upload, download } = syncDeps();
    expect(upload.keyring.drkId).toBe(DRK_ID);
    expect(bytesToHex(upload.keyring.drk!)).toBe(DRK);
    // The capsule gives the legacy key the signature-only boot used.
    expect(bytesToHex(upload.keyring.legacyMasterSig!)).toBe(LEGACY_KEY);
    expect(flag(upload.drkActive)).toBe(true);
    expect(download.keyring.drkId).toBe(DRK_ID);
    expect(await health(context)).toMatchObject({
      owner: OWNER,
      drk: { drkId: DRK_ID, active: true, streamRoot: "legacy-v1" },
    });
  });

  it("is not active unless VANA_DRK_ACTIVE is 1", async () => {
    vi.stubEnv("VANA_DRK", DRK);
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    const context = await boot();

    expect(flag(syncDeps().upload.drkActive)).toBe(false);
    expect((await health(context)).drk).toEqual({
      drkId: DRK_ID,
      active: false,
      streamRoot: "drk",
      restartRequired: false,
    });
  });

  it("refuses a legacy-v1 root with no capsule and no signature", async () => {
    vi.stubEnv("VANA_DRK", DRK);
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    vi.stubEnv("VANA_STREAM_ROOT", "legacy-v1");
    await expect(boot()).rejects.toThrow(
      "VANA_STREAM_ROOT=legacy-v1 needs VANA_DRK_CAPSULE or the owner's VANA_MASTER_KEY_SIGNATURE",
    );
  });

  it("refuses another wallet's signature even when the capsule gives the legacy key", async () => {
    vi.stubEnv("VANA_DRK", DRK);
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    vi.stubEnv("VANA_DRK_CAPSULE", JSON.stringify(CAPSULE));
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", OTHER_SIGNATURE);
    await expect(boot()).rejects.toThrow(
      "VANA_MASTER_KEY_SIGNATURE belongs to another owner than the server's",
    );
  });

  it("requires OWNER_ADDRESS", async () => {
    vi.stubEnv("VANA_DRK", DRK);
    await expect(boot()).rejects.toThrow(
      "OWNER_ADDRESS is required with VANA_DRK",
    );
  });

  it("refuses a capsule that does not open under the DRK", async () => {
    vi.stubEnv("VANA_DRK", `0x${"11".repeat(32)}`);
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    vi.stubEnv("VANA_DRK_CAPSULE", JSON.stringify(CAPSULE));
    await expect(boot()).rejects.toThrow(
      "VANA_DRK_CAPSULE does not open under VANA_DRK",
    );
  });
});

describe("stored stanza", () => {
  async function writeStanza(extra: Record<string, unknown> = {}) {
    await writeFile(
      join(tempDir, "drk-stanza.json"),
      JSON.stringify({
        v: 1,
        owner: OWNER,
        drkId: DRK_ID,
        streamRoot: "legacy-v1",
        wrap: SERVER_WRAP,
        active: false,
        capsule: CAPSULE,
        updatedAt: "2026-12-03T00:00:00.000Z",
        ...extra,
      }),
    );
  }

  it("opens the stored wrap with key.json and takes the owner from it", async () => {
    await writeServerKey();
    await writeStanza({ active: true });
    const context = await boot();

    const { upload } = syncDeps();
    expect(upload.keyring.drkId).toBe(DRK_ID);
    expect(bytesToHex(upload.keyring.legacyMasterSig!)).toBe(LEGACY_KEY);
    expect(flag(upload.drkActive)).toBe(true);
    expect(await health(context)).toMatchObject({
      owner: OWNER,
      drk: { drkId: DRK_ID, active: true, streamRoot: "legacy-v1" },
    });
  });

  it("keys the MCP state of a migrated owner exactly as the signature did", async () => {
    await writeServerKey();
    await writeStanza();
    await boot();

    const calls = vi.mocked(LocalMcpStateModule.openLocalMcpState).mock.calls;
    expect(calls.length).toBe(1);
    const keyring = calls[0]![0].keyring;
    expect(keyring.drkId).toBe(DRK_ID);
    // local-state derives from legacyMasterSig before the DRK.
    expect(bytesToHex(keyring.legacyMasterSig!)).toBe(LEGACY_KEY);
  });

  it("refuses OWNER_ADDRESS of another owner", async () => {
    await writeServerKey();
    await writeStanza();
    vi.stubEnv(
      "OWNER_ADDRESS",
      privateKeyToAccount(SERVER_PRIVATE_KEY).address,
    );
    await expect(boot()).rejects.toThrow(
      "OWNER_ADDRESS differs from the stored DRK stanza owner",
    );
  });

  it("refuses a stored legacy-v1 stanza with no capsule and no signature", async () => {
    await writeServerKey();
    await writeStanza({ capsule: undefined });
    await expect(boot()).rejects.toThrow(
      "The stored DRK stanza has stream root legacy-v1 but no capsule",
    );
  });

  it("refuses another wallet's signature beside a stanza with a capsule", async () => {
    await writeServerKey();
    await writeStanza();
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", OTHER_SIGNATURE);
    await expect(boot()).rejects.toThrow(
      "VANA_MASTER_KEY_SIGNATURE belongs to another owner than the server's",
    );
  });

  it("wins over the signature", async () => {
    await writeServerKey();
    await writeStanza({ capsule: undefined, streamRoot: "legacy-v1" });
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", SIGNATURE);
    const context = await boot();

    const { upload } = syncDeps();
    expect(upload.keyring.drkId).toBe(DRK_ID);
    // No capsule: the signature of the same owner stays the legacy key.
    expect(bytesToHex(upload.keyring.legacyMasterSig!)).toBe(LEGACY_KEY);
    expect((await health(context)).drk?.drkId).toBe(DRK_ID);
  });
});

describe("VANA_MASTER_KEY_SIGNATURE", () => {
  it("boots on the signature with no DRK in /health", async () => {
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", SIGNATURE);
    const context = await boot();

    const { upload } = syncDeps();
    expect(upload.keyring.drk).toBeUndefined();
    expect(bytesToHex(upload.keyring.legacyMasterSig!)).toBe(LEGACY_KEY);
    expect(flag(upload.drkActive)).toBe(false);
    expect(await health(context)).toMatchObject({ owner: OWNER, drk: null });
  });

  it("refuses OWNER_ADDRESS of another owner", async () => {
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", SIGNATURE);
    vi.stubEnv(
      "OWNER_ADDRESS",
      privateKeyToAccount(SERVER_PRIVATE_KEY).address,
    );
    await expect(boot()).rejects.toThrow(
      "OWNER_ADDRESS does not match VANA_MASTER_KEY_SIGNATURE owner",
    );
  });
});

describe("OWNER_ADDRESS only", () => {
  it("configures the owner with no keys and takes a stanza", async () => {
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    const context = await boot();

    expect(vi.mocked(SyncModule.createSyncManager)).not.toHaveBeenCalled();
    expect(await health(context)).toMatchObject({ owner: OWNER, drk: null });
  });

  it("answers a stanza with restartRequired, since no service was built", async () => {
    vi.stubEnv("OWNER_ADDRESS", OWNER);
    vi.stubEnv("PS_ACCESS_TOKEN", "control-plane");
    await writeServerKey();
    const context = await boot();

    const response = await context.app.request("/v1/owner/drk-stanza", {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer control-plane",
      },
      body: JSON.stringify({
        owner: OWNER,
        drkId: DRK_ID,
        streamRoot: "legacy-v1",
        wrap: SERVER_WRAP,
        active: true,
        capsule: CAPSULE,
      }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      ok: true,
      active: true,
      restartRequired: true,
    });
    expect((await health(context)).drk).toEqual({
      drkId: DRK_ID,
      active: true,
      streamRoot: "legacy-v1",
      restartRequired: true,
    });
    expect(vi.mocked(SyncModule.createSyncManager)).not.toHaveBeenCalled();
  });
});

describe("a stanza delivered while the server runs", () => {
  it("flips the next upload to the DRK frame without a restart", async () => {
    vi.stubEnv("VANA_MASTER_KEY_SIGNATURE", SIGNATURE);
    vi.stubEnv("PS_ACCESS_TOKEN", "control-plane");
    await writeServerKey();
    const context = await boot();
    const { upload } = syncDeps();

    // The upload worker with the keyring and flag the server built at boot,
    // over memory storage instead of the network.
    const blobs = new Map<string, Uint8Array>();
    const storageAdapter = {
      upload: async (key: string, data: Uint8Array) => {
        blobs.set(key, new Uint8Array(data));
        return `memory://${key}`;
      },
      urlForKey: (key: string) => `memory://${key}`,
      download: async (url: string) => blobs.get(url.slice(9))!,
      delete: async () => true,
      exists: async (url: string) => blobs.has(url.slice(9)),
    } as unknown as StorageAdapter;
    const storage = createMemoryDataStorage();
    const deps = {
      storage,
      storageAdapter,
      gateway: {
        registerDataPoint: vi.fn(async () => ({
          dataPointId: `0x${"ab".repeat(32)}`,
        })),
        getDataPoint: vi.fn(async () => null),
        listDataPointsByOwner: vi.fn(),
      } as never,
      signer: {
        signAddData: vi.fn(async () => `0x${"11".repeat(65)}` as const),
        signLineageAttestation: vi.fn(),
      },
      keyring: upload.keyring,
      drkActive: upload.drkActive,
      serverOwner: OWNER,
      logger: {
        info: vi.fn(),
        warn: vi.fn(),
        error: vi.fn(),
        debug: vi.fn(),
      } as never,
    };
    const entryFor = async (scope: string) => {
      const write = await storage.writeEnvelope({
        version: "1.0",
        scope,
        collectedAt: "2026-12-03T00:00:00Z",
        data: { scope },
      });
      return storage.insertEntry({
        fileId: null,
        schemaId: null,
        path: write.relativePath,
        scope,
        collectedAt: "2026-12-03T00:00:00Z",
        sizeBytes: write.sizeBytes,
        version: 1,
        dataPointId: null,
      });
    };

    await uploadOne(deps, await entryFor("before.flip"));
    const response = await context.app.request("/v1/owner/drk-stanza", {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer control-plane",
      },
      body: JSON.stringify({
        owner: OWNER,
        drkId: DRK_ID,
        streamRoot: "legacy-v1",
        wrap: SERVER_WRAP,
        active: true,
        capsule: CAPSULE,
      }),
    });
    expect(response.status).toBe(200);
    await uploadOne(deps, await entryFor("after.flip"));

    // Before: an unframed OpenPGP packet (top bit set). After: the frame.
    expect(blobs.get("before.flip/1")![0]! & 0x80).toBe(0x80);
    expect(bytesToHex(blobs.get("after.flip/1")!.subarray(0, 24))).toBe(
      `0x56444b0100${DRK_ID}000000`,
    );
  });
});
