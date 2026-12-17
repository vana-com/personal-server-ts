/** The size limits of a server that holds the files a request asks for. */
import { encryptWithPassword } from "@opendatalabs/vana-sdk/node";
import { createMessage, encrypt, enums } from "openpgp";
import { afterEach, expect, it } from "vitest";
import {
  createOwnerKeyring,
  openpgpWriteKey,
} from "../../keys/owner-keyring.js";
import type { ByteBudget } from "../../additions/budget.js";
import { readBoundedResponse } from "../../additions/budget.js";
import type { DataStoragePort } from "../../ports/index.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import { createFileRoom, type FileLimits } from "../workers/file-room.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import { createSyncManager, type SyncManager } from "./sync-manager.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const CHUNK = 500;
const keyring = createOwnerKeyring({ legacySignature: `0x${"aa".repeat(65)}` });

interface RemoteFile {
  version: number;
  pad: number;
  compressed?: boolean;
  deleted?: boolean;
}

/** A file as storage holds it, with some `pad` bytes of data. */
async function encrypted(
  scope: string,
  version: number,
  { pad, compressed }: RemoteFile,
) {
  const key = openpgpWriteKey(keyring, scope, false);
  const collectedAt = `2026-01-21T10:00:0${version}Z`;
  const data = { text: "x".repeat(pad) };
  const text = JSON.stringify({ version: "1.0", scope, collectedAt, data });
  const clear = new TextEncoder().encode(text);
  if (!compressed)
    return key.store(await encryptWithPassword(clear, key.password));
  const packed = await encrypt({
    message: await createMessage({ binary: clear }),
    passwords: [key.password],
    format: "binary",
    config: { preferredCompressionAlgorithm: enums.compression.zlib },
  });
  return key.store(packed as Uint8Array);
}

const managers: SyncManager[] = [];
afterEach(async () => {
  for (const manager of managers.splice(0)) await manager.stop();
});

function build(requestedFileLimits: FileLimits | undefined) {
  /** What the Gateway and storage hold, by scope. */
  const remote = new Map<string, RemoteFile>();
  const account = { mode: "unswitched" as "unswitched" | "switched" };
  const traffic = {
    gets: [] as string[],
    arrived: 0,
    declared: undefined as ((length: number) => number | undefined) | undefined,
    /** Waited for before a file is stored. */
    commit: undefined as (() => Promise<void>) | undefined,
    /** Called before and after a file leaves the index. */
    removal: undefined as
      ((when: "before" | "after", scope: string) => Promise<void>) | undefined,
    /** Called as a load looks for its local file. */
    lookup: undefined as ((id: string) => void) | undefined,
  };
  type Row = { id: number; scope: string; version: number } & Record<
    "dataPointId" | "collectedAt" | "path",
    string
  >;
  const stored: Row[] = [];
  let rows = 0;
  async function respond(url: string): Promise<Response> {
    const [scope, version] = url.split("/") as [string, string];
    traffic.gets.push(url);
    const bytes = await encrypted(scope, Number(version), remote.get(scope)!);
    const declared = traffic.declared
      ? traffic.declared(bytes.length)
      : bytes.length;
    let sent = 0;
    const body = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          if (sent >= bytes.length) return controller.close();
          const chunk = bytes.slice(sent, sent + CHUNK);
          sent += chunk.length;
          traffic.arrived += chunk.length;
          controller.enqueue(chunk);
        },
      },
      { highWaterMark: 0 },
    );
    return new Response(body, {
      headers:
        declared === undefined ? {} : { "content-length": String(declared) },
    });
  }
  const deps = {
    storage: {
      findByDataPointId: (id: string) => {
        traffic.lookup?.(id);
        return stored.findLast((row) => row.dataPointId === id);
      },
      findEntry: ({ scope, at }: { scope: string; at?: string }) =>
        stored.findLast(
          (row) =>
            row.scope === scope && (at === undefined || row.collectedAt === at),
        ),
      findUnsynced: () => [],
      listVersions: () => [],
      commitVersion: async ({ envelope, metadata }: Record<string, any>) => {
        await traffic.commit?.();
        const { scope, collectedAt } = envelope;
        const path = `${scope}/${collectedAt}`;
        stored.push({ id: ++rows, scope, collectedAt, path, ...metadata });
        return { kind: "stored", writeResult: { relativePath: path } };
      },
      deleteVersion: async (scope: string, _at: string, row: Row) => {
        await traffic.removal?.("before", scope);
        const index = stored.findIndex(({ id }) => id === row.id);
        if (index >= 0) stored.splice(index, 1);
        await traffic.removal?.("after", scope);
        return index >= 0;
      },
    } as unknown as DataStoragePort,
    storageAdapter: {
      urlForKey: (key: string) => key,
      download: async (url: string) =>
        new Uint8Array(await (await respond(url)).arrayBuffer()),
      downloadBounded: async (url: string, budget: ByteBudget) =>
        readBoundedResponse(await respond(url), budget),
    },
    gateway: {},
    dataPointFeed: {
      getDataPoint: async ({ scope }: { scope: string }) => {
        const file = remote.get(scope);
        return file
          ? {
              id: `id:${scope}`,
              ownerAddress: OWNER,
              scope,
              dataHash: `0x${"11".repeat(32)}`,
              metadataHash: `0x${"22".repeat(32)}`,
              expectedVersion: String(file.version),
              addedAt: "2026-01-21T10:00:00.000Z",
              deletedAt: file.deleted ? "2026-01-22T10:00:00.000Z" : null,
            }
          : null;
      },
    },
    cursor: { read: async () => null, write: async () => {} },
    keyring,
    serverOwner: OWNER,
    logger: { info() {}, warn() {}, error() {}, debug() {} },
  };
  const manager = createSyncManager(
    { ...deps, signer: {} } as unknown as UploadWorkerDeps,
    deps as unknown as DownloadWorkerDeps,
    {
      transferMode: "download-only",
      requestedScopesOnly: true,
      accountStorageMode: { owner: OWNER, read: () => account.mode },
      requestedFileLimits,
    },
  );
  managers.push(manager);
  /** What each scope came to, by its name. */
  const load = async (...scopes: string[]) =>
    Object.fromEntries(
      (await manager.hydrateScopes(scopes)).map((one) => [
        one.scope,
        one.state === "failed" ? `${one.reason} ${one.retryable}` : one.state,
      ]),
    );
  const held = () => stored.map(({ scope, version }) => `${scope}@${version}`);
  return { remote, account, traffic, stored, load, held };
}

const LIMITS = { maxFileBytes: 10_000, maxTotalBytes: 20_000 };

it("takes nothing of a file that storage declares above the limit, and asks once per version", async () => {
  const { remote, traffic, load, held } = build(LIMITS);
  remote.set("a.big", { version: 1, pad: 40_000 });
  remote.set("b.small", { version: 1, pad: 10 });
  expect(await load("a.big", "b.small")).toEqual({
    "a.big": "too_large false",
    "b.small": "loaded",
  });
  expect(await load("a.big")).toEqual({ "a.big": "too_large false" });
  expect(traffic.gets).toEqual(["a.big/1", "b.small/1"]);
  expect(traffic.arrived).toBeLessThan(1_000);

  remote.set("a.big", { version: 2, pad: 10 });
  expect(await load("a.big")).toEqual({ "a.big": "loaded" });
  expect(held()).toEqual(["b.small@1", "a.big@2"]);
});

it.each([
  ["no length", () => undefined],
  ["a length that is too small", () => 10],
])("stops at the limit when storage declares %s", async (_what, declared) => {
  const { remote, traffic, load, held } = build(LIMITS);
  traffic.declared = declared;
  remote.set("a.big", { version: 1, pad: 400_000 });
  expect(await load("a.big")).toEqual({ "a.big": "too_large false" });
  expect(traffic.arrived).toBeLessThanOrEqual(LIMITS.maxFileBytes + CHUNK);
  expect(held()).toEqual([]);
});

it("holds no more files than fit together, and still loads each alone", async () => {
  const { remote, load, held } = build(LIMITS);
  const scopes = ["a", "b", "c", "d", "e", "f"].map((name) => `${name}.file`);
  for (const scope of scopes) remote.set(scope, { version: 1, pad: 8_000 });
  const outcomes = Object.values(await load(...scopes)).sort();
  expect(outcomes).toEqual([
    "loaded",
    "loaded",
    ...Array<string>(4).fill("over_budget false"),
  ]);
  for (const scope of scopes) {
    expect(await load(scope)).toEqual({ [scope]: "loaded" });
    expect(held().length).toBeLessThanOrEqual(2);
  }
});

it("does not pile up the versions of one file", async () => {
  const { remote, load, held } = build(LIMITS);
  for (let version = 1; version <= 5; version++) {
    remote.set("a.file", { version, pad: 8_000 });
    expect(await load("a.file")).toEqual({ "a.file": "loaded" });
  }
  expect(held()).toEqual(["a.file@4", "a.file@5"]);
});

it("says to try again when only other calls take the room", async () => {
  const { remote, traffic, load } = build(LIMITS);
  for (const scope of ["a.file", "b.file", "c.file"])
    remote.set(scope, { version: 1, pad: 8_000 });
  const arrived = Promise.withResolvers<void>();
  const stored = Promise.withResolvers<void>();
  let waiting = 0;
  traffic.commit = () => {
    if (++waiting === 2) arrived.resolve();
    return stored.promise;
  };
  const others = ["a.file", "b.file"].map((scope) => load(scope));
  await arrived.promise;
  expect(await load("c.file")).toEqual({ "c.file": "loading true" });
  stored.resolve();
  expect(await Promise.all(others)).toEqual([
    { "a.file": "loaded" },
    { "b.file": "loaded" },
  ]);
  expect(await load("c.file")).toEqual({ "c.file": "loaded" });
});

it("has no limit unless the host sets one", async () => {
  const { remote, load, held } = build(undefined);
  for (const scope of ["a.file", "b.file", "c.file"])
    remote.set(scope, { version: 1, pad: 40_000 });
  await load("a.file", "b.file", "c.file");
  expect(held()).toHaveLength(3);
});

it("expands no compressed file, and does not ask for it again", async () => {
  const { remote, traffic, load, held } = build(LIMITS);
  remote.set("a.zip", { version: 1, pad: 100_000, compressed: true });
  expect(await load("a.zip")).toEqual({ "a.zip": "invalid_data false" });
  expect(await load("a.zip")).toEqual({ "a.zip": "invalid_data false" });
  expect(traffic.arrived).toBeLessThan(1_000);
  expect(traffic.gets).toHaveLength(1);
  expect(held()).toEqual([]);
});

it("still reads a compressed file on a server without limits", async () => {
  const { remote, load } = build(undefined);
  remote.set("a.zip", { version: 1, pad: 100_000, compressed: true });
  expect(await load("a.zip")).toEqual({ "a.zip": "loaded" });
});

it.each(["before", "after"] as const)(
  "counts a file that is loaded again while it is removed (%s its row goes)",
  async (paused) => {
    const { remote, traffic, load, held } = build({
      maxFileBytes: 10_000,
      maxTotalBytes: 10_000,
    });
    for (const scope of ["a.file", "b.file", "c.file"])
      remote.set(scope, { version: 1, pad: 8_000 });
    expect(await load("a.file")).toEqual({ "a.file": "loaded" });
    const reached = Promise.withResolvers<void>();
    const resumed = Promise.withResolvers<void>();
    traffic.removal = async (when, scope) => {
      if (scope !== "a.file" || when !== paused) return;
      reached.resolve();
      await resumed.promise;
    };
    const other = load("b.file");
    await reached.promise;
    const again = load("a.file");
    await new Promise((resolve) => setTimeout(resolve, 50));
    resumed.resolve();
    traffic.removal = undefined;
    const outcomes = { ...(await other), ...(await again) };
    // One may have to wait for the other, and neither is told as broken.
    for (const outcome of Object.values(outcomes))
      expect(["loaded", "loading true"]).toContain(outcome);
    expect(held()).toHaveLength(1);
    for (const scope of ["c.file", "a.file", "b.file"]) {
      expect(await load(scope)).toEqual({ [scope]: "loaded" });
      expect(held()).toEqual([`${scope}@1`]);
    }
  },
);

it("says to try again when a local file goes while it is looked up", async () => {
  const { remote, traffic, stored, load } = build(LIMITS);
  remote.set("a.file", { version: 1, pad: 10 });
  expect(await load("a.file")).toEqual({ "a.file": "loaded" });
  let lookups = 0;
  // Found twice, before and in the load; gone when the load names it.
  traffic.lookup = () => {
    if (++lookups === 3) stored.length = 0;
  };
  expect(await load("a.file")).toEqual({
    "a.file": "storage_unavailable true",
  });
  expect(await load("a.file")).toEqual({ "a.file": "loaded" });
});

it("removes another file when one cannot be removed, and still counts that one", async () => {
  const { remote, traffic, load, held } = build(LIMITS);
  for (const scope of ["a.file", "b.file", "c.file", "d.file"])
    remote.set(scope, { version: 1, pad: 8_000 });
  await load("a.file");
  await load("b.file");
  traffic.removal = async (_when, scope) => {
    if (scope === "a.file") throw new Error("the disk failed");
  };
  for (const scope of ["c.file", "d.file"]) {
    expect(await load(scope)).toEqual({ [scope]: "loaded" });
    expect(held()).toEqual(["a.file@1", `${scope}@1`]);
  }
});

it.each(["its deletion", "a switch"])(
  "forgets a refusal with %s",
  async (what) => {
    const { remote, account, traffic, load } = build(LIMITS);
    const big = { version: 1, pad: 40_000 };
    remote.set("a.big", big);
    expect(await load("a.big")).toEqual({ "a.big": "too_large false" });
    if (what === "a switch") account.mode = "switched";
    else remote.set("a.big", { ...big, deleted: true });
    await load("a.big");
    account.mode = "unswitched";
    remote.set("a.big", big);
    expect(await load("a.big")).toEqual({ "a.big": "too_large false" });
    expect(traffic.gets).toHaveLength(2);
  },
);

it("keeps the refusal of the newest version of a file only", () => {
  const files = createFileRoom(LIMITS).forCall();
  const version = (expectedVersion: string) => ({ id: "a", expectedVersion });
  files.refuse(version("1"), "too_large");
  files.refuse(version("2"), "invalid_data");
  expect(files.refusalOf(version("1"))).toBeUndefined();
  expect(files.refusalOf(version("2"))).toBe("invalid_data");
});
