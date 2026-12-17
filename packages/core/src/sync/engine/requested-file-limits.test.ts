/** The size limits of a server that holds the files a request asks for. */
import { encryptWithPassword } from "@opendatalabs/vana-sdk/node";
import { afterEach, expect, it } from "vitest";
import {
  createOwnerKeyring,
  openpgpWriteKey,
} from "../../keys/owner-keyring.js";
import type { ByteBudget } from "../../additions/budget.js";
import { readBoundedResponse } from "../../additions/budget.js";
import type { DataStoragePort } from "../../ports/index.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import type { FileLimits } from "../workers/file-room.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import { createSyncManager, type SyncManager } from "./sync-manager.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const CHUNK = 500;
const keyring = createOwnerKeyring({ legacySignature: `0x${"aa".repeat(65)}` });

/** A file as storage holds it, with some `pad` bytes of data. */
async function encrypted(scope: string, version: number, pad: number) {
  const key = openpgpWriteKey(keyring, scope, false);
  const collectedAt = `2026-01-21T10:00:0${version}Z`;
  const data = { text: "x".repeat(pad) };
  const text = JSON.stringify({ version: "1.0", scope, collectedAt, data });
  return key.store(
    await encryptWithPassword(new TextEncoder().encode(text), key.password),
  );
}

const managers: SyncManager[] = [];
afterEach(async () => {
  for (const manager of managers.splice(0)) await manager.stop();
});

function build(requestedFileLimits: FileLimits | undefined) {
  /** What the Gateway and storage hold, by scope. */
  const remote = new Map<string, { version: number; pad: number }>();
  const traffic = {
    gets: [] as string[],
    arrived: 0,
    declared: undefined as ((length: number) => number | undefined) | undefined,
    /** Waited for before a file is stored. */
    commit: undefined as (() => Promise<void>) | undefined,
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
    const bytes = await encrypted(
      scope,
      Number(version),
      remote.get(scope)!.pad,
    );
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
      findByDataPointId: (id: string) =>
        stored.findLast((row) => row.dataPointId === id),
      findEntry: ({ scope, at }: { scope: string; at?: string }) =>
        stored.findLast(
          (row) =>
            row.scope === scope && (at === undefined || row.collectedAt === at),
        ),
      findUnsynced: () => [],
      commitVersion: async ({ envelope, metadata }: Record<string, any>) => {
        await traffic.commit?.();
        const { scope, collectedAt } = envelope;
        const path = `${scope}/${collectedAt}`;
        stored.push({ id: ++rows, scope, collectedAt, path, ...metadata });
        return { kind: "stored", writeResult: { relativePath: path } };
      },
      deleteVersion: async (_scope: string, _at: string, row: Row) => {
        stored.splice(
          stored.findIndex(({ id }) => id === row.id),
          1,
        );
        return true;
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
              deletedAt: null,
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
      accountStorageMode: { owner: OWNER, read: () => "unswitched" },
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
  return { remote, traffic, load, held };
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
