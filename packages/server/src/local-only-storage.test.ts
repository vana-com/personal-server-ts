/**
 * The whole server with cloud sync off (Desktop's "only this computer"): a
 * request to sync applies, and publishes nothing. The work stays pending, and
 * a later start with sync on publishes it.
 *
 * Real Node composition: HTTP intake, real SQLite, the real sync manager. Only
 * the registration check is stubbed (it asks the gateway), and the registry and
 * the blob store are the fixture's, recorded.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import type * as SyncModule from "@opendatalabs/personal-server-ts-core/sync";
import { createMemoryModeRecordStore } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { endRequest } from "@opendatalabs/personal-server-ts-core/test-utils";
import { createStreamSyncKeyPorts } from "../../core/src/stream-sync/crypto.js";
import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
import { createServer, type ServerContext } from "./bootstrap.js";
import { remoteFixture } from "./localdb/apply-fixture.test-utils.js";

vi.mock(
  "@opendatalabs/personal-server-ts-core/sync",
  async (importOriginal) => {
    const actual = await importOriginal<typeof SyncModule>();
    return {
      ...actual,
      createSyncManager: (
        ...args: Parameters<typeof actual.createSyncManager>
      ) =>
        actual.createSyncManager(args[0], args[1], {
          ...args[2],
          canSync: () => ({ ok: true }),
        }),
    };
  },
);

const contexts: ServerContext[] = [];
const directories: string[] = [];
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const TOKEN = "local-only-fixture";
const headers = { Authorization: `Bearer ${TOKEN}` };
const STREAMS = ["profile", "songs"];
const SCOPES = STREAMS.map((name) => `pdpp.fixture-source.${name}`);

async function machine() {
  const root = await mkdtemp(join(tmpdir(), "local-only-"));
  directories.push(root);
  const declaration = JSON.stringify({
    source_id: "https://example.test/fixture-source",
    source_kind: "connector",
    version: "1",
    streams: STREAMS.map((name) => ({
      name,
      fields: ["id"],
      required_fields: ["id"],
      primary_key: ["id"],
    })),
  });
  const manifest = JSON.stringify({
    connector_key: "fixture-source",
    version: "1",
    streams: STREAMS.map((name) => ({
      name,
      semantics: "mutable_state",
      primary_key: ["id"],
      coverage_strategy: "full_inventory",
    })),
  });
  await writeFile(join(root, "declaration.json"), declaration);
  await writeFile(join(root, "manifest.json"), manifest);
  const digest = createHash("sha256").update(manifest).digest("hex");
  const signature = await privateKeyToAccount(
    `0x${"11".repeat(32)}`,
  ).signMessage({ message: "Disposable local-only fixture" });
  const remote = await remoteFixture(createStreamSyncKeyPorts(signature));
  // The account has never seen this source.
  remote.reads.clear();
  const writes: string[] = [];
  const { post, postBatch } = remote.registry;
  remote.registry.post = (request) => {
    writes.push(`post ${request.scope}`);
    return post(request);
  };
  remote.registry.postBatch = (request, ...rest) => {
    writes.push(`batch ${request.rows.map((row) => row.scope).join(" ")}`);
    return postBatch!(request, ...rest);
  };
  const { put } = remote.storage;
  remote.storage.put = (key, bytes) => {
    writes.push(`put ${key}`);
    return put(key, bytes);
  };
  // Whatever goes around those two ports: every request leaves by `fetch`.
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const method =
        init?.method ?? (input instanceof Request ? input.method : "GET");
      if (method !== "GET" && method !== "HEAD")
        writes.push(
          `${method} ${input instanceof Request ? input.url : String(input)}`,
        );
      throw new TypeError("offline");
    }),
  );
  vi.stubEnv("PS_ACCESS_TOKEN", TOKEN);
  vi.stubEnv("VANA_OWNER_PRIVATE_KEY", "");

  async function start(syncOn: boolean) {
    const context = await createServer(
      ServerConfigSchema.parse({
        tunnel: { enabled: false },
        sync: { enabled: syncOn },
        logging: { level: "fatal", pretty: false },
        pdpp: {
          enabled: true,
          declarationPaths: [join(root, "declaration.json")],
          methods: [
            {
              method_id: "fixture-source",
              declaration_path: join(root, "declaration.json"),
              manifest_path: join(root, "manifest.json"),
              manifest_sha256: digest,
            },
          ],
        },
      }),
      {
        rootPath: root,
        ownerSignature: signature,
        accountModeStore: createMemoryModeRecordStore(),
        streamSyncStampClock: testStampClock(() => Date.now()),
        streamSyncRegistry: remote.registry,
        streamSyncBlobs: remote.storage,
      },
    );
    contexts.push(context);
    await context.accountModeAuthority.submitEvidence({
      owner: context.serverOwner!,
      state: "on",
    });
    const send = (path: string, method: string, value?: unknown) =>
      context.app.request(path, {
        method,
        headers: { ...headers, "Content-Type": "application/json" },
        ...(value === undefined ? {} : { body: JSON.stringify(value) }),
      });
    return {
      context,
      send,
      async stop() {
        contexts.splice(contexts.indexOf(context), 1);
        await context.cleanup();
      },
      async collect(run: string, ids: readonly string[]) {
        const base = `/v1/stream-sync/runs/${run}`;
        const begin = await send(base, "PUT", {
          connector: "fixture-source",
          artifactDigest: digest,
          join: true,
          owner: { address: context.serverOwner!, leaseId: null },
          wantFull: true,
          observedAt: Date.now(),
        });
        expect(begin.status).toBe(200);
        const batch = await send(`${base}/batches`, "POST", {
          batch: 0,
          records: STREAMS.flatMap((stream) =>
            ids.map((id) => ({ stream, data: { id } })),
          ),
        });
        expect(batch.status).toBe(200);
        const end = await send(
          `${base}/end`,
          "POST",
          endRequest({
            lastBatch: 0,
            live: STREAMS,
            provenFullStreams: STREAMS,
          }),
        );
        expect(end.status).toBe(200);
        return (await end.json()) as { result: string };
      },
      async scopes() {
        const response = await send("/v1/data?limit=100", "GET");
        expect(response.status).toBe(200);
        const body = (await response.json()) as {
          scopes: { scope: string; dataStatus?: string }[];
        };
        return body.scopes;
      },
      async hydrated() {
        const response = await send("/v1/stream-sync/read-status", "GET");
        expect(response.status).toBe(200);
        return ((await response.json()) as { accountHydrated: boolean })
          .accountHydrated;
      },
    };
  }
  return { root, start, writes, remote };
}

const names = (scopes: readonly { scope: string }[]) =>
  scopes.map(({ scope }) => scope).sort();
type Running = Awaited<
  ReturnType<Awaited<ReturnType<typeof machine>>["start"]>
>;
const trigger = async (server: Running) => {
  const response = await server.send("/v1/sync/trigger", "POST", {});
  expect(response.status).toBe(202);
  expect(await response.json()).toMatchObject({ status: "started" });
};
const pending = async (server: Running) =>
  (await server.context.getLocalSync!()).hasPendingPublication();

it("sends nothing when a sync is requested with sync off, and uploads it all once sync is on", async () => {
  const { start, writes } = await machine();
  const first = await start(false);
  expect(await first.collect("import-1", ["a", "b"])).toMatchObject({
    result: "queued",
  });
  await trigger(first);
  await trigger(first);
  expect(writes).toEqual([]);
  // A client waits for this before it takes an empty listing as the answer.
  expect(await first.hydrated()).toBe(true);
  await first.stop();

  const again = await start(false);
  await trigger(again);
  await again.collect("import-2", ["a", "b", "c"]);
  await trigger(again);
  expect(await pending(again)).toBe(true);
  await again.stop();
  expect(writes).toEqual([]);

  const synced = await start(true);
  await trigger(synced);
  expect(writes.some((write) => write.startsWith("put "))).toBe(true);
  expect(writes.some((write) => write.startsWith("batch "))).toBe(true);
  expect(await pending(synced)).toBe(false);
  expect(names(await synced.scopes())).toEqual(SCOPES);
  const read = await synced.send(`/v1/data/${SCOPES[1]}`, "GET");
  expect(await read.text()).toContain('"c"');
});

it("keeps what was uploaded earlier listed and readable with sync off", async () => {
  const { root, start, writes } = await machine();
  const synced = await start(true);
  await synced.collect("import-1", ["a", "b"]);
  await trigger(synced);
  expect(names(await synced.scopes())).toEqual(SCOPES);
  await synced.stop();
  writes.length = 0;

  const off = await start(false);
  expect(names(await off.scopes())).toEqual(SCOPES);
  await off.collect("import-2", ["a", "b", "c"]);
  await trigger(off);
  expect(names(await off.scopes())).toEqual(SCOPES);
  expect(await off.hydrated()).toBe(true);
  const read = await off.send(`/v1/data/${SCOPES[1]}`, "GET");
  expect(read.status).toBe(200);
  expect(await read.text()).toContain('"b"');

  // One file's sync request keeps to the setting too, and still serves it.
  const directory = join(root, "localdb");
  const file = (await readdir(directory)).find((n) => n.endsWith(".sqlite"));
  const db = new Database(join(directory, file!), { readonly: true });
  const id = db
    .prepare("SELECT head_blob FROM stream_state WHERE stream='songs'")
    .pluck()
    .get() as string | null;
  db.close();
  expect(id).toBeTruthy();
  const fileSync = await off.send(
    `/v1/sync/file/${encodeURIComponent(id!)}`,
    "POST",
    {},
  );
  expect(fileSync.status).toBe(200);
  expect(writes).toEqual([]);
  expect(await pending(off)).toBe(true);
});

it("leaves the on-demand publish of a registered read as it was", async () => {
  const { start, writes } = await machine();
  const server = await start(false);
  await server.collect("import-1", ["a"]);
  await trigger(server);
  expect(writes).toEqual([]);

  const local = await server.context.getLocalSync!();
  const read = await local.resolver.resolve({
    scope: SCOPES[1]!,
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: false,
    requireRegistered: true,
  });
  expect("body" in read).toBe(true);
  expect(writes.some((write) => write.startsWith("batch "))).toBe(true);
});
