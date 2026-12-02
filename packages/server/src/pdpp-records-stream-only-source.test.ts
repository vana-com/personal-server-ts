import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
/**
 * A switched owner reads a source whose data arrived from another device, on a
 * REAL bootstrapped Node server that has no connector method for it: the source
 * page's own calls, `POST /pdpp/v1/owner/token {source_id}` then
 * `GET /v1/streams/:stream/records?source=`. The stream-sync database is the
 * only store, so what it holds is readable whichever device collected it.
 */
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createMemoryModeRecordStore } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { createStreamSyncKeyPorts } from "../../core/src/stream-sync/crypto.js";
import { remoteFixture } from "./localdb/apply-fixture.test-utils.js";
import { createServer, type ServerContext } from "./bootstrap.js";

const CONFIGURED = "https://example.test/fixture-source";
const contexts: ServerContext[] = [];
const directories: string[] = [];
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

const ITEMS = ["a", "b", "c"].map((id) => ({ id }));

/**
 * `held` is the connector another device synced. This boot configures a method
 * only for `fixture-source`; `declared` also retains a declaration for `held`
 * without a method, which is what a stale connector build leaves behind.
 */
async function boot(held: string, declared: boolean) {
  const root = await mkdtemp(join(tmpdir(), "stream-only-"));
  directories.push(root);
  vi.stubEnv("PS_ACCESS_TOKEN", "stream-only-fixture");
  vi.stubEnv("VANA_OWNER_PRIVATE_KEY", "");
  const signature = await privateKeyToAccount(
    `0x${"11".repeat(32)}`,
  ).signMessage({ message: "Disposable stream-only fixture" });
  const declaration = (sourceId: string) =>
    JSON.stringify({
      source_id: sourceId,
      source_kind: "connector",
      version: "1",
      streams: [
        {
          name: "items",
          fields: ["id"],
          required_fields: ["id"],
          primary_key: ["id"],
        },
      ],
    });
  const manifest = JSON.stringify({
    connector_key: "fixture-source",
    version: "1",
    streams: [
      {
        name: "items",
        semantics: "mutable_state",
        primary_key: ["id"],
        coverage_strategy: "full_inventory",
      },
    ],
  });
  const declarationPath = join(root, "fixture-source.declaration.json");
  const manifestPath = join(root, "fixture-source.manifest.json");
  await writeFile(declarationPath, declaration(CONFIGURED));
  await writeFile(manifestPath, manifest);
  const declarationPaths = [declarationPath];
  if (declared) {
    const stalePath = join(root, `${held}.declaration.json`);
    await writeFile(
      stalePath,
      declaration(`https://registry.pdpp.dev/sources/${held}`),
    );
    declarationPaths.push(stalePath);
  }
  const remote = await remoteFixture(createStreamSyncKeyPorts(signature), held);
  await remote.head("items", ITEMS, { o: 1 });
  const context = await createServer(
    ServerConfigSchema.parse({
      tunnel: { enabled: false },
      sync: { enabled: false },
      logging: { level: "fatal", pretty: false },
      pdpp: {
        enabled: true,
        declarationPaths,
        methods: [
          {
            method_id: "fixture-source",
            declaration_path: declarationPath,
            manifest_path: manifestPath,
            manifest_sha256: createHash("sha256")
              .update(manifest)
              .digest("hex"),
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
  await (await context.getLocalSync!()).apply();
  return context;
}

/** The source page's mint: a connector key in, an owner bearer out. */
function mint(context: ServerContext, source: string) {
  return context.app.request("/pdpp/v1/owner/token", {
    method: "POST",
    headers: {
      authorization: `Bearer ${context.devToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ source_id: source }),
  });
}

function read(context: ServerContext, token: string, query: string) {
  return context.app.request(`/v1/streams/items/records${query}`, {
    headers: { authorization: `Bearer ${token}` },
  });
}

async function readIds(context: ServerContext, source: string) {
  const minted = await mint(context, source);
  expect(minted.status, await minted.clone().text()).toBe(200);
  const { access_token: token } = (await minted.json()) as {
    access_token: string;
  };
  const response = await read(context, token, `?source=${source}`);
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { data: { id: string }[] };
  return { token, ids: body.data.map((row) => row.id) };
}

describe("a switched owner reads a source no connector method here covers", () => {
  it("reads a source with no declaration, as the source page does", async () => {
    const context = await boot("amazon", false);
    expect((await readIds(context, "amazon")).ids).toEqual(["a", "b", "c"]);
  });

  it("reads a source whose retained declaration has no method", async () => {
    const context = await boot("youtube", true);
    expect((await readIds(context, "youtube")).ids).toEqual(["a", "b", "c"]);
  });

  it("keeps a token to its own source", async () => {
    const context = await boot("amazon", false);
    const { token } = await readIds(context, "amazon");
    const refused = await read(context, token, "?source=fixture-source");
    expect(refused.status).toBe(403);
    expect((await refused.json()).error.code).toBe("grant_stream_not_allowed");
    const other = await mint(context, "fixture-source");
    expect(other.status).toBe(200);
    const { access_token } = (await other.json()) as { access_token: string };
    const crossed = await read(context, access_token, "?source=amazon");
    expect(crossed.status).toBe(403);
  });

  it("accepts the canonical source id the token is scoped to", async () => {
    const context = await boot("amazon", false);
    const { token } = await readIds(context, "amazon");
    const canonical = "https://registry.pdpp.dev/sources/amazon";
    const response = await read(context, token, `?source=${canonical}`);
    expect(response.status, await response.clone().text()).toBe(200);
    expect((await mint(context, canonical)).status).toBe(200);
  });

  it("refuses the mint for a source no device has synced", async () => {
    const context = await boot("amazon", false);
    expect((await mint(context, "spotify")).status).toBe(404);
  });
});
