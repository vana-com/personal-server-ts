import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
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
import {
  legacyTestConnectionId,
  registerTestConnection,
} from "./pdpp/test-connections.js";
import { createServer, type ServerContext } from "./bootstrap.js";

const ABC = (connector: string) => ({ [connector]: ["a", "b", "c"] });
const CONFIGURED = "https://example.test/fixture-source";
const contexts: ServerContext[] = [];
const directories: string[] = [];
afterEach(async () => {
  for (const context of contexts.splice(0)) await context.cleanup();
  for (const directory of directories.splice(0))
    await rm(directory, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

type Remote = Awaited<ReturnType<typeof remoteFixture>>;
/** Blob bytes by connector then record id, and records later removed. */
type Media = {
  blobs?: Record<string, Record<string, Uint8Array>>;
  removed?: Record<string, string[]>;
};
const blobIdOf = (bytes: Uint8Array) =>
  `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
type Session = { root: string; remote: Pick<Remote, "registry" | "storage"> };

/**
 * One owner's other devices, one fixture per connector, behind a single
 * registry and blob store: each connector's stream holds its own records.
 */
async function otherDevices(
  signature: `0x${string}`,
  held: Record<string, string[]>,
  media: Media = {},
): Promise<Session["remote"]> {
  const keys = createStreamSyncKeyPorts(
    createOwnerKeyring({ legacySignature: signature }),
  );
  const fixtures: Remote[] = [];
  for (const [connector, ids] of Object.entries(held)) {
    const fixture = await remoteFixture(keys, connector);
    const bytes = media.blobs?.[connector] ?? {};
    await fixture.head(
      "items",
      ids.map((id) => ({
        id,
        ...(bytes[id] && { blob_ref: { blob_id: blobIdOf(bytes[id]) } }),
      })),
      { o: 1, blobs: Object.values(bytes).map((b) => ({ bytes: b })) },
    );
    // A later full run that no longer lists these records tombstones them.
    const gone = media.removed?.[connector];
    if (gone)
      await fixture.head(
        "items",
        ids.filter((id) => !gone.includes(id)).map((id) => ({ id })),
        { o: 2 },
      );
    fixtures.push(fixture);
  }
  const first = fixtures[0]!;
  const registry: Remote["registry"] = {
    ...first.registry,
    read: async (scope) => {
      for (const fixture of fixtures) {
        const row = await fixture.registry.read(scope);
        if (row.found) return row;
      }
      return { found: false };
    },
    listControlRows: async (...a) =>
      (
        await Promise.all(fixtures.map((f) => f.registry.listControlRows(...a)))
      ).flat(),
    listStreamRows: async (...a) =>
      (
        await Promise.all(fixtures.map((f) => f.registry.listStreamRows(...a)))
      ).flat(),
    listOwnerRows: async (...a) =>
      (
        await Promise.all(fixtures.map((f) => f.registry.listOwnerRows(...a)))
      ).flat(),
  };
  const storage: Remote["storage"] = {
    ...first.storage,
    get: async (key) => {
      for (const fixture of fixtures) {
        const bytes = await fixture.storage.get(key);
        if (bytes) return bytes;
      }
      return null;
    },
    exists: async (key) => {
      for (const fixture of fixtures)
        if (await fixture.storage.exists(key)) return true;
      return false;
    },
  };
  return { registry, storage };
}

const SIGNATURE_KEY = `0x${"11".repeat(32)}` as const;

/**
 * `held` is what other devices synced. This boot configures a method for
 * `fixture-source` and for each of `methods`; `declared` also retains a
 * declaration, without a method, for each connector it names, which is what a
 * stale connector build leaves behind. Pass `session` to boot again over the
 * same storage root. `switched: false` leaves the account unswitched.
 */
async function boot(
  held: Record<string, string[]>,
  options: {
    declared?: string[];
    methods?: string[];
    session?: Session;
    switched?: boolean;
    media?: Media;
  } = {},
) {
  const root =
    options.session?.root ?? (await mkdtemp(join(tmpdir(), "stream-only-")));
  if (!options.session) directories.push(root);
  vi.stubEnv("PS_ACCESS_TOKEN", "stream-only-fixture");
  vi.stubEnv("VANA_OWNER_PRIVATE_KEY", "");
  const signature = await privateKeyToAccount(SIGNATURE_KEY).signMessage({
    message: "Disposable stream-only fixture",
  });
  const declaration = (sourceId: string) =>
    JSON.stringify({
      source_id: sourceId,
      source_kind: "connector",
      version: "1",
      streams: [
        {
          name: "items",
          fields: ["id", "blob_ref"],
          required_fields: ["id"],
          primary_key: ["id"],
        },
      ],
    });
  const manifest = (key: string) =>
    JSON.stringify({
      connector_key: key,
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
  const declarationPaths: string[] = [];
  const methods = [];
  for (const key of ["fixture-source", ...(options.methods ?? [])]) {
    const declarationPath = join(root, `${key}.declaration.json`);
    const manifestPath = join(root, `${key}.manifest.json`);
    const sourceId =
      key === "fixture-source"
        ? CONFIGURED
        : `https://registry.pdpp.dev/sources/${key}`;
    await writeFile(declarationPath, declaration(sourceId));
    await writeFile(manifestPath, manifest(key));
    declarationPaths.push(declarationPath);
    methods.push({
      method_id: key,
      declaration_path: declarationPath,
      manifest_path: manifestPath,
      manifest_sha256: createHash("sha256").update(manifest(key)).digest("hex"),
    });
  }
  for (const connector of options.declared ?? []) {
    const stalePath = join(root, `${connector}.declaration.json`);
    await writeFile(
      stalePath,
      declaration(`https://registry.pdpp.dev/sources/${connector}`),
    );
    declarationPaths.push(stalePath);
  }
  const remote =
    options.session?.remote ??
    (await otherDevices(signature, held, options.media));
  const context = await createServer(
    ServerConfigSchema.parse({
      tunnel: { enabled: false },
      sync: { enabled: false },
      logging: { level: "fatal", pretty: false },
      pdpp: { enabled: true, declarationPaths, methods },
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
  if (options.switched !== false) {
    await context.accountModeAuthority.submitEvidence({
      owner: context.serverOwner!,
      state: "on",
    });
    await (await context.getLocalSync!()).apply();
  }
  return Object.assign(context, { session: { root, remote } as Session });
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
  // Records list newest first by default (spec-core §8 "Stable sort").
  const response = await read(context, token, `?source=${source}&order=asc`);
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as { data: { id: string }[] };
  return { token, ids: body.data.map((row) => row.id) };
}

describe("a switched owner reads a source no connector method here covers", () => {
  it("reads a source with no declaration, as the source page does", async () => {
    const context = await boot(ABC("amazon"));
    expect((await readIds(context, "amazon")).ids).toEqual(["a", "b", "c"]);
  });

  it("reads a source whose retained declaration has no method", async () => {
    const context = await boot(ABC("youtube"), { declared: ["youtube"] });
    expect((await readIds(context, "youtube")).ids).toEqual(["a", "b", "c"]);
  });

  it("keeps a token to its own source", async () => {
    const context = await boot(ABC("amazon"));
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
    const context = await boot(ABC("amazon"));
    const { token } = await readIds(context, "amazon");
    const canonical = "https://registry.pdpp.dev/sources/amazon";
    const response = await read(context, token, `?source=${canonical}`);
    expect(response.status, await response.clone().text()).toBe(200);
    expect((await mint(context, canonical)).status).toBe(200);
  });

  it("refuses the mint for a source no device has synced", async () => {
    const context = await boot(ABC("amazon"));
    expect((await mint(context, "spotify")).status).toBe(404);
  });

  it("reads each of two held sources as its own records, never the other's", async () => {
    const context = await boot({
      amazon: ["a", "b"],
      youtube: ["x", "y", "z"],
    });
    const amazon = await readIds(context, "amazon");
    const youtube = await readIds(context, "youtube");
    expect(amazon.ids).toEqual(["a", "b"]);
    expect(youtube.ids).toEqual(["x", "y", "z"]);
    const crossed = await read(context, amazon.token, "?source=youtube");
    expect(crossed.status).toBe(403);
  });

  it("serves nothing on an account that is not switched", async () => {
    const context = await boot(ABC("amazon"), { switched: false });
    expect((await mint(context, "amazon")).status).toBe(404);
    expect((await mint(context, "fixture-source")).status).toBe(200);
  });
});

describe("a registered connection outranks held data for the same source", () => {
  const YOUTUBE = "https://registry.pdpp.dev/sources/youtube";

  it("reads the data its connector holds when this boot has no method for it", async () => {
    const first = await boot(ABC("youtube"), { methods: ["youtube"] });
    await registerTestConnection(
      first.app,
      first.devToken,
      first.serverOwner!,
      YOUTUBE,
      "youtube",
    );
    expect((await readIds(first, "youtube")).ids).toEqual(["a", "b", "c"]);
    contexts.splice(contexts.indexOf(first), 1);
    await first.cleanup();

    // Same storage, but the connector that registered `youtube` is gone and
    // only a method-less declaration remains. The registration still names it.
    const second = await boot(
      {},
      { session: first.session, declared: ["youtube"] },
    );
    expect((await readIds(second, "youtube")).ids).toEqual(["a", "b", "c"]);
  });

  it("does not resurrect a connection the owner deleted", async () => {
    const context = await boot(ABC("youtube"), { methods: ["youtube"] });
    const token = await registerTestConnection(
      context.app,
      context.devToken,
      context.serverOwner!,
      YOUTUBE,
      "youtube",
    );
    expect((await readIds(context, "youtube")).ids).toEqual(["a", "b", "c"]);
    const deleted = await context.app.request(
      `/pdpp/connections/${encodeURIComponent(legacyTestConnectionId(context.serverOwner!, YOUTUBE))}`,
      { method: "DELETE", headers: { authorization: `Bearer ${token}` } },
    );
    expect(deleted.status, await deleted.clone().text()).toBe(200);
    // The method is still configured, so the mint is unchanged; the held
    // handle the deleted connection names does not serve the source again.
    const minted = await mint(context, "youtube");
    expect(minted.status).toBe(200);
    const { access_token } = (await minted.json()) as { access_token: string };
    const response = await read(context, access_token, "?source=youtube");
    expect(response.status).toBe(404);
  });
});

describe("a switched owner reads the blobs of a source no connector method here covers", () => {
  const PHOTO = new Uint8Array([1, 2, 3, 4]);
  const CLIP = new Uint8Array([9, 8, 7]);
  const media: Media = {
    blobs: { instagram: { a: PHOTO }, youtube: { x: CLIP } },
  };
  const held = { instagram: ["a"], youtube: ["x"] };

  // spec-core §8 "Get a blob": `instance_id` is required; a held source's
  // instance is `<connector>:<owner>`.
  const blob = (
    context: ServerContext,
    token: string,
    bytes: Uint8Array,
    source: string,
  ) =>
    context.app.request(
      `/v1/blobs/${blobIdOf(bytes)}?instance_id=${encodeURIComponent(
        `${source}:${context.serverOwner!.toLowerCase()}`,
      )}`,
      { headers: { authorization: `Bearer ${token}` } },
    );

  it("returns a held source's own bytes to a token for that source", async () => {
    const context = await boot(held, { media });
    const instagram = (await readIds(context, "instagram")).token;
    const response = await blob(context, instagram, PHOTO, "instagram");
    expect(response.status, await response.clone().text()).toBe(200);
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(PHOTO);
    const youtube = (await readIds(context, "youtube")).token;
    expect(
      new Uint8Array(
        await (await blob(context, youtube, CLIP, "youtube")).arrayBuffer(),
      ),
    ).toEqual(CLIP);
  });

  it("refuses another source's blob, whichever source the token names", async () => {
    const context = await boot(held, { media });
    const instagram = (await readIds(context, "instagram")).token;
    for (const source of ["instagram", "youtube"]) {
      const crossed = await blob(context, instagram, CLIP, source);
      expect(crossed.status).toBe(404);
      expect((await crossed.json()).error.code).toBe("blob_not_found");
    }
  });

  it("refuses the blob of a record a later run removed", async () => {
    const context = await boot(held, {
      media: { ...media, removed: { instagram: ["a"] } },
    });
    const instagram = (await mint(context, "instagram")).clone();
    expect(instagram.status).toBe(200);
    const { access_token } = (await instagram.json()) as {
      access_token: string;
    };
    expect((await blob(context, access_token, PHOTO, "instagram")).status).toBe(
      404,
    );
  });

  it("serves nothing on an account that is not switched", async () => {
    const context = await boot(held, { media, switched: false });
    const { access_token } = (await (
      await mint(context, "fixture-source")
    ).json()) as { access_token: string };
    // The account's mode is not known to be switched, so the stream-sync
    // database is not consulted and the blob is refused.
    expect((await blob(context, access_token, PHOTO, "instagram")).status).toBe(
      503,
    );
  });
});
