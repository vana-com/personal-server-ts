import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
/**
 * A switched owner reads a source whose data arrived from another device, on a
 * REAL bootstrapped Node server that has no connector method for it: the source
 * page's own calls, `POST /pdpp/v1/owner/token {source_id}` then
 * `GET /v1/streams/:stream/records?source=`. The stream-sync database is the
 * only store, so what it holds is readable whichever device collected it.
 */
import Database from "better-sqlite3";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createMemoryModeRecordStore } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { createStreamSyncKeyPorts } from "../../core/src/stream-sync/crypto.js";
import { computeS256Challenge } from "@opendatalabs/personal-server-ts-core/pdpp";
import { remoteFixture } from "./localdb/apply-fixture.test-utils.js";
import {
  legacyTestConnectionId,
  registerTestConnection,
} from "./pdpp/test-connections.js";
import { createServer, type ServerContext } from "./bootstrap.js";
import { createSqliteRecordStore } from "./storage/pdpp-records-sqlite-store.js";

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
  const keys = createStreamSyncKeyPorts(signature);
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
    clients?: { clientId: string; redirectUris: string[] }[];
    /** The source a method collects for, when its name is not the method's. */
    sourceOf?: Record<string, string>;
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
        : `https://registry.pdpp.dev/sources/${options.sourceOf?.[key] ?? key}`;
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
      pdpp: {
        enabled: true,
        declarationPaths,
        methods,
        ...(options.clients && { clients: options.clients }),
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

/** The product's own introspection of `token`, asked with an owner bearer as the co-located RS. */
async function introspect(context: ServerContext, caller: string, token: string) {
  const response = await context.app.request("/pdpp/v1/introspect", {
    method: "POST",
    headers: {
      authorization: `Bearer ${caller}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ token }).toString(),
  });
  return {
    status: response.status,
    body: (await response.json()) as {
      active?: boolean;
      pdpp_token_kind?: string;
      source_id?: string;
      pdpp_instance_bindings?: {
        source_id: string;
        instance_id: string;
        rs_instance: string;
      }[];
    },
  };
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

  // spec-core §8 (L2014): for an owner token, an instance with no binding is
  // outside the owner scope. The held instance the read serves is bound, and
  // every binding names an instance the read serves.
  it("binds in introspection the held instance an owner token reads", async () => {
    const context = await boot(ABC("amazon"));
    const { token, ids } = await readIds(context, "amazon");
    expect(ids).toEqual(["a", "b", "c"]);
    const served = (await (
      await read(context, token, "?source=amazon")
    ).json()) as { data: { instance_id: string }[] };
    const source = "https://registry.pdpp.dev/sources/amazon";
    const instance = `amazon:${context.serverOwner!.toLowerCase()}`;
    const { status, body } = await introspect(context, token, token);
    expect(status).toBe(200);
    expect(body).toMatchObject({
      active: true,
      pdpp_token_kind: "owner",
      source_id: source,
      pdpp_instance_bindings: [
        { source_id: source, instance_id: instance, rs_instance: instance },
      ],
    });
    expect(new Set(served.data.map((row) => row.instance_id))).toEqual(
      new Set([instance]),
    );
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

// spec-core §8 (L2014): a held instance never reaches a client, and the AS
// returns pdpp_instance_bindings to the RS only. The "403 grant_invalid for a
// handle with no binding" arm cannot arise for a held instance: consent offers
// only registered connections (`inventoryFor`, records-bootstrap.ts) and the
// review refuses a source with none (`scopedOwnerCoversSnapshot`,
// pdpp-auth.ts), so no client grant can name a held handle. The read refuses
// before any grant lookup instead: 400 on a list scoped to it, 404 on a record.
describe("a client never reaches a held instance", () => {
  const REDIRECT = "https://app.example.com/callback";
  const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const YOUTUBE = "https://registry.pdpp.dev/sources/youtube";
  const AMAZON = "https://registry.pdpp.dev/sources/amazon";
  const CLIENTS = [{ clientId: "held_probe", redirectUris: [REDIRECT] }];

  function authorize(context: ServerContext, owner: string, source: string) {
    return context.app.request("/pdpp/v1/authorize", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${owner}`,
      },
      body: JSON.stringify({
        client_id: "held_probe",
        redirect_uri: REDIRECT,
        state: "s",
        code_challenge: computeS256Challenge(VERIFIER),
        code_challenge_method: "S256",
        client_display: { name: "Held probe" },
        authorization_details: [
          {
            type: "https://pdpp.dev/data-access",
            source: { id: source },
            purpose_code: "https://pdpp.dev/purpose/personalization",
            access_mode: "continuous",
            streams: [{ name: "items", fields: ["*"] }],
          },
        ],
      }),
    });
  }

  function review(context: ServerContext, owner: string, session: string) {
    return context.app.request(`/pdpp/v1/authorize/${session}/review`, {
      headers: { authorization: `Bearer ${owner}` },
    });
  }

  it("offers a client no consent to a held-only source", async () => {
    const context = await boot(ABC("amazon"), {
      declared: ["amazon"],
      clients: CLIENTS,
    });
    const { token } = await readIds(context, AMAZON);
    const authorized = await authorize(context, token, AMAZON);
    expect(authorized.status).toBe(201);
    const { session_id } = (await authorized.json()) as { session_id: string };
    const reviewed = await review(context, token, session_id);
    expect(reviewed.status).toBe(403);
    expect(await reviewed.json()).toMatchObject({ error: "access_denied" });
  });

  it("binds a client grant beside held data to its registered instance only, and only for the RS", async () => {
    const context = await boot(
      { ...ABC("youtube"), ...ABC("amazon") },
      { methods: ["youtube"], clients: CLIENTS },
    );
    await registerTestConnection(
      context.app,
      context.devToken,
      context.serverOwner!,
      YOUTUBE,
      "youtube",
    );
    const { token } = await readIds(context, YOUTUBE);
    const authorized = await authorize(context, token, YOUTUBE);
    expect(authorized.status).toBe(201);
    const { session_id } = (await authorized.json()) as { session_id: string };
    const reviewed = await review(context, token, session_id);
    expect(reviewed.status).toBe(200);
    const { review: shown } = (await reviewed.json()) as {
      review: { review_digest: string };
    };
    const approved = await context.app.request(
      `/pdpp/v1/authorize/${session_id}/approve`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ review_digest: shown.review_digest }),
      },
    );
    expect(approved.status).toBe(200);
    const { redirect_uri } = (await approved.json()) as { redirect_uri: string };
    const issued = await context.app.request("/pdpp/v1/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: new URL(redirect_uri).searchParams.get("code")!,
        client_id: "held_probe",
        redirect_uri: REDIRECT,
        code_verifier: VERIFIER,
      }).toString(),
    });
    expect(issued.status).toBe(200);
    const tokenBody = (await issued.json()) as Record<string, unknown>;
    // The client is never given the bindings (spec-core §8, L2014).
    expect(tokenBody).not.toHaveProperty("pdpp_instance_bindings");
    const client = tokenBody.access_token as string;
    expect((await introspect(context, client, client)).status).toBe(401);

    const held = `amazon:${context.serverOwner!.toLowerCase()}`;
    const { body } = await introspect(context, token, client);
    expect(body.pdpp_token_kind).toBe("client");
    const bound = body.pdpp_instance_bindings ?? [];
    expect(bound.length).toBeGreaterThan(0);
    for (const binding of bound) {
      expect(binding.source_id).toBe(YOUTUBE);
      expect(binding.rs_instance).not.toBe(held);
    }

    const listed = await read(context, client, "");
    expect(listed.status).toBe(200);
    const rows = ((await listed.json()) as { data: { instance_id: string }[] })
      .data;
    expect(rows.length).toBe(3);
    const handles = new Set(bound.map((binding) => binding.instance_id));
    for (const row of rows) expect(handles.has(row.instance_id)).toBe(true);
    for (const query of [
      `?instance_id=${encodeURIComponent(held)}`,
      `?source=${encodeURIComponent(AMAZON)}`,
    ]) {
      expect((await read(context, client, query)).status).toBe(400);
    }
    const single = await context.app.request(
      `/v1/streams/items/records/a?instance_id=${encodeURIComponent(held)}`,
      { headers: { authorization: `Bearer ${client}` } },
    );
    expect(single.status).toBe(404);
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
    // No binding names the instance the owner deleted (spec-core §8, L2014).
    const { body } = await introspect(context, access_token, access_token);
    expect(body.active).toBe(true);
    expect(body.pdpp_instance_bindings).toEqual([]);
  });

  // A source's registered connections, the legacy handle and one under its
  // own id, both read the held data of the method they name. Deleting them
  // must not let that data's held handle serve it again, to the read or in
  // introspection.
  it("does not resurrect held data when the owner deletes a connection with its own id", async () => {
    // The youtube-browser method collects for youtube, so its held handle,
    // `youtube-browser:<owner>`, is not the legacy one boot registers.
    const context = await boot(ABC("youtube-browser"), {
      methods: ["youtube-browser"],
      sourceOf: { "youtube-browser": "youtube" },
    });
    const owner = await registerTestConnection(
      context.app,
      context.devToken,
      context.serverOwner!,
      YOUTUBE,
      "youtube-browser",
    );
    const connection = "conn_123e4567-e89b-42d3-a456-426614174000";
    const registered = await context.app.request(
      `/pdpp/connections/${connection}`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${owner}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          source_id: YOUTUBE,
          method_id: "youtube-browser",
          label: "Personal",
        }),
      },
    );
    expect(registered.status, await registered.clone().text()).toBe(200);
    for (const instance of [
      legacyTestConnectionId(context.serverOwner!, YOUTUBE),
      connection,
    ]) {
      const deleted = await context.app.request(
        `/pdpp/connections/${encodeURIComponent(instance)}`,
        { method: "DELETE", headers: { authorization: `Bearer ${owner}` } },
      );
      expect(deleted.status, await deleted.clone().text()).toBe(200);
    }
    // The data the owner deleted is not served again under the held handle,
    // and no binding names that handle (spec-core §8, L2014).
    const again = await mint(context, YOUTUBE);
    expect(again.status, await again.clone().text()).toBe(200);
    const { access_token } = (await again.json()) as { access_token: string };
    const response = await read(
      context,
      access_token,
      `?source=${encodeURIComponent(YOUTUBE)}`,
    );
    expect(response.status, await response.clone().text()).toBe(404);
    const { body } = await introspect(context, access_token, access_token);
    expect(body.active).toBe(true);
    expect(body.pdpp_instance_bindings).toEqual([]);
  })
  // What the owner deleted stays deleted when this device no longer
  // configures the method: the held connector then resolves to its canonical
  // source, not the one the deleted connections named.
  // Deleting one connection stops only what it served: another connection
  // of the same connector, still registered, keeps serving its data, before
  // and after a restart.
  it("keeps serving a connector's other connection after one is deleted", async () => {
    const options = {
      methods: ["youtube-browser"],
      sourceOf: { "youtube-browser": "youtube" },
    };
    const first = await boot(ABC("youtube-browser"), options);
    const owner = await registerTestConnection(
      first.app,
      first.devToken,
      first.serverOwner!,
      YOUTUBE,
      "youtube-browser",
    );
    const [kept, removed] = [
      "conn_123e4567-e89b-42d3-a456-426614174000",
      "conn_223e4567-e89b-42d3-a456-426614174000",
    ];
    for (const connection of [kept, removed]) {
      const registered = await first.app.request(
        `/pdpp/connections/${connection}`,
        {
          method: "PUT",
          headers: {
            authorization: `Bearer ${owner}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            source_id: YOUTUBE,
            method_id: "youtube-browser",
            label: connection,
          }),
        },
      );
      expect(registered.status, await registered.clone().text()).toBe(200);
    }
    for (const instance of [
      legacyTestConnectionId(first.serverOwner!, YOUTUBE),
      removed,
    ]) {
      const deleted = await first.app.request(
        `/pdpp/connections/${encodeURIComponent(instance)}`,
        { method: "DELETE", headers: { authorization: `Bearer ${owner}` } },
      );
      expect(deleted.status, await deleted.clone().text()).toBe(200);
    }
    const servedBy = async (context: ServerContext) => {
      const minted = await mint(context, YOUTUBE);
      expect(minted.status, await minted.clone().text()).toBe(200);
      const { access_token } = (await minted.json()) as {
        access_token: string;
      };
      const response = await read(
        context,
        access_token,
        `?source=${encodeURIComponent(YOUTUBE)}&order=asc`,
      );
      expect(response.status, await response.clone().text()).toBe(200);
      const body = (await response.json()) as {
        data: { id: string; instance_id: string }[];
      };
      const { body: introspected } = await introspect(
        context,
        access_token,
        access_token,
      );
      return {
        rows: body.data.map((row) => `${row.instance_id}/${row.id}`),
        bindings: (introspected.pdpp_instance_bindings ?? []).map(
          (binding) => binding.instance_id,
        ),
      };
    };
    const expected = {
      rows: ["a", "b", "c"].map((id) => `${kept}/${id}`),
      bindings: [kept],
    };
    expect(await servedBy(first)).toEqual(expected);
    contexts.splice(contexts.indexOf(first), 1);
    await first.cleanup();
    const context = await boot({}, { session: first.session, ...options });
    expect(await servedBy(context)).toEqual(expected);
  });

  it("does not resurrect deleted held data after a restart without the method", async () => {
    const first = await boot(ABC("youtube-browser"), {
      methods: ["youtube-browser"],
      sourceOf: { "youtube-browser": "youtube" },
    });
    const owner = await registerTestConnection(
      first.app,
      first.devToken,
      first.serverOwner!,
      YOUTUBE,
      "youtube-browser",
    );
    const connection = "conn_123e4567-e89b-42d3-a456-426614174000";
    const registered = await first.app.request(
      `/pdpp/connections/${connection}`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${owner}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          source_id: YOUTUBE,
          method_id: "youtube-browser",
          label: "Personal",
        }),
      },
    );
    expect(registered.status, await registered.clone().text()).toBe(200);
    for (const instance of [
      legacyTestConnectionId(first.serverOwner!, YOUTUBE),
      connection,
    ]) {
      const deleted = await first.app.request(
        `/pdpp/connections/${encodeURIComponent(instance)}`,
        { method: "DELETE", headers: { authorization: `Bearer ${owner}` } },
      );
      expect(deleted.status, await deleted.clone().text()).toBe(200);
    }
    contexts.splice(contexts.indexOf(first), 1);
    await first.cleanup();
    const context = await boot({}, { session: first.session });
    // The held connector now resolves to its canonical source. Its data was
    // deleted, so no held instance serves it: the mint is refused as for a
    // source no device has synced, and no token reads or binds it.
    const again = await mint(context, "youtube-browser");
    expect(again.status, await again.clone().text()).toBe(404);
  });

  // Boot registers the legacy handle for a source with one method and no live
  // connection. A connection the owner deleted that read that method's data
  // is not brought back that way. The deleted connection is seeded through
  // the store, as an earlier configuration with two methods for the source
  // (where boot registers no legacy handle) or a replica leaves it; the
  // connections route itself registers only under one active method.
  it("does not register the legacy handle over a connection the owner deleted", async () => {
    const first = await boot(ABC("youtube-browser"));
    contexts.splice(contexts.indexOf(first), 1);
    await first.cleanup();
    const db = new Database(join(first.session.root, "index.db"));
    try {
      const store = createSqliteRecordStore(db);
      const connection = "conn_123e4567-e89b-42d3-a456-426614174000";
      store.registerConnection({
        instance: connection,
        sourceId: YOUTUBE,
        method: "youtube-browser",
        label: "Personal",
      });
      store.deleteConnection(connection);
    } finally {
      db.close();
    }
    const context = await boot(
      {},
      {
        session: first.session,
        methods: ["youtube-browser"],
        sourceOf: { "youtube-browser": "youtube" },
      },
    );
    const again = await mint(context, YOUTUBE);
    expect(again.status, await again.clone().text()).toBe(200);
    const { access_token } = (await again.json()) as { access_token: string };
    const response = await read(
      context,
      access_token,
      `?source=${encodeURIComponent(YOUTUBE)}`,
    );
    expect(response.status, await response.clone().text()).toBe(404);
    const { body } = await introspect(context, access_token, access_token);
    expect(body.active).toBe(true);
    expect(body.pdpp_instance_bindings).toEqual([]);
  });
;
;
;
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
