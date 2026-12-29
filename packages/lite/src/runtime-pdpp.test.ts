import { once } from "node:events";
import { createServer } from "node:http";
import { IDBFactory } from "fake-indexeddb";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  computeS256Challenge,
  PDPP_DATA_ACCESS_TYPE,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import {
  buildWeb3SignedHeader,
  createTestWallet,
  endRequest,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  createMemoryStreamSyncBlobs,
  createMemoryStreamSyncRegistry,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { privateKeyToAccount } from "viem/accounts";
import { openBetterSqlite3 } from "../../server/src/localdb/better-sqlite3-driver.js";
import { testStampClock } from "../../core/src/test-utils/stamp-clock.js";
import { DEFAULTS } from "../../core/src/schemas/server-config.js";
import { createIndexedDbPsLiteRuntime } from "./browser-runtime.js";
import { LITE_DEFAULT_GRANT_LIFETIME_SECONDS } from "./pdpp.js";
import type {
  LitePdppPersistence,
  LitePdppStoredState,
} from "./pdpp-persistence.js";
import { createCursorSeal } from "../../core/src/api/pdpp-cursor-seal.js";
import { PDPP_VERSION } from "../../core/src/pdpp-version.js";
import {
  createBearerTokenPsLiteAuth,
  createPsLiteRuntime,
  type PsLiteRuntime,
} from "./runtime.js";
import {
  createMemoryPsLiteTokenStore,
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStorage,
} from "./test-support/memory.js";
import {
  decodeDataFrame,
  encodeDataFrame,
  startPsLiteRelayClient,
  type PsLiteRelayWebSocket,
} from "./relay.js";

const OWNER = createTestWallet(53);
const LOCAL = "https://configured.example";
const PUBLIC = "https://pdpp-journey.relay.example";
const AS = "/pdpp/v1";
const CLIENT = "https://client.example/metadata";
const REDIRECT = "https://client.example/complete";
const SOURCE = "https://registry.pdpp.dev/sources/spotify";
const INSTANCE = "spotify-owner-1";
const VERIFIER = "the-pdpp-test-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
const EMITTED_AT = "2026-10-01T12:00:00Z";
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aNdcAAAAASUVORK5CYII=",
  "base64",
);
const RECORDS = "/v1/streams/tracks/records";
const DECLARATION = JSON.stringify({
  source_id: SOURCE,
  source_kind: "connector",
  version: "1",
  display: { name: "Spotify" },
  streams: [
    {
      name: "tracks",
      fields: ["id", "title", "private_note", "blob_ref", "played_at"],
      required_fields: ["id"],
      primary_key: ["id"],
      consent_time_field: "played_at",
      schema: {
        type: "object",
        required: ["id"],
        properties: {
          id: { type: "string" },
          title: { type: "string" },
          private_note: { type: "string" },
          blob_ref: { type: "object" },
          played_at: { type: "string", format: "date-time" },
        },
      },
    },
  ],
});
const SOURCES = [
  { declaration: DECLARATION, instanceId: INSTANCE, method: "spotify" },
];
type Call = (path: string, init?: RequestInit) => Promise<Response>;
const auth = (token: string) => ({
  Authorization: `Bearer ${token}`,
  "PDPP-Version": "0.1",
});
const post = (call: Call, path: string, data: object, token?: string) =>
  call(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(token && auth(token)) },
    body: JSON.stringify(data),
  });
const form = (call: Call, path: string, data: Record<string, string>) =>
  call(path, {
    method: "POST",
    body: new URLSearchParams(data),
  });

async function signed(
  call: Call,
  origin: string,
  path: string,
  data?: object,
  wallet = OWNER,
) {
  const body = data ? JSON.stringify(data) : undefined;
  const method = data ? "POST" : "GET";
  const header = await buildWeb3SignedHeader({
    wallet,
    method,
    aud: origin,
    uri: path,
    body: body ? new TextEncoder().encode(body) : undefined,
  });
  return call(path, {
    method,
    headers: {
      Authorization: header,
      ...(body && { "Content-Type": "application/json" }),
    },
    body,
  });
}

type Body = Record<string, any>;

async function json(response: Promise<Response>, status = 200): Promise<Body> {
  const res = await response;
  const body = await res.json();
  expect(res.status, JSON.stringify(body)).toBe(status);
  return body;
}

async function ownerToken(call: Call, origin: string, source = SOURCE) {
  const body = await json(
    signed(call, origin, `${AS}/owner/token`, { source_id: source }),
  );
  expect(body).toMatchObject({ token_type: "Bearer", expires_in: 900 });
  return String(body.access_token);
}

async function authorize(
  call: Call,
  token: string,
  redirect = REDIRECT,
  source = SOURCE,
  stream = "tracks",
) {
  return post(
    call,
    `${AS}/authorize`,
    {
      client_id: CLIENT,
      redirect_uri: redirect,
      response_type: "code",
      state: "correlation",
      code_challenge: computeS256Challenge(VERIFIER),
      code_challenge_method: "S256",
      authorization_details: [
        {
          type: PDPP_DATA_ACCESS_TYPE,
          source: { id: source },
          purpose_code: "https://pdpp.dev/purpose/personalization",
          access_mode: "continuous",
          streams: [{ name: stream, fields: ["*"] }],
        },
      ],
    },
    token,
  );
}

async function approve(
  call: Call,
  token: string,
  id: string,
  stream = "tracks",
  fields = ["title", "blob_ref"],
) {
  const query = new URLSearchParams(
    fields.map((field) => [`field[${stream}]`, field]),
  );
  const { review } = await json(
    call(`${AS}/authorize/${id}/review?${query}`, { headers: auth(token) }),
  );
  const issued = await json(
    post(
      call,
      `${AS}/authorize/${id}/approve`,
      {
        review_digest: review.review_digest,
        owner_choices: { fields: { [stream]: fields } },
      },
      token,
    ),
  );
  const redirect = new URL(issued.redirect_uri);
  expect(redirect.searchParams.get("state")).toBe("correlation");
  return {
    code: redirect.searchParams.get("code")!,
    grantId: String(issued.grant_id),
  };
}

function redeem(call: Call, code: string, verifier = VERIFIER) {
  return form(call, `${AS}/token`, {
    grant_type: "authorization_code",
    client_id: CLIENT,
    redirect_uri: REDIRECT,
    code,
    code_verifier: verifier,
  });
}

function refresh(call: Call, refreshToken: string) {
  return form(call, `${AS}/token`, {
    grant_type: "refresh_token",
    client_id: CLIENT,
    refresh_token: refreshToken,
  });
}

function direct(runtime: PsLiteRuntime): Call {
  return (path, init) => runtime.fetch(new Request(LOCAL + path, init));
}

/** Real loopback HTTP with the production relay framing and bridge. TLS and
 * the remote relay process are replaced by a local plaintext socket fixture. */
async function relayHttp(runtime: PsLiteRuntime) {
  type Pending = { body: Buffer[]; finish(bytes: Buffer): void };
  const pending = new Map<number, Pending>();
  const socket: PsLiteRelayWebSocket = {
    binaryType: "arraybuffer",
    OPEN: 1,
    CONNECTING: 0,
    readyState: 1,
    onopen: null,
    onmessage: null,
    onclose: null,
    onerror: null,
    close() {},
    send(message) {
      if (typeof message === "string") {
        const notice = JSON.parse(message);
        if (notice.type === "stream.close") {
          const request = pending.get(notice.streamId);
          if (request) {
            pending.delete(notice.streamId);
            request.finish(Buffer.concat(request.body));
          }
        }
        return;
      }
      const frame = decodeDataFrame(message);
      if (frame)
        pending.get(frame.streamId)?.body.push(Buffer.from(frame.payload));
    },
  };
  const relay = startPsLiteRelayClient({
    sessionId: "pdpp-journey",
    publicSuffix: "relay.example",
    origin: LOCAL,
    runtime,
    heartbeatIntervalMs: 60_000,
    webSocketFactory: () => socket,
    tls: {
      createStream: () => ({
        processTls: (payload) => ({
          plaintext: payload,
          tls: new Uint8Array(),
        }),
        writePlaintext: (payload) => ({
          plaintext: new Uint8Array(),
          tls: payload,
        }),
        close() {},
      }),
    },
  });
  socket.onopen?.();
  let stream = 0;
  const http = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const id = ++stream;
    pending.set(id, {
      body: [],
      finish(bytes) {
        const split = bytes.indexOf("\r\n\r\n");
        const [status, ...rest] = bytes
          .subarray(0, split)
          .toString("utf8")
          .split("\r\n");
        const headers = Object.fromEntries(
          rest.map((line) => {
            const separator = line.indexOf(":");
            return [line.slice(0, separator), line.slice(separator + 1).trim()];
          }),
        );
        res.writeHead(Number(status.split(" ")[1]), headers);
        res.end(bytes.subarray(split + 4));
      },
    });
    const headers = { ...req.headers, "content-length": body.length };
    const head = [
      `${req.method} ${req.url} HTTP/1.1`,
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      "",
      "",
    ].join("\r\n");
    socket.onmessage?.({
      data: JSON.stringify({ type: "stream.open", streamId: id }),
    });
    socket.onmessage?.({
      data: encodeDataFrame(id, Buffer.concat([Buffer.from(head), body])),
    });
  });
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  const address = http.address();
  if (!address || typeof address === "string")
    throw new Error("No loopback listener");
  return {
    call: ((path, init) =>
      fetch(`http://127.0.0.1:${address.port}${path}`, init)) satisfies Call,
    async close() {
      relay.close();
      http.closeAllConnections();
      await new Promise<void>((resolve) => http.close(() => resolve()));
    },
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("PDPP Core on PS Lite", () => {
  it("serves published connector records through a narrowed PDPP grant", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const ownerAccount = privateKeyToAccount(OWNER.privateKey);
    const stream = "top_artists";
    const youtubeSource = "https://registry.pdpp.dev/sources/youtube";
    const connectors = [
      {
        connector: "spotify",
        sourceId: SOURCE,
        streams: [
          {
            name: stream,
            primaryKey: ["id", "time_range"],
            optional: ["name", "genres"],
          },
          { name: "profile", primaryKey: ["id"], optional: ["name", "bio"] },
        ],
      },
      {
        connector: "youtube",
        sourceId: youtubeSource,
        streams: [
          { name: "profile", primaryKey: ["id"], optional: ["name", "bio"] },
        ],
      },
    ];
    const instanceId = `spotify:${OWNER.address.toLowerCase()}`;
    const boot = await createIndexedDbPsLiteRuntime({
      dbName: "pdpp-stream-sync-journey",
      ownerAddress: OWNER.address,
      ownerSignature: await signOwnerMasterKey(ownerAccount),
      ownerSyncSigner: {
        address: OWNER.address,
        signMessage: (message) => ownerAccount.signMessage({ message }),
        signAddData: async () => "0x00",
        signLineageAttestation: async () => "0x00",
      },
      active: true,
      runtimeOrigin: LOCAL,
      configDefaults: { sync: { enabled: false } },
      localDb: { openDriver: () => openBetterSqlite3(":memory:") },
      streamSyncRegistry: createMemoryStreamSyncRegistry(),
      streamSyncBlobs: createMemoryStreamSyncBlobs(),
      streamSyncStampClock: testStampClock(() => Date.now()),
      streamSyncSourceStreams: connectors.map(
        ({ connector, sourceId, streams }) => ({
          connector,
          sourceId,
          streams: streams.map(({ name }) => name),
        }),
      ),
      streamSyncDeclarations: (digest) => {
        const fixture = connectors.find(
          ({ connector }) => connector === digest,
        );
        if (!fixture) return undefined;
        return {
          connector: fixture.connector,
          version: "1",
          streams: fixture.streams.map(({ name, primaryKey }) => ({
            name,
            primaryKey,
            semantics: "mutable_state",
            coverageStrategy: "full_inventory",
          })),
        };
      },
      pdpp: {
        sources: connectors.map(({ connector, sourceId, streams }) => ({
          instanceId: `${connector}:${OWNER.address.toLowerCase()}`,
          declaration: JSON.stringify({
            source_id: sourceId,
            source_kind: "connector",
            version: "1",
            display: { name: connector },
            streams: streams.map(({ name, primaryKey, optional }) => ({
              name,
              fields: [...primaryKey, ...optional],
              required_fields: primaryKey,
              primary_key: primaryKey,
              semantics: "mutable_state",
            })),
          }),
        })),
        clients: [{ client_id: CLIENT, redirect_uris: [REDIRECT] }],
      },
    });
    try {
      await boot.accountModeAuthority.submitEvidence({
        owner: OWNER.address,
        state: "on",
      });
      const { streamSyncIntake: intake } = boot;
      if (!intake || !boot.getLocalSync) throw new Error("Missing stream sync");
      const local = await boot.getLocalSync();
      async function collect(
        connector: string,
        name: string,
        records: Record<string, unknown>[],
      ) {
        if (!intake) throw new Error("Missing stream intake");
        const run = crypto.randomUUID();
        await intake.begin(run, {
          connector,
          artifactDigest: connector,
          join: true,
          owner: { address: OWNER.address, leaseId: null },
          observedAt: Date.now(),
        });
        await intake.batch(run, {
          batch: 0,
          records: records.map((data) => ({ stream: name, data })),
        });
        await intake.end(
          run,
          endRequest({ lastBatch: 0, live: [name], provenFullStreams: [name] }),
        );
        await local.cycle({ connections: [controlScope(connector, "")] });
      }
      const record = {
        id: "a%41",
        time_range: "short_term",
        name: "Artist",
        genres: ["rock"],
      };
      const otherArtist = { ...record, id: "b", name: "Another Artist" };
      const youtubeProfile = {
        id: "youtube-account",
        name: "YouTube User",
        bio: "YT private",
      };
      const spotifyProfile = {
        id: "spotify-account",
        name: "Spotify User",
        bio: "Spotify private",
      };
      await collect("spotify", stream, [record, otherArtist]);
      await collect("spotify", "profile", [spotifyProfile]);
      await collect("youtube", "profile", [youtubeProfile]);
      const view = await local.resolver.resolve({
        scope: "pdpp.spotify.top_artists",
        connection: null,
        cursor: null,
        legacyFile: false,
        isOwnerView: true,
        requireComplete: true,
      });
      if (view.kind !== "view")
        throw new Error(`Expected published records, got ${view.kind}`);
      expect((await new Response(view.body).json()).data.records).toEqual(
        expect.arrayContaining([record, otherArtist]),
      );

      const call = direct(boot.runtime);
      async function grant(source: string, name: string) {
        const owner = await ownerToken(call, LOCAL, source);
        const { session_id: session } = await json(
          authorize(call, owner, REDIRECT, source, name),
          201,
        );
        const { code, grantId } = await approve(call, owner, session, name, [
          "name",
        ]);
        const { access_token: access } = await json(redeem(call, code));
        return { headers: auth(access), owner, grantId };
      }

      const { headers } = await grant(SOURCE, stream);
      const list = `/v1/streams/${stream}/records`;
      const key = JSON.stringify([record.id, record.time_range]);
      const recordPath = `${list}/${encodeURIComponent(key)}`;
      expect((await json(call("/v1/streams", { headers }))).data).toMatchObject(
        [{ name: stream, record_count: 2 }],
      );
      const metadata = await json(call(`/v1/streams/${stream}`, { headers }));
      expect(metadata).toMatchObject({
        object: "stream_metadata",
        name: stream,
      });
      expect(Object.keys(metadata.schema.properties)).toEqual(
        expect.arrayContaining(["name"]),
      );
      expect(metadata.schema.properties).not.toHaveProperty("genres");
      expect(
        await json(call(`/v1/streams/${stream}/metadata`, { headers })),
      ).toEqual(metadata);

      const first = await json(call(`${list}?order=asc&limit=1`, { headers }));
      expect(first.has_more).toBe(true);
      const item = first.data[0];
      expect(item).toMatchObject({ id: key, data: { name: "Artist" } });
      expect(item.data).not.toHaveProperty("genres");
      expect(item).not.toHaveProperty("emitted_at");
      const second = await json(
        call(
          `${list}?order=asc&limit=1&cursor=${encodeURIComponent(first.next_cursor)}`,
          { headers },
        ),
      );
      expect(second.has_more).toBe(false);
      expect(second.data).toMatchObject([
        {
          id: JSON.stringify(["b", "short_term"]),
          data: { name: "Another Artist" },
        },
      ]);
      expect(await json(call(recordPath, { headers }))).toEqual(item);
      expect(
        await json(call(`${list}?order=asc&fields=name`, { headers })),
      ).toMatchObject({
        data: [
          { data: { name: "Artist" } },
          { data: { name: "Another Artist" } },
        ],
      });
      await json(call(`${list}?fields=genres`, { headers }), 403);

      const initial = await json(
        call(`${list}?order=asc&changes_since=beginning`, { headers }),
      );
      expect(initial.data).toEqual([item, ...second.data]);
      expect(initial.next_changes_since).toEqual(expect.any(String));
      const syncPath = `${list}?order=asc&changes_since=${encodeURIComponent(initial.next_changes_since)}`;
      expect((await json(call(syncPath, { headers }))).data).toEqual([]);
      const newArtist = { ...record, id: "c", name: "New Artist" };
      await collect("spotify", stream, [record, otherArtist, newArtist]);
      // Publishing compacts the journal. Core expires a session whose older
      // horizon cannot be reconstructed, and a fresh sync reads current rows.
      expect(await json(call(syncPath, { headers }), 410)).toMatchObject({
        error: { code: "cursor_expired" },
      });
      const restarted = await json(
        call(`${list}?order=asc&changes_since=beginning`, { headers }),
      );
      expect(restarted.data).toHaveLength(3);
      expect(restarted.data[2]).toMatchObject({
        id: JSON.stringify(["c", "short_term"]),
        data: { name: "New Artist" },
      });
      expect(restarted.data[2].data).not.toHaveProperty("genres");

      const youtube = await grant(youtubeSource, "profile");
      const youtubeAccess = { headers: youtube.headers };
      expect(
        (await json(call("/v1/streams", youtubeAccess))).data,
      ).toMatchObject([{ name: "profile", record_count: 1 }]);
      const profiles = await json(
        call("/v1/streams/profile/records", youtubeAccess),
      );
      expect(profiles.data).toMatchObject([
        { id: youtubeProfile.id, data: { name: youtubeProfile.name } },
      ]);
      expect(profiles.data[0].data).not.toHaveProperty("bio");
      expect(
        await json(
          call(
            `/v1/streams/profile/records/${youtubeProfile.id}`,
            youtubeAccess,
          ),
        ),
      ).toEqual(profiles.data[0]);
      await json(
        call(`/v1/streams/profile/records/${spotifyProfile.id}`, youtubeAccess),
        404,
      );
      await json(call(list, youtubeAccess), 403);

      const spotify = { headers: (await grant(SOURCE, "profile")).headers };
      const spotifyProfiles = await json(
        call("/v1/streams/profile/records", spotify),
      );
      expect(spotifyProfiles.data).toMatchObject([
        { id: spotifyProfile.id, data: { name: spotifyProfile.name } },
      ]);
      await json(
        call(`/v1/streams/profile/records/${youtubeProfile.id}`, spotify),
        404,
      );

      const pdpp = boot.pdpp;
      if (!pdpp) throw new Error("Missing PDPP resource store");
      const replace = (
        records: Parameters<typeof pdpp.replaceRecords>[0]["records"],
      ) =>
        pdpp.replaceRecords({
          instanceId,
          stream,
          emittedAt: EMITTED_AT,
          records,
        });
      expect(
        (
          await replace([
            {
              key: [record.id, record.time_range],
              data: { ...record, name: "Direct record" },
            },
          ])
        ).applied,
      ).toBe(true);
      const directRecords = await json(call(list, { headers }));
      expect(directRecords.data).toHaveLength(1);
      expect(directRecords.data[0]).toMatchObject({
        id: key,
        data: { name: "Direct record" },
      });
      expect(await json(call(recordPath, { headers }))).toEqual(
        directRecords.data[0],
      );
      expect((await json(call("/v1/streams", { headers }))).data).toMatchObject(
        [{ name: stream, record_count: 1 }],
      );
      const directSync = await json(
        call(`${list}?order=asc&changes_since=beginning`, { headers }),
      );
      expect((await replace([])).applied).toBe(true);
      const removal = await json(
        call(
          `${list}?order=asc&changes_since=${encodeURIComponent(directSync.next_changes_since)}`,
          { headers },
        ),
      );
      expect(removal.data).toMatchObject([{ id: key, deleted: true }]);
      expect((await json(call(list, { headers }))).data).toEqual([]);
      await json(call(recordPath, { headers }), 404);

      await json(
        post(
          call,
          `${AS}/owner/grants/end`,
          {
            action: "revoke",
            grant_ids: [youtube.grantId],
            disposition: "delete",
          },
          youtube.owner,
        ),
      );
      for (const path of [
        "/v1/streams",
        "/v1/streams/profile",
        "/v1/streams/profile/metadata",
        "/v1/streams/profile/records",
        `/v1/streams/profile/records/${youtubeProfile.id}`,
      ]) {
        expect(await json(call(path, youtubeAccess), 401)).toMatchObject({
          error: { code: "grant_revoked" },
        });
      }
    } finally {
      boot.importWaker?.stop();
      await boot.syncManager?.stop?.();
      await boot.closeStreamSync?.();
      boot.accountModeAuthority.close();
    }
  });

  it("completes consent, incremental reads and erasure over real HTTP and the relay", async () => {
    const cimdFetcher = vi.fn(async () =>
      Response.json({
        client_id: CLIENT,
        client_name: "Client",
        redirect_uris: [REDIRECT],
      }),
    );
    const log = createMemoryPsLiteAccessLogStore();
    const runtime = createPsLiteRuntime({
      accessLogReader: log,
      accessLogWriter: log,
      tokenStore: createMemoryPsLiteTokenStore(),
      saveConfig: async () => {},
      active: true,
      serverOrigin: LOCAL,
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({ ownerToken: "existing-owner" }),
      serverOwner: OWNER.address,
      pdpp: { sources: SOURCES, cimdFetcher },
    });
    const relay = await relayHttp(runtime);
    const { call } = relay;
    try {
      expect(runtime.pdpp?.publicUrl).toBe(PUBLIC);
      for (const path of [
        "/.well-known/oauth-authorization-server",
        `${AS}/.well-known/oauth-authorization-server`,
        `/.well-known/oauth-authorization-server${AS}`,
      ]) {
        const metadata = await json(call(path));
        expect(metadata).toMatchObject({
          issuer: PUBLIC + AS,
          authorization_details_types_supported: [
            PDPP_DATA_ACCESS_TYPE,
            "https://pdpp.dev/grant-lifecycle",
          ],
        });
      }
      expect(
        await json(call("/.well-known/oauth-protected-resource")),
      ).toMatchObject({
        resource: PUBLIC,
        authorization_servers: [PUBLIC + AS],
      });
      const unauthorized = await call(RECORDS);
      expect(unauthorized.status).toBe(401);
      expect(unauthorized.headers.get("WWW-Authenticate")).toContain(
        `resource_metadata="${PUBLIC}/.well-known/oauth-protected-resource"`,
      );
      const cors = await call(RECORDS, {
        method: "OPTIONS",
        headers: {
          Origin: "https://account-dev.vana.org",
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "authorization,pdpp-version",
        },
      });
      expect(cors.status).toBe(204);
      expect(cors.headers.get("access-control-allow-origin")).toBe("*");
      expect(
        cors.headers.get("access-control-allow-headers")?.toLowerCase(),
      ).toContain("pdpp-version");

      expect(
        (
          await signed(
            call,
            PUBLIC,
            `${AS}/owner/token`,
            { source_id: SOURCE },
            createTestWallet(54),
          )
        ).status,
      ).toBe(401);
      expect(await json(signed(call, PUBLIC, `${AS}/owner/sources`))).toEqual({
        sources: [{ source_id: SOURCE, display_name: "Spotify" }],
      });
      const owner = await ownerToken(call, PUBLIC);
      const blob = await json(
        call(
          `/v1/blobs/ingest?instance=${INSTANCE}&method=spotify&binding_generation=1`,
          {
            method: "POST",
            headers: { ...auth(owner), "Content-Type": "image/png" },
            body: PNG,
          },
        ),
      );
      const entries = ["a", "b"].map((key) => ({
        key,
        emitted_at: EMITTED_AT,
        data: {
          id: key,
          title: `Track ${key}`,
          private_note: "hidden",
          played_at: EMITTED_AT,
          blob_ref: { blob_id: blob.blob_id },
        },
      }));
      const replace = (records: typeof entries) =>
        post(
          call,
          `${RECORDS}/replace?method=spotify&binding_generation=1`,
          {
            instance: INSTANCE,
            emitted_at: EMITTED_AT,
            records,
          },
          owner,
        );
      await json(replace(entries));
      expect(
        (
          await json(
            call(`${RECORDS}?source=spotify`, {
              headers: auth("existing-owner"),
            }),
          )
        ).data,
      ).toHaveLength(2);

      expect(
        (await authorize(call, owner, "https://client.example/other")).status,
      ).toBe(400);
      expect(cimdFetcher).toHaveBeenCalledWith(
        CLIENT,
        expect.objectContaining({
          redirect: "error",
          credentials: "omit",
          signal: expect.any(AbortSignal),
        }),
      );
      const { session_id: denied } = await json(authorize(call, owner), 201);
      const denial = await json(
        post(call, `${AS}/authorize/${denied}/deny`, {}, owner),
      );
      expect(new URL(denial.redirect_uri).searchParams.get("error")).toBe(
        "access_denied",
      );

      const { session_id: session } = await json(authorize(call, owner), 201);
      const { code: wrongVerifier } = await approve(call, owner, session);
      expect((await redeem(call, wrongVerifier, "x".repeat(43))).status).toBe(
        400,
      );
      expect((await redeem(call, wrongVerifier)).status).toBe(400);
      const { session_id: approvedSession } = await json(
        authorize(call, owner),
        201,
      );
      const { code, grantId } = await approve(call, owner, approvedSession);
      const token = await json(redeem(call, code));
      expect(token).toMatchObject({
        token_type: "Bearer",
        expires_in: expect.any(Number),
        refresh_token: expect.any(String),
        authorization_details: [
          {
            type: PDPP_DATA_ACCESS_TYPE,
            grant: { version: "0.1.0", grant_id: grantId },
          },
        ],
      });
      expect((await redeem(call, code)).status).toBe(400);
      const access = token.access_token;
      const headers = auth(access);
      expect((await json(call("/v1/streams", { headers }))).data).toEqual(
        expect.arrayContaining([expect.objectContaining({ name: "tracks" })]),
      );
      expect(await json(call("/v1/streams/tracks", { headers }))).toMatchObject(
        { name: "tracks" },
      );
      expect(
        (
          await call(RECORDS, {
            headers: { ...headers, "PDPP-Version": "3.0" },
          })
        ).status,
      ).toBe(400);
      const first = await json(
        call(`${RECORDS}?limit=1&order=asc`, { headers }),
      );
      expect(first.has_more).toBe(true);
      expect(first.data[0].data).toEqual({
        id: "a",
        title: "Track a",
        blob_ref: {
          blob_id: blob.blob_id,
          fetch_url: expect.stringMatching(
            /^https:\/\/pdpp-journey\.relay\.example\//,
          ),
        },
      });
      expect(first.data[0]).not.toHaveProperty("emitted_at");
      const second = await json(
        call(
          `${RECORDS}?limit=1&order=asc&cursor=${encodeURIComponent(first.next_cursor)}`,
          { headers },
        ),
      );
      expect(second.data[0].id).toBe("b");
      expect((await json(call(`${RECORDS}/a`, { headers }))).data).toEqual(
        first.data[0].data,
      );
      const fetchUrl = new URL(first.data[0].data.blob_ref.fetch_url);
      const png = await call(fetchUrl.pathname + fetchUrl.search, { headers });
      expect(png.status).toBe(200);
      expect(png.headers.get("content-type")).toBe("image/png");
      expect(png.headers.get("cache-control")).toBe("no-store");
      expect(png.headers.get("pdpp-version")).toBe("0.1");
      expect(Buffer.from(await png.arrayBuffer())).toEqual(PNG);

      const full = await json(
        call(`${RECORDS}?changes_since=beginning`, { headers }),
      );
      await json(replace(entries.slice(0, 1)));
      const changes = await json(
        call(
          `${RECORDS}?changes_since=${encodeURIComponent(full.next_changes_since)}`,
          { headers },
        ),
      );
      expect(changes.data).toEqual([
        {
          object: "record",
          id: "b",
          instance_id: first.data[0].instance_id,
          stream: "tracks",
          deleted: true,
        },
      ]);

      const affected = await json(
        call(`${AS}/owner/grants/affected?action=revoke&grant_id=${grantId}`, {
          headers: auth(owner),
        }),
      );
      expect(affected.grants).toMatchObject([
        { grant_id: grantId, preselected: null },
      ]);
      expect(
        (
          await post(
            call,
            `${AS}/owner/grants/end`,
            { action: "revoke", grant_ids: [grantId] },
            owner,
          )
        ).status,
      ).toBe(400);
      await json(
        post(
          call,
          `${AS}/owner/grants/end`,
          { action: "revoke", grant_ids: [grantId], disposition: "delete" },
          owner,
        ),
      );
      const revoked = await call(RECORDS, { headers });
      expect(revoked.status).toBe(401);
      expect(revoked.headers.get("WWW-Authenticate")).toContain(PUBLIC);
      expect(await revoked.json()).toMatchObject({
        error: { code: "grant_revoked" },
      });
      const lifecycle = await json(
        form(call, `${AS}/lifecycle`, { grant_id: grantId, token: access }),
      );
      expect(lifecycle.grants[0]).toMatchObject({
        read_state: "revoked",
        held_data: "erase",
      });
      await json(
        form(call, `${AS}/erasure-receipt`, {
          grant_id: grantId,
          token: access,
          report: "received",
          instruction_id: lifecycle.grants[0].erasure.instruction_id,
          reported_at: new Date().toISOString(),
        }),
      );
      const { session_id: rfcSession } = await json(
        authorize(call, owner),
        201,
      );
      const { code: rfcCode, grantId: rfcGrant } = await approve(
        call,
        owner,
        rfcSession,
      );
      const rfc = await json(redeem(call, rfcCode));
      const rfcRevocation = await form(call, `${AS}/revoke`, {
        client_id: CLIENT,
        token: rfc.refresh_token,
        token_type_hint: "refresh_token",
        pdpp_disposition: "keep",
      });
      expect(rfcRevocation.status).toBe(200);
      expect(await rfcRevocation.text()).toBe("");
      const kept = await json(
        form(call, `${AS}/grant-lifecycle`, {
          grant_id: rfcGrant,
          token: rfc.access_token,
        }),
      );
      expect(kept.grants[0]).toMatchObject({
        read_state: "revoked",
        held_data: "permitted",
      });
    } finally {
      await relay.close();
    }
    expect(runtime.pdpp?.publicUrl).toBe(LOCAL);
  }, 30_000);

  it("retains sessions, codes, records and terminal grant state across IndexedDB runtime boots", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const ownerSignature = await signOwnerMasterKey(
      privateKeyToAccount(OWNER.privateKey),
    );
    const boot = (sources = SOURCES) =>
      createIndexedDbPsLiteRuntime({
        dbName: "pdpp-persistence-journey",
        ownerAddress: OWNER.address,
        ownerSignature,
        active: true,
        runtimeOrigin: LOCAL,
        configDefaults: { sync: { enabled: false } },
        pdpp: {
          sources,
          clients: [{ client_id: CLIENT, redirect_uris: [REDIRECT] }],
        },
      });
    const first = await boot();
    const call1 = direct(first.runtime);
    const owner = await ownerToken(call1, LOCAL);
    const meta = await first.pdpp!.storeBlob({
      instanceId: INSTANCE,
      bytes: PNG,
      mimeType: "image/png",
    });
    const seeded = await first.pdpp!.replaceRecords({
      instanceId: INSTANCE,
      stream: "tracks",
      emittedAt: EMITTED_AT,
      records: [
        {
          key: "persisted",
          data: {
            id: "persisted",
            title: "Persisted",
            blob_ref: { blob_id: meta.blobId },
          },
        },
      ],
    });
    expect(seeded.applied).toBe(true);
    const { session_id: session } = await json(authorize(call1, owner), 201);
    const second = await boot([]);
    const call2 = direct(second.runtime);
    const { code, grantId } = await approve(call2, owner, session);
    // Both runtimes can see the code, but only one response can issue tokens.
    const exchanges = await Promise.all([
      redeem(call1, code),
      redeem(call2, code),
    ]);
    expect(
      exchanges.filter((response) => response.status === 200),
    ).toHaveLength(1);
    expect(
      exchanges.filter((response) => [400, 503].includes(response.status)),
    ).toHaveLength(1);
    const issued = await json(
      Promise.resolve(exchanges.find((response) => response.ok)!),
    );
    const rotated = await json(refresh(call2, issued.refresh_token));
    expect(rotated.refresh_token).not.toBe(issued.refresh_token);
    const read = await json(
      call1(RECORDS, { headers: auth(rotated.access_token) }),
    );
    const fetchUrl = new URL(read.data[0].data.blob_ref.fetch_url);
    expect(
      Buffer.from(
        await (
          await call1(fetchUrl.pathname + fetchUrl.search, {
            headers: auth(rotated.access_token),
          })
        ).arrayBuffer(),
      ),
    ).toEqual(PNG);
    const replayed = await refresh(call1, issued.refresh_token);
    expect(replayed.status).toBe(400);
    expect(
      (await call2(RECORDS, { headers: auth(rotated.access_token) })).status,
    ).toBe(401);
    const ended = await json(
      form(call2, `${AS}/grant-lifecycle`, {
        grant_id: grantId,
        token: rotated.access_token,
      }),
    );
    // Reuse burns the family. The owner can still explicitly end the grant.
    expect(ended.grants[0].read_state).toBe("active");
    await json(
      post(
        call2,
        `${AS}/owner/grants/end`,
        {
          action: "revoke",
          action_id: "end-persisted",
          grant_ids: [grantId],
          dispositions: { [grantId]: "delete" },
        },
        owner,
      ),
    );
    const third = await boot([]);
    const afterBoot = await json(
      form(direct(third.runtime), `${AS}/grant-lifecycle`, {
        grant_id: grantId,
        token: rotated.access_token,
      }),
    );
    expect(afterBoot.grants[0]).toMatchObject({
      read_state: "revoked",
      held_data: "erase",
    });
  }, 30_000);
  const DAY_MS = 24 * 60 * 60 * 1000;
  async function approvedFor(
    lifetime: {
      defaultGrantLifetimeSeconds?: number | null;
      recordReadRate?: {
        enabled?: boolean;
        burstRequests?: number;
        requestsPerSecond?: number;
      };
    } = {},
  ) {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const ownerSignature = await signOwnerMasterKey(
      privateKeyToAccount(OWNER.privateKey),
    );
    const { runtime } = await createIndexedDbPsLiteRuntime({
      dbName: "pdpp-grant-lifetime",
      ownerAddress: OWNER.address,
      ownerSignature,
      active: true,
      runtimeOrigin: LOCAL,
      configDefaults: { sync: { enabled: false } },
      pdpp: {
        sources: SOURCES,
        clients: [{ client_id: CLIENT, redirect_uris: [REDIRECT] }],
        ...lifetime,
      },
    });
    const call = direct(runtime);
    const owner = await ownerToken(call, LOCAL);
    const { session_id: session } = await json(authorize(call, owner), 201);
    const fields = ["title"];
    const query = new URLSearchParams(
      fields.map((field) => ["field[tracks]", field]),
    );
    const { review } = await json(
      call(`${AS}/authorize/${session}/review?${query}`, {
        headers: auth(owner),
      }),
    );
    const issued = await json(
      post(
        call,
        `${AS}/authorize/${session}/approve`,
        {
          review_digest: review.review_digest,
          owner_choices: { fields: { tracks: fields } },
        },
        owner,
      ),
    );
    const code = new URL(issued.redirect_uri).searchParams.get("code")!;
    const token = await json(redeem(call, code));
    return {
      review,
      grant: token.authorization_details[0].grant,
      call,
      owner,
      accessToken: token.access_token as string,
    };
  }

  describe("how long approved access lasts", () => {
    it("ends approved access 180 days after approval by default, on the review and on the stored grant", async () => {
      const before = Date.now();
      const { review, grant } = await approvedFor();
      const shown = Date.parse(review.data.expires_at);
      expect(shown).toBeGreaterThanOrEqual(before + 180 * DAY_MS);
      expect(shown).toBeLessThanOrEqual(Date.now() + 180 * DAY_MS);
      expect(grant.expires_at).toBe(review.data.expires_at);
    });

    it("keeps lite's default equal to the server's default", () => {
      expect(LITE_DEFAULT_GRANT_LIFETIME_SECONDS).toBe(
        DEFAULTS.pdpp.defaultGrantLifetimeSeconds,
      );
    });

    it.each([
      ["0", 0],
      ["NaN", Number.NaN],
      ["negative", -1],
      ["fractional", 0.5],
      ["huge", 1e12],
      ["a string", "3600" as unknown as number],
    ])("refuses to start with a lifetime of %s", (_label, value) => {
      expect(() =>
        createPsLiteRuntime({
          accessLogReader: createMemoryPsLiteAccessLogStore(),
          accessLogWriter: createMemoryPsLiteAccessLogStore(),
          tokenStore: createMemoryPsLiteTokenStore(),
          saveConfig: async () => {},
          active: true,
          serverOrigin: LOCAL,
          storage: createMemoryPsLiteStorage(),
          auth: createBearerTokenPsLiteAuth({ ownerToken: "existing-owner" }),
          serverOwner: OWNER.address,
          pdpp: { sources: SOURCES, defaultGrantLifetimeSeconds: value },
        }),
      ).toThrow(/Grant lifetime/);
    });

    it("uses a configured lifetime, and no end date when the lifetime is null", async () => {
      const before = Date.now();
      const hour = await approvedFor({ defaultGrantLifetimeSeconds: 3600 });
      expect(Date.parse(hour.grant.expires_at)).toBeGreaterThanOrEqual(
        before + 3600_000,
      );
      expect(Date.parse(hour.grant.expires_at)).toBeLessThanOrEqual(
        Date.now() + 3600_000,
      );
      const never = await approvedFor({ defaultGrantLifetimeSeconds: null });
      expect(never.review.data.expires_at).toBeUndefined();
      expect(never.grant.expires_at).toBeUndefined();
    });
  });

  describe("how fast an approved app may read", () => {
    const readRecords = (
      access: Awaited<ReturnType<typeof approvedFor>>,
      token = access.accessToken,
    ) => access.call(RECORDS, { headers: auth(token) });

    it("limits an app's reads with the server's defaults and answers 429 with a wait", async () => {
      const access = await approvedFor({
        recordReadRate: { burstRequests: 2, requestsPerSecond: 1 },
      });
      expect((await readRecords(access)).status).toBe(200);
      expect((await readRecords(access)).status).toBe(200);
      const refused = await readRecords(access);
      expect(refused.status).toBe(429);
      expect(Number(refused.headers.get("Retry-After"))).toBeGreaterThanOrEqual(
        1,
      );
      expect(await refused.json()).toMatchObject({
        error: { code: "rate_limit_exceeded", type: "rate_limit_error" },
      });
      // The owner is never limited.
      for (let attempt = 0; attempt < 4; attempt++) {
        expect((await readRecords(access, access.owner)).status).toBe(200);
      }
    });

    it("lets an app read freely when the limit is switched off", async () => {
      const access = await approvedFor({
        recordReadRate: {
          enabled: false,
          burstRequests: 1,
          requestsPerSecond: 1,
        },
      });
      for (let attempt = 0; attempt < 4; attempt++) {
        expect((await readRecords(access)).status).toBe(200);
      }
    });

    it("records an app's read, and a refused one, in the owner's access feed", async () => {
      const access = await approvedFor();
      expect((await readRecords(access)).status).toBe(200);
      const refused = await access.call("/v1/streams/nope/records", {
        headers: auth(access.accessToken),
      });
      expect(refused.status).toBe(403);
      const feed = await json(signed(access.call, LOCAL, "/v1/access-logs"));
      const rows = (feed.logs as Array<Record<string, unknown>>).map((row) => [
        row.action,
        row.scope,
        row.builder,
        row.outcome,
      ]);
      expect(rows).toEqual(
        expect.arrayContaining([
          ["read", "tracks", CLIENT, undefined],
          ["read", "nope", CLIENT, "denied"],
        ]),
      );
    });

    it("uses the server's defaults when nothing is configured", () => {
      expect(DEFAULTS.pdpp.recordReadRate).toEqual({
        enabled: true,
        burstRequests: 1000,
        requestsPerSecond: 100,
      });
    });
  });
});

describe("an owner's own sync link when accounts come and go", () => {
  const ALBUMS_SOURCE = "https://registry.pdpp.dev/sources/albums";
  const declarationOf = (sourceId: string, stream: string) => {
    const document = JSON.parse(DECLARATION);
    document.source_id = sourceId;
    document.streams[0].name = stream;
    return JSON.stringify(document);
  };

  /** A Lite server whose saved state the test can read and change. */
  async function server() {
    let saved: LitePdppStoredState | undefined;
    let revision = 0;
    const persistence: LitePdppPersistence = {
      load: async (_owner, seen) =>
        seen === revision
          ? { kind: "unchanged" }
          : { kind: "loaded", revision, state: structuredClone(saved) },
      save: async (_owner, expected, state) => {
        if (expected !== revision) return false;
        saved = structuredClone(state);
        revision++;
        return true;
      },
    };
    const runtime = createPsLiteRuntime({
      accessLogReader: createMemoryPsLiteAccessLogStore(),
      accessLogWriter: createMemoryPsLiteAccessLogStore(),
      tokenStore: createMemoryPsLiteTokenStore(),
      saveConfig: async () => {},
      active: true,
      serverOrigin: LOCAL,
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({ ownerToken: "existing-owner" }),
      serverOwner: OWNER.address,
      pdpp: { persistence },
    });
    const pdpp = runtime.pdpp!;
    const connect = async (
      instanceId: string,
      sourceId = SOURCE,
      stream = "tracks",
    ) => {
      await pdpp.registerSource({
        instanceId,
        declaration: declarationOf(sourceId, stream),
      });
      await pdpp.replaceRecords({
        instanceId,
        stream,
        emittedAt: EMITTED_AT,
        records: [
          {
            key: instanceId,
            data: { id: instanceId, title: "t", played_at: EMITTED_AT },
          },
        ],
      } as Parameters<typeof pdpp.replaceRecords>[0]);
    };
    return {
      connect,
      state: () => saved!,
      disconnect(instanceId: string) {
        saved!.bindings = saved!.bindings.filter(
          (binding) => binding.instanceId !== instanceId,
        );
        revision++;
      },
      read: (query: Record<string, string>, status = 200) =>
        json(
          direct(runtime)(`${RECORDS}?${new URLSearchParams(query)}`, {
            headers: auth("existing-owner"),
          }),
          status,
        ),
    };
  }

  it("still works after an account without this data is connected", async () => {
    const ps = await server();
    await ps.connect("a");
    await ps.connect("b");
    const first = await ps.read({ changes_since: "beginning", limit: "1" });
    expect(first.has_more).toBe(true);
    const whole = await ps.read({ changes_since: "beginning" });
    // A read that names no source covers every account of the owner.
    expect(whole.data).toHaveLength(2);
    await ps.connect("albums-1", ALBUMS_SOURCE, "albums");
    const later = await ps.read({ changes_since: whole.next_changes_since });
    expect(later.data).toEqual([]);
    const page = await ps.read({
      changes_since: "beginning",
      limit: "1",
      cursor: first.next_cursor,
    });
    expect(page.data).toHaveLength(1);
  });

  it("is answered 410 when one of its accounts is gone, or a new one has this data", async () => {
    const ps = await server();
    await ps.connect("a");
    await ps.connect("b");
    const both = await ps.read({ changes_since: "beginning" });
    ps.disconnect("b");
    expect(
      await ps.read({ changes_since: both.next_changes_since }, 410),
    ).toMatchObject({ error: { code: "cursor_expired" } });
    const one = await ps.read({ changes_since: "beginning" });
    expect(one.data).toHaveLength(1);
    await ps.connect("c");
    expect(
      await ps.read({ changes_since: one.next_changes_since }, 410),
    ).toMatchObject({ error: { code: "cursor_expired" } });
  });

  it("goes on from a link that v1.77.2 gave", async () => {
    const ps = await server();
    await ps.connect("a");
    await ps.connect("b");
    const { next_changes_since: link } = await ps.read({
      changes_since: "beginning",
    });
    const seal = createCursorSeal(ps.state().cursorKey);
    const under = (scope: unknown) => [
      PDPP_VERSION,
      ["owner", OWNER.address.toLowerCase(), null, scope],
      "tracks",
      null,
      null,
      "desc",
      null,
    ];
    // Without a token there is no limit: the binding names none.
    const [set, inner] = JSON.parse(
      await seal.open("sync", under([null]), link),
    );
    expect(JSON.parse(set)).toEqual(["a", "b"]);
    const old = await seal.seal("sync", under(["a", "b"]), inner);
    expect((await ps.read({ changes_since: old })).data).toEqual([]);
  });
});
