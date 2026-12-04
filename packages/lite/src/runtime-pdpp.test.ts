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
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { privateKeyToAccount } from "viem/accounts";
import { createIndexedDbPsLiteRuntime } from "./browser-runtime.js";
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

async function ownerToken(call: Call, origin: string) {
  const body = await json(
    signed(call, origin, `${AS}/owner/token`, { source_id: SOURCE }),
  );
  expect(body).toMatchObject({ token_type: "Bearer", expires_in: 900 });
  return String(body.access_token);
}

async function authorize(call: Call, token: string, redirect = REDIRECT) {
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
          source: { id: SOURCE },
          purpose_code: "https://pdpp.dev/purpose/personalization",
          access_mode: "continuous",
          streams: [{ name: "tracks", fields: ["*"] }],
        },
      ],
    },
    token,
  );
}

async function approve(call: Call, token: string, id: string) {
  const fields = ["title", "blob_ref"];
  const query = new URLSearchParams(
    fields.map((field) => ["field[tracks]", field]),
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
        owner_choices: { fields: { tracks: fields } },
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
});
