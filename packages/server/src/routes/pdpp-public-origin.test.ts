import { fixedOwnedAccountStorageMode as explicitLegacyStorageMode } from "@opendatalabs/personal-server-ts-core/test-utils";
/**
 * Behind a TLS-terminating proxy or tunnel (Cloudflare tunnel, a dstack
 * gateway, Cloud Run) the Node listener sees `http://127.0.0.1:8080/...` in
 * the request URL while clients reach the server on `https://`. The absolute
 * URLs the resource surface hands out must name the configured public origin,
 * or a client following them lands on a scheme and host it cannot reach:
 *
 * - the 401 challenge's `resource_metadata` (RFC 9728 §5.1), and
 * - a served blob's `fetch_url` (spec-core §4 "Binary data").
 */
import { describe, expect, it } from "vitest";
import { Hono, type Context } from "hono";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import { pdppRecordsRoutes, type PdppPublicOrigin } from "./pdpp-records.js";
import { pdppBlobsRoutes } from "./pdpp-blobs.js";

const PUBLIC = "https://ps.example.com";
const LISTENER = "http://127.0.0.1:8080";
const METADATA = `${PUBLIC}/.well-known/oauth-protected-resource`;
const BLOB_ID = "sha256:abc";
const INSTANCE = "inst_a";

const tokens: Record<string, PdppTokenContext> = {
  owner: {
    active: true,
    tokenKind: "owner",
    subjectId: "owner",
    instanceIds: [INSTANCE],
  },
  client: {
    active: true,
    tokenKind: "client",
    subjectId: "owner",
    clientId: "c1",
    grant: {
      version: "0.1.0",
      grant_id: "g1",
      issued_at: "2026-01-01T00:00:00.000Z",
      subject: { id: "owner" },
      client: { client_id: "c1" },
      source: { kind: "connector", id: "src" },
      source_declaration: { version: "v1" },
      purpose_code: "p",
      access_mode: "continuous",
      streams: [
        {
          name: "s",
          instance_ids: [INSTANCE],
          fields: ["id", "media"],
          required_fields: ["id"],
        },
      ] as never,
    },
  },
  stale: {
    active: false,
    tokenKind: "client",
    subjectId: "",
    inactiveReason: "expired",
  },
};

function setup(publicOrigin?: PdppPublicOrigin) {
  const store = createMemoryRecordStore();
  store.ingestBatch(
    [
      {
        instance: INSTANCE,
        stream: "s",
        key: "m1",
        data: {
          id: "m1",
          media: { blob_id: BLOB_ID, mime_type: "image/png" },
        },
        emitted_at: "2026-05-01T00:00:00.000Z",
      },
    ],
    () => "mutable_state",
    () => ["id"],
  );
  const declarations = createStreamDeclarationRegistry([
    {
      name: "s",
      semantics: "mutable_state",
      primaryKey: ["id"],
      cursorField: "emitted_at",
      requiredFields: ["id"],
    },
  ]);
  const auth = createFixtureAuthorizationService(tokens);
  const app = new Hono();
  app.route(
    "/v1",
    pdppRecordsRoutes({
      accountStorageMode: explicitLegacyStorageMode("unswitched"),
      store,
      auth,
      declarations,
      instancesForSubject: () => [INSTANCE],
      publicOrigin,
    }),
  );
  app.route(
    "/v1/blobs",
    pdppBlobsRoutes({
      store,
      auth,
      declarations,
      instancesForSubject: () => [INSTANCE],
      publicOrigin,
    }),
  );
  return (path: string, token?: string) =>
    app.request(`${LISTENER}${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
}

const expectedFetchUrl = `${PUBLIC}/v1/blobs/${encodeURIComponent(BLOB_ID)}?instance_id=${INSTANCE}`;

describe.each<[string, PdppPublicOrigin]>([
  ["a pinned origin", PUBLIC],
  ["a per-request origin", () => PUBLIC],
])("behind an HTTPS proxy, with %s", (_, publicOrigin) => {
  const unauthenticated = [
    "/v1/streams",
    "/v1/streams/s",
    "/v1/streams/s/records",
    "/v1/streams/s/records/m1",
    `/v1/blobs/${encodeURIComponent(BLOB_ID)}`,
  ];

  it.each(unauthenticated)(
    "challenges a missing token on %s with the public metadata URL",
    async (path) => {
      const res = await setup(publicOrigin)(path);
      expect(res.status).toBe(401);
      const challenge = res.headers.get("www-authenticate") ?? "";
      expect(challenge).toContain(`resource_metadata="${METADATA}"`);
      expect(challenge).not.toContain("http://");
    },
  );

  it.each(unauthenticated)(
    "challenges a rejected token on %s with the public metadata URL",
    async (path) => {
      const res = await setup(publicOrigin)(path, "stale");
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toContain(
        `resource_metadata="${METADATA}"`,
      );
    },
  );

  it.each(["owner", "client"])(
    "puts the public origin in a listed blob's fetch_url (%s token)",
    async (token) => {
      const res = await setup(publicOrigin)("/v1/streams/s/records", token);
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.data[0].data.media.fetch_url).toBe(expectedFetchUrl);
    },
  );

  it.each(["owner", "client"])(
    "puts the public origin in a single record's blob fetch_url (%s token)",
    async (token) => {
      const res = await setup(publicOrigin)("/v1/streams/s/records/m1", token);
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.data.media.fetch_url).toBe(expectedFetchUrl);
    },
  );
});

describe("without a configured public origin", () => {
  it("falls back to the request origin", async () => {
    const get = setup();
    const challenge = (await get("/v1/streams")).headers.get(
      "www-authenticate",
    );
    expect(challenge).toContain(
      `resource_metadata="${LISTENER}/.well-known/oauth-protected-resource"`,
    );
    const body = await (await get("/v1/streams/s/records", "owner")).json();
    expect(body.data[0].data.media.fetch_url).toBe(
      `${LISTENER}/v1/blobs/${encodeURIComponent(BLOB_ID)}?instance_id=${INSTANCE}`,
    );
  });

  it("passes the request to a per-request origin", async () => {
    const seen: string[] = [];
    const get = setup((c: Context) => {
      seen.push(new URL(c.req.url).origin);
      return PUBLIC;
    });
    await get("/v1/streams");
    expect(seen).toContain(LISTENER);
  });
});
