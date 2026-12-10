import Database from "better-sqlite3";
import { Hono } from "hono";
import pino from "pino";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import type { DeclarationSnapshot } from "@opendatalabs/personal-server-ts-core/pdpp";
import type {
  Grant,
  PdppTokenContext,
} from "@opendatalabs/personal-server-ts-core/ports";
import { resolveReadScope } from "@opendatalabs/personal-server-ts-core/storage/pdpp-records/portable";
import {
  pdppAsMetadataHandler,
  type PdppAuthRouteDeps,
} from "../routes/pdpp-auth.js";
import { pdppWellKnownRoutes } from "../routes/pdpp-well-known.js";
import {
  createPdppRecordsDeps,
  legacyScopeRecords,
} from "./records-bootstrap.js";

const SERVER_OWNER = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const;
const OTHER_SUBJECT = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const DECLARATION: DeclarationSnapshot = {
  source_id: "https://registry.pdpp.dev/connectors/spotify",
  source_kind: "connector",
  version: "2026-08-11",
  digest: "sha256:test",
  streams: [
    {
      name: "top_artists",
      fields: ["id", "name"],
      primary_key: ["id"],
      required_fields: ["id"],
    },
  ],
};

/** Only `tokens.resolveToken` is read by `createPdppRecordsDeps`. */
function fakePdppAuth(): PdppAuthRouteDeps {
  return {
    tokens: { resolveToken: () => ({ active: false }) },
  } as unknown as PdppAuthRouteDeps;
}

describe("createPdppRecordsDeps: instancesForSubject", () => {
  let db: Database.Database;
  beforeEach(() => {
    db = new Database(":memory:");
  });
  afterEach(() => db.close());
  it("does not mount record services without both an authorization server and an owner", () => {
    const options = {
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
    };
    expect(
      createPdppRecordsDeps({ ...options, pdppAuth: undefined }),
    ).toBeUndefined();
    expect(
      createPdppRecordsDeps({ ...options, serverOwner: undefined }),
    ).toBeUndefined();
  });

  it("follows a republished declaration in owner-metadata and records reads", () => {
    // A republish replaces the live registry's current snapshot for the
    // source; `resolveDeclaration` is that registry's lookup. Owner stream
    // metadata resolves through `forInstance` and a records read through
    // `get(stream, sourceId)`, so both must drop the removed field.
    let current: DeclarationSnapshot = {
      ...DECLARATION,
      streams: [
        {
          ...DECLARATION.streams[0]!,
          schema: {
            type: "object",
            properties: { id: {}, name: {} },
          },
        },
      ],
    };
    const auth = {
      tokens: { resolveToken: () => ({ active: false }) },
      resolveDeclaration: () => current,
    } as unknown as PdppAuthRouteDeps;
    const deps = createPdppRecordsDeps({
      pdppAuth: auth,
      declarations: [current],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    })!;
    const ownerInstance = `spotify:${SERVER_OWNER}`;
    expect(
      deps.declarations.forInstance(ownerInstance, "top_artists")
        ?.declaredFields,
    ).toEqual(["id", "name"]);
    expect(
      deps.declarations.get("top_artists", DECLARATION.source_id)
        ?.declaredFields,
    ).toEqual(["id", "name"]);

    current = {
      ...current,
      version: "2026-08-12",
      digest: "sha256:test-republished",
      streams: [
        {
          name: "top_artists",
          fields: ["id"],
          primary_key: ["id"],
          required_fields: ["id"],
          schema: { type: "object", properties: { id: {} } },
        },
      ],
    };

    const ownerMetadata = deps.declarations.forInstance(
      ownerInstance,
      "top_artists",
    );
    expect(ownerMetadata?.declaredFields).toEqual(["id"]);
    expect(ownerMetadata?.schema).toEqual({
      type: "object",
      properties: { id: {} },
    });
    expect(
      deps.declarations.get("top_artists", DECLARATION.source_id)
        ?.declaredFields,
    ).toEqual(["id"]);
    expect(deps.declarations.list()[0]?.declaredFields).toEqual(["id"]);
  });

  describe("a client read under a grant after a republish", () => {
    const SOURCE_ID = DECLARATION.source_id;
    const twoFields: DeclarationSnapshot = {
      ...DECLARATION,
      streams: [
        {
          ...DECLARATION.streams[0]!,
          fields: ["id", "name"],
          schema: { type: "object", properties: { id: {}, name: {} } },
        },
      ],
    };
    // Republish that removes `name`.
    const withoutName: DeclarationSnapshot = {
      ...twoFields,
      version: "2026-08-12",
      digest: "sha256:republished-without-name",
      streams: [
        {
          ...twoFields.streams[0]!,
          fields: ["id"],
          schema: { type: "object", properties: { id: {} } },
        },
      ],
    };
    // Republish that adds `email` and makes it schema-required.
    const withEmail: DeclarationSnapshot = {
      ...twoFields,
      version: "2026-08-12",
      digest: "sha256:republished-with-email",
      streams: [
        {
          ...twoFields.streams[0]!,
          fields: ["id", "name", "email"],
          required_fields: ["id", "email"],
          schema: {
            type: "object",
            properties: { id: {}, name: {}, email: {} },
          },
        },
      ],
    };

    let db: Database.Database;
    beforeEach(() => {
      db = new Database(":memory:");
    });
    afterEach(() => db.close());

    function setup() {
      let current = twoFields;
      const deps = createPdppRecordsDeps({
        pdppAuth: {
          tokens: { resolveToken: () => ({ active: false }) },
          resolveDeclaration: () => current,
        } as unknown as PdppAuthRouteDeps,
        declarations: [twoFields],
        db,
        serverOwner: SERVER_OWNER,
        resource: "https://ps.example.com",
        replication: false,
        logger: pino({ level: "silent" }),
        configuredMethods: [{ sourceId: SOURCE_ID, methodId: "spotify" }],
      })!;
      const contextFor = (version: Grant["version"]): PdppTokenContext => ({
        active: true,
        tokenKind: "client",
        subjectId: SERVER_OWNER,
        grant: {
          version,
          grant_id: "grant_1",
          issued_at: "2026-08-11T00:00:00Z",
          subject: { id: SERVER_OWNER },
          client: { client_id: "client_1" },
          source: { kind: "connector", id: SOURCE_ID },
          source_declaration: { version: twoFields.version },
          purpose_code: "test",
          access_mode: "continuous",
          streams: [
            {
              name: "top_artists",
              instance_ids: [`spotify:${SERVER_OWNER}`],
              fields: ["id", "name"],
              required_fields: ["id"],
            },
          ],
        },
      });
      const scopeFor = (context: PdppTokenContext, requested?: string[]) =>
        resolveReadScope(
          context,
          "top_artists",
          () => deps.declarations.get("top_artists", SOURCE_ID),
          requested,
        );
      return {
        deps,
        contextFor,
        scopeFor,
        republish: (next: DeclarationSnapshot) => {
          current = next;
        },
      };
    }

    it("serves the granted projection when the republish removes a granted field (v0.1 grant)", () => {
      const t = setup();
      const ctx = t.contextFor("0.1.0");
      expect(t.scopeFor(ctx).fields).toEqual(["id", "name"]);

      t.republish(withoutName);

      // The owner follows the current declaration (spec-core §5)...
      expect(
        t.deps.declarations.forInstance(
          `spotify:${SERVER_OWNER}`,
          "top_artists",
        )?.declaredFields,
      ).toEqual(["id"]);
      // ...the client keeps exactly the grant: neither widened nor re-projected.
      expect(t.scopeFor(ctx).fields).toEqual(["id", "name"]);
      expect(t.scopeFor(ctx, ["name"]).fields).toEqual(["name", "id"]);
    });

    it("refuses a v0.2 grant naming a field the republish removed, rather than re-projecting", () => {
      const t = setup();
      const ctx = t.contextFor("0.2.0");
      expect(t.scopeFor(ctx).fields).toEqual(["id", "name"]);

      t.republish(withoutName);

      expect(() => t.scopeFor(ctx)).toThrowError(
        expect.objectContaining({ code: "disclosure_unavailable" }),
      );
    });

    it.each(["0.1.0", "0.2.0"] as const)(
      "does not let a %s grant read a field the republish adds",
      (version) => {
        const t = setup();
        const ctx = t.contextFor(version);

        t.republish(withEmail);

        // The owner sees the new field...
        expect(
          t.deps.declarations.forInstance(
            `spotify:${SERVER_OWNER}`,
            "top_artists",
          )?.declaredFields,
        ).toEqual(["id", "name", "email"]);
        // ...the client's projection is unchanged, including when the new
        // schema-required field would otherwise join a sparse read.
        expect(t.scopeFor(ctx).fields).toEqual(["id", "name"]);
        expect(t.scopeFor(ctx, ["id"]).fields).toEqual(["id"]);
        expect(() => t.scopeFor(ctx, ["email"])).toThrowError(
          expect.objectContaining({ code: "field_not_granted" }),
        );
      },
    );
  });

  it("publishes protected-resource metadata that follows a late origin change and agrees with the AS issuer", async () => {
    // Desktop boots on its local origin, then the tunnel replaces it. The
    // RFC 9728 document must name the origin a client fetched it from, and
    // its authorization server must be the issuer the AS metadata names.
    let origin = "http://localhost:8080";
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: () => origin,
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    })!;
    const app = new Hono();
    app.route(
      "/.well-known",
      pdppWellKnownRoutes({
        resource: deps.resource,
        coreQueryBase: "/v1",
        authorizationServers: deps.authorizationServers,
      }),
    );
    app.get(
      "/.well-known/oauth-authorization-server/pdpp/v1",
      pdppAsMetadataHandler(() => origin),
    );

    origin = "https://0xabc.server.vana.org";
    const prm = await (
      await app.request("/.well-known/oauth-protected-resource")
    ).json();
    const as = await (
      await app.request("/.well-known/oauth-authorization-server/pdpp/v1")
    ).json();
    expect(prm.resource).toBe("https://0xabc.server.vana.org");
    expect(prm.authorization_servers).toEqual([as.issuer]);
    expect(as.issuer).toBe("https://0xabc.server.vana.org/pdpp/v1");
  });

  it("does not mount record services when retained sources declare no streams", () => {
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [{ ...DECLARATION, streams: [] }],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    });
    expect(deps).toBeUndefined();
  });

  it("returns account one and explicitly registered connections for the owner", () => {
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    });
    expect(deps).toBeDefined();
    const connectionId = "conn_123e4567-e89b-42d3-a456-426614174000";
    deps!.bindingStore.registerConnection({
      instance: connectionId,
      sourceId: DECLARATION.source_id,
      method: "spotify",
      label: "Personal",
    });
    expect(deps!.instancesForSubject!(SERVER_OWNER)).toEqual(
      expect.arrayContaining([`spotify:${SERVER_OWNER}`, connectionId]),
    );
    expect(deps!.instancesForSubject!(SERVER_OWNER)).toHaveLength(2);
    expect(deps!.connectionLink!(connectionId, "top_artists")).toEqual({
      connector: "spotify",
      namespace: "",
    });
    expect(
      deps!.connectionLink!(`spotify:${SERVER_OWNER}`, "top_artists"),
    ).toEqual(deps!.connectionLink!(connectionId, "top_artists"));
    expect(deps!.connectionLink!(connectionId, "unselected")).toBeNull();
    deps!.bindingStore.deleteConnection(connectionId);
    expect(deps!.connectionLink!(connectionId, "top_artists")).toBeNull();
    expect(() =>
      deps!.bindingStore.registerConnection({
        instance: connectionId,
        sourceId: DECLARATION.source_id,
        method: "spotify",
        label: "again",
      }),
    ).toThrow();
    expect(
      deps!.connectionLink!(`spotify:${SERVER_OWNER}`, "top_artists"),
    ).toEqual({ connector: "spotify", namespace: "" });
  });

  it("links a registered browser method to its actual connector key instead of the source URL basename", () => {
    const declaration = {
      ...DECLARATION,
      source_id: "https://registry.pdpp.dev/sources/github",
    };
    const auth = fakePdppAuth();
    const deps = createPdppRecordsDeps({
      pdppAuth: auth,
      declarations: [declaration],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: declaration.source_id, methodId: "github-browser" },
      ],
    })!;
    const instance = "conn_123e4567-e89b-42d3-a456-426614174000";
    deps.bindingStore.registerConnection({
      instance,
      sourceId: declaration.source_id,
      method: "github-browser",
      label: "Personal",
    });
    expect(deps.connectionLink!(instance, "top_artists")).toEqual({
      connector: "github-browser",
      namespace: "",
    });
    expect(deps.sourceIdForConnector!("github-browser")).toBe(
      declaration.source_id,
    );
    expect(auth.resolveConnectionSourceId?.("github-browser")).toBe(
      declaration.source_id,
    );
    expect(auth.resolveConnectionSourceId?.("not-a-method")).toBeUndefined();
    expect(deps.sourceIdForConnector!("github")).toBeUndefined();
    expect(deps.connectionLink!(instance, "unselected")).toBeNull();
  });

  it("refuses qualified record links when a collector method is ambiguous across sources", () => {
    const sources = ["source-a", "source-b"].map((name) => ({
      ...DECLARATION,
      source_id: `https://registry.pdpp.dev/sources/${name}`,
    }));
    const auth = fakePdppAuth();
    const deps = createPdppRecordsDeps({
      pdppAuth: auth,
      declarations: sources,
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: sources.map((source) => ({
        sourceId: source.source_id,
        methodId: "github-browser",
      })),
    })!;
    expect(deps.sourceIdForConnector!("github-browser")).toBeUndefined();
    expect(auth.resolveConnectionSourceId?.("github-browser")).toBeUndefined();
    for (const source of sources) {
      const instances = deps.instancesForSource!(
        SERVER_OWNER,
        source.source_id,
      );
      expect(instances).toHaveLength(1);
      expect(deps.connectionLink!(instances[0]!, "top_artists")).toBeNull();
    }
  });

  it("normalizes the server owner's address casing the same way subjectId is derived", () => {
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    });
    const connectionId = "conn_123e4567-e89b-42d3-a456-426614174000";
    deps!.bindingStore.registerConnection({
      instance: connectionId,
      sourceId: DECLARATION.source_id,
      method: "spotify",
      label: "Personal",
    });
    expect(deps!.instancesForSubject!(SERVER_OWNER.toUpperCase())).toEqual(
      expect.arrayContaining([`spotify:${SERVER_OWNER}`, connectionId]),
    );
    expect(deps!.instancesForSubject!(SERVER_OWNER.toUpperCase())).toHaveLength(
      2,
    );
  });

  it("returns no instances for a different subject than the configured server owner", () => {
    // This deployment has exactly one owner. A caller presenting a DIFFERENT
    // subject must not be handed this owner's instances -- regression for
    // the factory previously ignoring its subject argument entirely and
    // returning every configured instance unconditionally.
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    });
    expect(deps).toBeDefined();
    const instances = deps!.instancesForSubject!(OTHER_SUBJECT);
    expect(instances).toEqual([]);
  });

  it("restores a registered connection's configured method after restart", () => {
    const options = {
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
      configuredMethods: [
        { sourceId: DECLARATION.source_id, methodId: "spotify" },
      ],
    };
    const firstBoot = createPdppRecordsDeps(options)!;
    const connectionId = "conn_123e4567-e89b-42d3-a456-426614174000";
    firstBoot.bindingStore.registerConnection({
      instance: connectionId,
      sourceId: DECLARATION.source_id,
      method: "spotify",
      label: "Work",
    });

    const nextBoot = createPdppRecordsDeps(options)!;
    expect(nextBoot.configuredMethods.get(connectionId)).toEqual(["spotify"]);
    expect(
      nextBoot.bindingStore
        .listConnections(DECLARATION.source_id)
        .map((item) => item.instance),
    ).toContain(connectionId);
  });
});

describe("createPdppRecordsDeps: readBlobBytes", () => {
  let db: Database.Database;
  beforeEach(() => {
    db = new Database(":memory:");
  });
  afterEach(() => db.close());

  it("reads bytes back through the actual wired store, not a hand-injected reader", async () => {
    const deps = createPdppRecordsDeps({
      pdppAuth: fakePdppAuth(),
      declarations: [DECLARATION],
      db,
      serverOwner: SERVER_OWNER,
      resource: "https://ps.example.com",
      replication: false,
      logger: pino({ level: "silent" }),
    });
    expect(deps).toBeDefined();

    const bytes = new Uint8Array([1, 2, 3, 4]);
    const meta = deps!.store.storeBlobBytes(bytes, "application/octet-stream");

    const readBack = await deps!.readBlobBytes!(meta.blobId);
    expect(readBack).toBeDefined();
    expect(Array.from(readBack!)).toEqual(Array.from(bytes));
  });
});

describe("legacyScopeRecords blob bytes", () => {
  function readerFor(bytes: Uint8Array | undefined) {
    const deps = {
      bindingStore: {},
      reads: () => ({ getBlobBytes: () => bytes }),
    } as unknown as Parameters<typeof legacyScopeRecords>[0];
    return legacyScopeRecords(deps);
  }

  it("does not turn an absent blob into a zero-length payload", () => {
    expect(
      readerFor(undefined).getBlobBytes("synthetic-missing"),
    ).toBeUndefined();
  });

  it("returns an independently owned copy of shared-buffer data", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(3));
    shared.set([1, 2, 3]);
    const returned = readerFor(shared).getBlobBytes("synthetic-blob");
    expect(returned?.buffer).toBeInstanceOf(ArrayBuffer);
    shared[0] = 9;
    expect(Array.from(returned ?? [])).toEqual([1, 2, 3]);
  });

  it("preserves the presence of a zero-length blob", () => {
    const returned = readerFor(new Uint8Array()).getBlobBytes(
      "synthetic-empty",
    );
    expect(returned).toBeInstanceOf(Uint8Array);
    expect(returned?.byteLength).toBe(0);
  });

  it("copies only the requested shared-buffer view", () => {
    const source = new Uint8Array(new SharedArrayBuffer(5));
    source.set([9, 1, 2, 3, 8]);
    const view = source.subarray(1, 4);
    const returned = readerFor(view).getBlobBytes("synthetic-view");
    expect(returned?.buffer).toBeInstanceOf(ArrayBuffer);
    expect(returned?.buffer.byteLength).toBe(3);
    view[1] = 4;
    expect(Array.from(returned ?? [])).toEqual([1, 2, 3]);
  });
});
