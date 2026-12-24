import { fixedModeAuthority as explicitLegacyAuthority } from "@opendatalabs/personal-server-ts-core/test-utils";
import { describe, it, expect, afterEach } from "vitest";
import pino from "pino";
import { createApp } from "./app.js";
import { initializeDatabase } from "./storage/index-schema.js";
import {
  createIndexManager,
  type IndexManager,
} from "./storage/index-manager.js";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import { createTestWallet } from "@opendatalabs/personal-server-ts-core/test-utils";
import { createPdppLookupRecorder } from "@opendatalabs/personal-server-ts-core/pdpp-http/pdpp-lookup-trace";
import { pdppProtectedResourceMetadata } from "@opendatalabs/personal-server-ts-core/pdpp-http/pdpp-well-known";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type { AccessLogReader } from "@opendatalabs/personal-server-ts-core/logging/access-reader";

const ORIGIN = "http://localhost:8080";
const OPERATOR = "operator-secret";
const ownerWallet = createTestWallet(0);
const STORAGE_KINDS = ["record", "stream", "replica", "blob"];

describe("PDPP lookup trace (boot flag PDPP_LOOKUP_TRACE=1)", () => {
  const indexManagers: IndexManager[] = [];
  afterEach(() => {
    for (const manager of indexManagers.splice(0)) manager.close();
  });

  function makeApp(traceOn: boolean) {
    const indexManager = createIndexManager(initializeDatabase(":memory:"));
    indexManagers.push(indexManager);
    const store = createMemoryRecordStore();
    store.ingestBatch(
      [
        {
          instance: "inst_1",
          stream: "playlists",
          key: "pl_1",
          data: { id: "pl_1" },
          emitted_at: "2026-04-01T00:00:00.000Z",
        },
      ],
      () => "mutable_state",
      () => ["id"],
    );
    const recorder = createPdppLookupRecorder(traceOn);
    const app = createApp({
      accountModeAuthority: explicitLegacyAuthority("unswitched"),
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager,
      hierarchyOptions: { dataDir: "/nonexistent-lookup-trace-test" },
      serverOrigin: ORIGIN,
      serverOwner: ownerWallet.address,
      gateway: {
        isRegisteredBuilder: async () => true,
      } as unknown as GatewayClient,
      accessLogWriter: {
        append: async () => undefined,
      } as unknown as AccessLogWriter,
      accessLogReader: {
        list: async () => ({ entries: [], cursor: null }),
      } as unknown as AccessLogReader,
      pdppLookupTrace: recorder
        ? { recorder, operatorToken: OPERATOR }
        : undefined,
      pdpp: {
        store,
        auth: createFixtureAuthorizationService({
          "owner-tok": {
            active: true,
            tokenKind: "owner",
            subjectId: "sub_1",
            instanceIds: ["inst_1"],
          },
        }),
        declarations: createStreamDeclarationRegistry([
          {
            name: "playlists",
            semantics: "mutable_state",
            primaryKey: ["id"],
            cursorField: "emitted_at",
            requiredFields: ["id"],
          },
        ]),
        instancesForSubject: () => ["inst_1"],
        resource: ORIGIN,
      },
    });
    return app;
  }

  const read = (
    app: ReturnType<typeof makeApp>,
    id: string,
    authorization?: string,
  ) =>
    app.request(`/pdpp/operator/lookup-trace/${id}`, {
      headers: authorization ? { Authorization: authorization } : {},
    });

  it("traced off: no request id header and no read route", async () => {
    const app = makeApp(false);
    const res = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok" },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("x-pdpp-request-id")).toBeNull();
    expect((await read(app, "x", `Bearer ${OPERATOR}`)).status).toBe(404);
  });

  it("traces only the PDPP routes: another route carries no request id", async () => {
    const app = makeApp(true);
    const other = await app.request("/health");
    expect(other.status).toBe(200);
    expect(other.headers.get("x-pdpp-request-id")).toBeNull();
    const pdpp = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok" },
    });
    expect(pdpp.headers.get("x-pdpp-request-id")).not.toBeNull();
  });

  it("tracing changes no answer: the same requests get the same status, body and headers, plus the request id", async () => {
    const requests: Array<[string, Record<string, string>]> = [
      ["/v1/streams", { Authorization: "Bearer owner-tok" }],
      ["/v1/streams", {}],
      ["/v1/streams", { Authorization: "Bearer not-a-token" }],
      [
        "/v1/streams",
        { Authorization: "Bearer owner-tok", "PDPP-Version": "9.9" },
      ],
      [
        "/v1/streams",
        { Authorization: "Bearer owner-tok", "PDPP-Version": "0.1" },
      ],
      ["/v1/streams/playlists/records", { Authorization: "Bearer owner-tok" }],
      [
        "/v1/streams/playlists/records?limit=zzz",
        { Authorization: "Bearer owner-tok" },
      ],
      [
        "/v1/streams/playlists/records/pl_1",
        { Authorization: "Bearer owner-tok" },
      ],
      [
        "/v1/streams/playlists/records/missing",
        { Authorization: "Bearer owner-tok" },
      ],
      ["/v1/streams/nope/records", { Authorization: "Bearer owner-tok" }],
      ["/v1/streams/playlists/records", {}],
      ["/pdpp/operator/lookup-trace", { Authorization: `Bearer ${OPERATOR}` }],
    ];
    // A header a response carries by itself, whatever the server, and one the trace adds.
    const varies = new Set(["date", "request-id", "x-pdpp-request-id"]);
    const answer = async (
      app: ReturnType<typeof makeApp>,
      [path, headers]: [string, Record<string, string>],
    ) => {
      const res = await app.request(path, { headers });
      return {
        status: res.status,
        body: (await res.text()).replace(
          /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g,
          "<id>",
        ),
        headers: [...res.headers.entries()]
          .filter(([name]) => !varies.has(name))
          .sort(),
        traced: res.headers.get("x-pdpp-request-id") !== null,
      };
    };
    const off = makeApp(false);
    const on = makeApp(true);
    for (const request of requests) {
      const [untraced, traced] = [
        await answer(off, request),
        await answer(on, request),
      ];
      const route = request[0] === "/pdpp/operator/lookup-trace";
      if (route) {
        // The read route exists only with the trace on; every other path answers the same either way.
        expect(untraced.status).toBe(404);
        expect(traced.status).toBe(200);
        continue;
      }
      expect(
        { ...traced, traced: undefined },
        `${request[0]} ${JSON.stringify(request[1])}`,
      ).toEqual({
        ...untraced,
        traced: undefined,
      });
      expect(untraced.traced).toBe(false);
      expect(traced.traced).toBe(true);
    }
  });

  it("a request that looks up shows its lookups before its decision, readable by the operator", async () => {
    const app = makeApp(true);
    const res = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok" },
    });
    expect(res.status).toBe(200);
    const id = res.headers.get("x-pdpp-request-id")!;
    const trace = await (await read(app, id, `Bearer ${OPERATOR}`)).json();
    const events = trace.events as Array<Record<string, unknown>>;
    const decided = events.findIndex((e) => "decided" in e);
    expect(events[decided]).toMatchObject({
      decided: "proceeded",
      status: 200,
    });
    expect(
      events
        .slice(0, decided)
        .some((e) => STORAGE_KINDS.includes(e.kind as string)),
    ).toBe(true);
    expect(events.at(-1)).toMatchObject({ complete: true });
  });

  it("a refusal on an unsupported contract decides before any storage lookup and tried no contract", async () => {
    const app = makeApp(true);
    const res = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok", "PDPP-Version": "9.9" },
    });
    expect(res.status).toBe(400);
    const trace = await (
      await read(
        app,
        res.headers.get("x-pdpp-request-id")!,
        `Bearer ${OPERATOR}`,
      )
    ).json();
    const events = trace.events as Array<Record<string, unknown>>;
    const decided = events.findIndex((e) => "decided" in e);
    expect(events[decided]).toMatchObject({ decided: "refused", status: 400 });
    expect(
      events
        .slice(0, decided)
        .some((e) => STORAGE_KINDS.includes(e.kind as string)),
    ).toBe(false);
    expect(trace.contractAttempts).toEqual([]);
  });

  it("a supported contract records exactly the served digest of that contract", async () => {
    const app = makeApp(true);
    const res = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok", "PDPP-Version": "0.1" },
    });
    const trace = await (
      await read(
        app,
        res.headers.get("x-pdpp-request-id")!,
        `Bearer ${OPERATOR}`,
      )
    ).json();
    const served = pdppProtectedResourceMetadata({
      resource: "",
      coreQueryBase: "/v1",
    }).pdpp_served_contracts;
    expect(trace.contractAttempts).toEqual([
      served.find((entry) => entry.version === "0.1")!.digest,
    ]);
  });

  it("only the operator credential reads a trace; an unrecorded request is no observation", async () => {
    const app = makeApp(true);
    const res = await app.request("/v1/streams", {
      headers: { Authorization: "Bearer owner-tok" },
    });
    const id = res.headers.get("x-pdpp-request-id")!;
    expect((await read(app, id, "Bearer owner-tok")).status).toBe(403);
    expect((await read(app, id)).status).toBe(401);
    expect(
      (
        await read(
          app,
          "00000000-0000-4000-8000-000000000000",
          `Bearer ${OPERATOR}`,
        )
      ).status,
    ).toBe(404);
  });

  it("lists each contract selection with the version token sent and the Request-Id its own answer carried", async () => {
    const app = makeApp(true);
    const exact = await app.request("/v1/streams/playlists/records", {
      headers: { Authorization: "Bearer owner-tok", "PDPP-Version": "0.1" },
    });
    const alias = await app.request("/v1/streams/playlists/records", {
      headers: { Authorization: "Bearer owner-tok", "PDPP-Version": "v0.1" },
    });
    const listed = await app.request("/pdpp/operator/lookup-trace", {
      headers: { Authorization: `Bearer ${OPERATOR}` },
    });
    expect(listed.status).toBe(200);
    const { receipts } = (await listed.json()) as {
      receipts: Array<Record<string, unknown>>;
    };
    const served = pdppProtectedResourceMetadata({
      resource: "",
      coreQueryBase: "/v1",
    }).pdpp_served_contracts[0]!.digest;
    expect(
      receipts.find(
        (r) => r.responseRequestId === exact.headers.get("request-id"),
      ),
    ).toMatchObject({
      requestedVersion: "0.1",
      contractAttempts: [served],
      complete: true,
    });
    expect(
      receipts.find(
        (r) => r.responseRequestId === alias.headers.get("request-id"),
      ),
    ).toMatchObject({
      requestedVersion: "v0.1",
      contractAttempts: [],
    });
    const forbidden = await app.request("/pdpp/operator/lookup-trace", {
      headers: { Authorization: "Bearer owner-tok" },
    });
    expect(forbidden.status).toBe(403);
  });
});
