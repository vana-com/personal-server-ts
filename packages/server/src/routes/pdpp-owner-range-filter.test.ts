/**
 * Owner range filters (spec-core §8 "List records": "Owner-token
 * current-capability reads MAY accept ... range filters explicitly declared by
 * current serving metadata"; "range filters (`gte`, `gt`, `lte`, `lt`) apply
 * only to fields declared in `query.range_filters`").
 *
 * The owner's stream metadata reports `query.range_filters`; the owner's read
 * must serve exactly what it reports. Exact filters and client-token filters
 * stay refused.
 */
import Database from "better-sqlite3";
import type { Hono } from "hono";
import { describe, expect, it } from "vitest";
import {
  createRecordQuery,
  createGrantHistory,
  openLocalDb,
  type SqlDriver,
  type SqlValue,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type {
  Grant,
  PdppTokenContext,
} from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import {
  pdppRecordsRoutes,
  type PdppRecordsRouteDeps,
} from "./pdpp-records.js";

const schema = {
  type: "object",
  properties: {
    id: { type: "string" },
    title: { type: "string" },
    count: { type: ["integer", "null"] },
    score: { type: "number" },
    created_at: { type: ["string", "null"], format: "date-time" },
    day: { type: ["string", "null"], format: "date" },
  },
  required: ["id"],
};

const declarations = createStreamDeclarationRegistry([
  {
    name: "events",
    semantics: "mutable_state",
    primaryKey: ["id"],
    cursorField: "created_at",
    requiredFields: ["id"],
    schema,
    query: {
      range_filters: {
        created_at: ["gte", "gt", "lt"],
        day: ["gte", "gt", "lte", "lt"],
        count: ["gte", "gt", "lte", "lt"],
        score: ["gte", "lt"],
        // Declared, but a plain string has no comparison in the spec: refused.
        title: ["gte"],
      },
    },
  },
  {
    // Declares nothing: every range filter on it is refused.
    name: "plain",
    semantics: "mutable_state",
    primaryKey: ["id"],
    cursorField: "created_at",
    requiredFields: ["id"],
    schema,
  },
]);

/** What each record holds. `created_at` mixes offsets, nulls and junk. */
const RECORDS: Record<string, Record<string, unknown>> = {
  e1: {
    created_at: "2026-05-05T10:00:00+02:00", // 08:00Z
    day: "2026-03-01",
    count: 5,
    score: 0.5,
  },
  e2: {
    created_at: "2026-05-05T08:59:59Z",
    day: "2026-03-02",
    count: 3,
    score: -1,
  },
  e3: {
    created_at: "2026-05-05T09:00:00Z",
    day: "2026-03-03",
    count: 10,
    score: 2.25,
  },
  e4: { created_at: null, day: null, count: null, score: null },
  e5: { day: "2026-03-01" }, // created_at, count, score absent
  e6: { created_at: "not a time", day: "2026-3-1", count: "7", score: "high" },
  e7: {
    created_at: "2026-05-04T23:00:00Z",
    day: "2026-02-28",
    count: 5,
    score: 1000,
  },
};

const OWNER: PdppTokenContext = {
  active: true,
  tokenKind: "owner",
  subjectId: "sub_1",
  instanceIds: ["inst_1"],
};
const headers = { Authorization: "Bearer owner" };

function clientGrant(): Grant {
  return {
    version: "0.1.0",
    grant_id: "grant_1",
    issued_at: "2026-01-01T00:00:00Z",
    subject: { id: "sub_1" },
    client: { client_id: "client_1" },
    source: { kind: "provider_native", id: "src_1" },
    source_declaration: { version: "1" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [
      {
        name: "events",
        instance_ids: ["inst_1"],
        fields: ["id", "created_at"],
      },
    ],
  };
}

function appFor(deps: Partial<PdppRecordsRouteDeps>) {
  return pdppRecordsRoutes({
    store: createMemoryRecordStore(),
    auth: createFixtureAuthorizationService({
      owner: OWNER,
      client: {
        active: true,
        tokenKind: "client",
        subjectId: "sub_1",
        grant: clientGrant(),
      },
    }),
    declarations,
    ownerSubjectId: "sub_1",
    accountStorageMode: { owner: "sub_1", read: () => "unswitched" },
    instancesForSubject: () => ["inst_1"],
    ...deps,
  });
}

/** The unswitched account: records in the legacy store. */
function legacyApp(): Hono {
  const store = createMemoryRecordStore();
  store.ingestBatch(
    Object.entries(RECORDS).map(([key, data], i) => ({
      instance: "inst_1",
      stream: "events",
      key,
      data: { id: key, title: `t-${key}`, ...data },
      emitted_at: `2026-04-0${i + 1}T00:00:00.000Z`,
    })),
    () => "mutable_state",
    () => ["id"],
  );
  return appFor({ store });
}

/** The switched account: records in the local database, read through history. */
async function switchedApp(): Promise<Hono> {
  const db = new Database(":memory:");
  const driver: SqlDriver = {
    info: { sqliteVersion: "3.22.0", host: "node", persistent: false },
    async query<R extends Record<string, SqlValue>>(
      sql: string,
      params: readonly SqlValue[] = [],
    ) {
      const stmt = db.prepare(sql);
      if (stmt.reader) return stmt.all(...params) as R[];
      stmt.run(...params);
      return [];
    },
    async batch(statements) {
      return db.transaction(() => ({
        changes: statements.map(({ sql, params = [] }) => {
          const stmt = db.prepare(sql);
          return stmt.reader
            ? (stmt.all(...params), 0)
            : stmt.run(...params).changes;
        }),
      }))();
    },
    async close() {
      db.close();
    },
  };
  await openLocalDb(driver, {
    owner: "0xowner",
    network: "test",
    deviceId: "owner-range",
  });
  const scope = controlScope("fixture", "");
  db.prepare(
    "INSERT INTO connections(connection_id,connector,ns,generation,control_state) VALUES (?, 'fixture', '', 1, 'active')",
  ).run(scope);
  const insert = db.prepare(
    "INSERT INTO records(connection_id,stream,record_key,pk_hash,body,stamp_o,stamp_r,body_sha256) VALUES (?, 'events', ?, ?, ?, ?, 'fixture', 'fixture')",
  );
  Object.entries(RECORDS).forEach(([key, data], i) => {
    insert.run(
      scope,
      key,
      key,
      JSON.stringify({ id: key, title: `t-${key}`, ...data }),
      Date.parse("2026-04-01T00:00:00Z") + i * 1000,
    );
  });
  const link = () => ({ connector: "fixture", namespace: "" });
  return appFor({
    accountStorageMode: { owner: "sub_1", read: () => "switched" },
    recordQuery: createRecordQuery(driver),
    recordHistory: createGrantHistory(driver, link),
  });
}

const list = async (
  app: Hono,
  query: string,
  path = "/streams/events/records",
) => app.request(`${path}?${query}`, { headers });

const ids = (body: { data: { id: string }[] }) => body.data.map((r) => r.id);

describe.each([
  ["unswitched (legacy store)", legacyApp as () => Hono | Promise<Hono>],
  ["switched (local database)", switchedApp],
])("owner range filters, %s", (_name, build) => {
  it("keeps the owner metadata and the read in agreement: a declared filter is served", async () => {
    const app = await build();
    const meta = await (
      await app.request("/streams/events", { headers })
    ).json();
    expect(meta.query.range_filters.created_at).toEqual(["gte", "gt", "lt"]);

    const res = await list(
      app,
      "filter[created_at][gte]=2026-05-05T08:00:00Z&filter[created_at][lt]=2026-05-05T09:00:00Z",
    );
    expect(res.status).toBe(200);
    // Current cursor_field order (descending); the +02:00 value is 08:00Z.
    expect(ids(await res.json())).toEqual(["e2", "e1"]);
  });

  it("compares by instant, gt and lt strictly, gte inclusive", async () => {
    const app = await build();
    const gt = await list(
      app,
      "filter[created_at][gt]=2026-05-05T08:00:00Z&filter[created_at][lt]=2026-05-05T09:00:00Z",
    );
    expect(ids(await gt.json())).toEqual(["e2"]);
    const gte = await list(app, "filter[created_at][gte]=2026-05-05T09:00:00Z");
    expect(ids(await gte.json())).toEqual(["e3"]);
    // The same instant written with another offset.
    const offset = await list(
      app,
      "filter[created_at][gte]=" +
        encodeURIComponent("2026-05-05T11:00:00+02:00"),
    );
    expect(ids(await offset.json())).toEqual(["e3"]);
  });

  it("never matches null, absent or invalid stored values, which stay in the plain list", async () => {
    const app = await build();
    const filtered = await (
      await list(app, "filter[created_at][gte]=0001-01-01T00:00:00Z")
    ).json();
    expect(ids(filtered)).toEqual(["e3", "e2", "e1", "e7"]);
    const plain = await (await list(app, "limit=100")).json();
    expect(ids(plain)).toEqual(expect.arrayContaining(["e4", "e5", "e6"]));
  });

  it("serves a declared date field by calendar date", async () => {
    const app = await build();
    const res = await list(
      app,
      "filter[day][gte]=2026-03-01&filter[day][lte]=2026-03-02",
    );
    // Every record with a valid `day` between the bounds.
    expect(new Set(ids(await res.json()))).toEqual(new Set(["e1", "e2", "e5"]));
  });

  it("serves a declared integer or number field by numeric comparison", async () => {
    const app = await build();
    // Current cursor_field order (descending) holds among the matches.
    const between = await list(
      app,
      "filter[count][gte]=3&filter[count][lt]=10",
    );
    expect(ids(await between.json())).toEqual(["e2", "e1", "e7"]);
    const gt = await list(app, "filter[count][gt]=5");
    expect(ids(await gt.json())).toEqual(["e3"]);
    const lte = await list(app, "filter[count][lte]=3");
    expect(ids(await lte.json())).toEqual(["e2"]);
    // A bound need not be an integer; the comparison is numeric, not textual
    // ("10" sorts before "5" as text).
    const fractional = await list(app, "filter[count][gte]=4.5");
    expect(ids(await fractional.json())).toEqual(["e3", "e1", "e7"]);
    const number = await list(app, "filter[score][gte]=-1&filter[score][lt]=1");
    expect(ids(await number.json())).toEqual(["e2", "e1"]);
    const exponent = await list(app, "filter[score][gte]=1e3");
    expect(ids(await exponent.json())).toEqual(["e7"]);
    // Null, absent and a string stored in a number field never match.
    const all = await list(app, "filter[count][gte]=-1e9&limit=100");
    expect(ids(await all.json())).toEqual(["e3", "e2", "e1", "e7"]);
  });

  it("refuses an undeclared field, an operator the field does not list, and a malformed value", async () => {
    const app = await build();
    for (const query of [
      "filter[title][gte]=Bravo", // declared, but a plain string
      "filter[nope][gte]=2026-01-01", // not a field
      "filter[created_at][lte]=2026-05-05T09:00:00Z", // operator not listed
      "filter[created_at][gte]=2026-05-05", // date on a date-time field
      "filter[day][gte]=2026-03-01T00:00:00Z", // date-time on a date field
      "filter[day][gte]=2026-02-30", // impossible calendar date
      "filter[created_at][gte]=2016-12-30T23:59:60Z", // not a real leap second
      "filter[created_at][gte]=", // empty
      "filter[count][gte]=abc", // not a number
      "filter[count][gte]=", // empty
      "filter[count][gte]=Infinity",
      "filter[count][gte]=1e999", // overflows to infinity
      "filter[count][gte]=0x10",
      "filter[score][lte]=1", // operator not listed
    ]) {
      const res = await list(app, query);
      expect(res.status, query).toBe(400);
      const body = await res.json();
      expect(["invalid_request", "unknown_field"], query).toContain(
        body.error.code,
      );
      expect(body.error.type).toBe("invalid_request_error");
      expect(body.data).toBeUndefined();
    }
  });

  it("keeps refusing exact filters and malformed filter shapes", async () => {
    const app = await build();
    for (const query of [
      "filter[title]=t-e1",
      "filter[created_at]=2026-05-05T09:00:00Z",
      "filter[created_at][regex]=x",
      "filter[created_at][gte][x]=2026-05-05T09:00:00Z",
      "filter=anything",
      "filter[created_at][gte]=2026-05-05T09:00:00Z&filter[created_at][gte]=2026-05-05T10:00:00Z",
    ]) {
      const res = await list(app, query);
      expect(res.status, query).toBe(400);
      expect((await res.json()).error.code).toBe("invalid_request");
    }
  });

  it("refuses a stream that declares no range filters", async () => {
    const app = await build();
    const res = await list(
      app,
      "filter[created_at][gte]=2026-05-05T09:00:00Z",
      "/streams/plain/records",
    );
    expect(res.status).toBe(400);
  });

  it("refuses a filter on a change session, which this read does not bind", async () => {
    const app = await build();
    const res = await list(
      app,
      "changes_since=beginning&filter[created_at][gte]=2026-05-05T09:00:00Z",
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe("invalid_request");
  });

  it("refuses every filter from a client token, before any declaration is read", async () => {
    const app = await build();
    for (const stream of ["events", "undeclared-stream"]) {
      const res = await app.request(
        `/streams/${stream}/records?filter[created_at][gte]=2026-05-05T09:00:00Z`,
        { headers: { Authorization: "Bearer client" } },
      );
      expect(res.status).toBe(400);
      expect((await res.json()).error.code).toBe("invalid_request");
    }
  });

  it("pages a filtered read, and a cursor works only under the filter it was issued for", async () => {
    const app = await build();
    const filter = "filter[created_at][gte]=2026-05-05T08:00:00Z";
    const first = await (await list(app, `${filter}&limit=2`)).json();
    expect(ids(first)).toEqual(["e3", "e2"]);
    expect(first.has_more).toBe(true);
    const cursor = encodeURIComponent(first.next_cursor);

    const second = await (
      await list(app, `${filter}&limit=2&cursor=${cursor}`)
    ).json();
    expect(ids(second)).toEqual(["e1"]);
    expect(second.has_more).toBe(false);

    for (const other of [
      "limit=2", // no filter
      "filter[created_at][gte]=2026-05-05T08:30:00Z&limit=2", // another bound
      `${filter}&filter[created_at][lt]=2026-05-06T00:00:00Z&limit=2`, // one more
    ]) {
      const res = await list(app, `${other}&cursor=${cursor}`);
      expect(res.status, other).toBe(400);
      expect((await res.json()).error.code).toBe("invalid_cursor");
    }
    // The same set written in the other order is the same context.
    const reordered = await list(
      app,
      `limit=2&filter[created_at][gte]=2026-05-05T08:00:00Z&cursor=${cursor}`,
    );
    expect(reordered.status).toBe(200);
  });

  it("serves a cursor issued without a filter only without one", async () => {
    const app = await build();
    const first = await (await list(app, "limit=2")).json();
    const res = await list(
      app,
      `filter[created_at][gte]=2026-05-05T08:00:00Z&limit=2&cursor=${encodeURIComponent(first.next_cursor)}`,
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe("invalid_cursor");
  });
});

describe("owner filters on other routes", () => {
  it("still refuses a filter on the stream list, stream metadata and a single record", async () => {
    const app = await legacyApp();
    for (const path of [
      "/streams",
      "/streams/events",
      "/streams/events/records/e1",
    ]) {
      const res = await app.request(
        `${path}?filter[created_at][gte]=2026-05-05T09:00:00Z`,
        { headers },
      );
      expect(res.status, path).toBe(400);
    }
  });
});
