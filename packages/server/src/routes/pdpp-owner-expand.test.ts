import { describe, expect, it } from "vitest";
import type { RecordQuery } from "@opendatalabs/personal-server-ts-core/localdb";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { pdppRecordsRoutes } from "./pdpp-records.js";

// spec-core §8 "Expansion": owner reads serve declared `expand[]`; an
// undeclared relation is 400 `invalid_expand`; a client token is refused
// with 400 `invalid_request` before any declaration lookup.

const declarations = createStreamDeclarationRegistry([
  {
    name: "conversations",
    semantics: "mutable_state",
    primaryKey: ["id"],
    cursorField: "emitted_at",
    requiredFields: ["id"],
    query: {
      expand: [
        { name: "messages", default_limit: 2, max_limit: 3 },
        { name: "owner", default_limit: 1 },
      ],
    },
    relationships: [
      {
        name: "messages",
        stream: "messages",
        foreign_key: "conversation_id",
        cardinality: "has_many",
      },
      {
        name: "owner",
        stream: "people",
        foreign_key: "conversation_id",
        cardinality: "has_one",
      },
      {
        name: "undeclared_link",
        stream: "messages",
        foreign_key: "conversation_id",
        cardinality: "has_many",
      },
    ],
  },
  {
    name: "messages",
    semantics: "append_only",
    primaryKey: ["id"],
    cursorField: "emitted_at",
    requiredFields: ["id"],
  },
  {
    name: "people",
    semantics: "mutable_state",
    primaryKey: ["id"],
    cursorField: "emitted_at",
    requiredFields: ["id"],
  },
] as never);

const rows: Record<string, Record<string, unknown>[]> = {
  conversations: [{ id: "c1" }, { id: "c2" }],
  messages: [
    { id: "m3", conversation_id: "c1" },
    { id: "m1", conversation_id: "c1" },
    { id: "m2", conversation_id: "c1" },
    { id: "m4", conversation_id: "c1", emitted_at: "2020-01-01" },
    { id: "mx", conversation_id: "c2" },
  ],
  people: [{ id: "p1", conversation_id: "c1" }],
};

const stored = (stream: string, data: Record<string, unknown>) => ({
  stream,
  recordKey: String(data.id),
  pkHash: String(data.id),
  body: JSON.stringify(data),
  emittedAt: 0,
});

function recordQuery(): RecordQuery {
  return {
    async listRecords({ connectionId, stream }) {
      return {
        records:
          connectionId === "inst_1"
            ? (rows[stream] ?? []).map((r) => stored(stream, r))
            : [],
        nextCursor: null,
      };
    },
    async getRecord({ connectionId, stream, recordKey }) {
      const found = (rows[stream] ?? []).find((r) => r.id === recordKey);
      return connectionId === "inst_1" && found ? stored(stream, found) : null;
    },
    async changesSince() {
      return "gone";
    },
    async *streamRecords() {},
  } as RecordQuery;
}

function app() {
  const tokens: Record<string, PdppTokenContext> = {
    owner: {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
      instanceIds: ["inst_1"],
    },
    client: { active: true, tokenKind: "client", subjectId: "sub_1" },
  };
  return pdppRecordsRoutes({
    store: createMemoryRecordStore(),
    auth: createFixtureAuthorizationService(tokens),
    declarations,
    ownerSubjectId: "sub_1",
    accountStorageMode: { owner: "sub_1", read: () => "switched" },
    instancesForSubject: () => ["inst_1"],
    recordQuery: recordQuery(),
  });
}

const get = (path: string, token = "owner") =>
  app().request(path, { headers: { Authorization: `Bearer ${token}` } });

describe("owner expand[]", () => {
  it("keeps the identifying field of a sparse read while expanding", async () => {
    // Core "Effective projection": an owner's `fields` projection still
    // carries the schema-required fields, with or without `expand[]`.
    const res = await get(
      "/streams/conversations/records?fields=title&expand[]=messages",
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    const c1 = body.data.find((r: { id: string }) => r.id === "c1");
    expect(c1).toBeDefined();
    expect(c1.expanded.messages.object).toBe("list");
  });

  it("serves a declared has_many on a list with the declared default limit", async () => {
    const res = await get("/streams/conversations/records?expand[]=messages");
    expect(res.status).toBe(200);
    const body = await res.json();
    const c1 = body.data.find((r: { id: string }) => r.id === "c1");
    expect(c1.expanded.messages.object).toBe("list");
    expect(c1.expanded.messages.has_more).toBe(true);
    // Ordered by the child stream's cursor field (absent last), then key.
    expect(c1.expanded.messages.data.map((r: { id: string }) => r.id)).toEqual([
      "m4",
      "m1",
    ]);
    expect(c1.expanded.messages.data[0].data.conversation_id).toBe("c1");
    expect(c1.expanded.messages.data[0].object).toBe("record");
    expect(c1.expanded.messages.data[0].stream).toBe("messages");
    const c2 = body.data.find((r: { id: string }) => r.id === "c2");
    expect(c2.expanded.messages.data.map((r: { id: string }) => r.id)).toEqual([
      "mx",
    ]);
    expect(c2.expanded.messages.has_more).toBe(false);
  });

  it("serves a declared has_many on a single-record read and respects expand_limit", async () => {
    const res = await get(
      "/streams/conversations/records/c1?expand[]=messages&expand_limit[messages]=3",
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(
      body.expanded.messages.data.map((r: { id: string }) => r.id),
    ).toEqual(["m4", "m1", "m2"]);
    expect(body.expanded.messages.has_more).toBe(true);
  });

  it("rejects expand_limit above the declared max_limit", async () => {
    const res = await get(
      "/streams/conversations/records/c1?expand[]=messages&expand_limit[messages]=4",
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe("invalid_expand");
  });

  it("serves has_one as one record, or null when none matches", async () => {
    const one = await (
      await get("/streams/conversations/records/c1?expand[]=owner")
    ).json();
    expect(one.expanded.owner.id).toBe("p1");
    const none = await (
      await get("/streams/conversations/records/c2?expand[]=owner")
    ).json();
    expect(none.expanded.owner).toBeNull();
  });

  it("leaves expanded off a read that does not ask", async () => {
    const body = await (await get("/streams/conversations/records/c1")).json();
    expect(body.expanded).toBeUndefined();
  });

  it.each([
    "expand[]=undeclared_link",
    "expand[]=nope",
    "expand[]=messages&expand[]=nope",
    "expand_limit[nope]=2",
  ])("rejects an undeclared relation (%s) as invalid_expand", async (query) => {
    for (const path of [
      "/streams/conversations/records",
      "/streams/conversations/records/c1",
    ]) {
      const res = await get(`${path}?${query}`);
      expect(res.status).toBe(400);
      expect((await res.json()).error.code).toBe("invalid_expand");
    }
  });

  it("rejects expand_limit on has_one, a non-positive limit, and an un-expanded relation as invalid_expand", async () => {
    for (const query of [
      "expand[]=owner&expand_limit[owner]=2",
      "expand[]=messages&expand_limit[messages]=0",
      "expand[]=messages&expand_limit[messages]=x",
      "expand[]=owner&expand_limit[messages]=2",
    ]) {
      const res = await get(`/streams/conversations/records/c1?${query}`);
      expect(res.status).toBe(400);
      expect((await res.json()).error.code).toBe("invalid_expand");
    }
  });

  it("rejects a client token with invalid_request, declared relation or not", async () => {
    for (const query of [
      "expand[]=messages",
      "expand[]=nope",
      "expand_limit[messages]=2",
    ]) {
      for (const path of [
        "/streams/conversations/records",
        "/streams/conversations/records/c1",
      ]) {
        const res = await get(`${path}?${query}`, "client");
        expect(res.status).toBe(400);
        expect((await res.json()).error.code).toBe("invalid_request");
      }
    }
  });

  it("rejects expansion on a changes_since read", async () => {
    const res = await get(
      "/streams/conversations/records?changes_since=beginning&expand[]=messages",
    );
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe("invalid_request");
  });
});

// An unswitched account reads through the legacy reader. The stream metadata
// lists `query.expand` there too, so the legacy reader serves the same
// expansion as the linked store; it never answers a declared relation with a
// retryable STREAM_READ_UNAVAILABLE.
function legacyApp() {
  const store = createMemoryRecordStore();
  const seed = (
    instance: string,
    stream: string,
    data: Record<string, unknown>,
  ) => ({
    instance,
    stream,
    key: String(data.id),
    data,
    emitted_at: "2026-01-02T00:00:00Z",
    op: "upsert" as const,
  });
  store.ingestBatch(
    [
      ...Object.entries(rows).flatMap(([stream, list]) =>
        list.map((data) => seed("inst_1", stream, data)),
      ),
      // Another instance's child never joins an inst_1 parent.
      seed("inst_2", "messages", { id: "m9", conversation_id: "c1" }),
    ],
    (stream) => (stream === "messages" ? "append_only" : "mutable_state"),
    () => ["id"],
  );
  return pdppRecordsRoutes({
    store,
    auth: createFixtureAuthorizationService({
      owner: {
        active: true,
        tokenKind: "owner",
        subjectId: "sub_1",
        instanceIds: ["inst_1"],
      },
    }),
    declarations,
    ownerSubjectId: "sub_1",
    accountStorageMode: { owner: "sub_1", read: () => "unswitched" },
    instancesForSubject: () => ["inst_1"],
  });
}

const getLegacy = (path: string) =>
  legacyApp().request(path, { headers: { Authorization: "Bearer owner" } });

describe("owner expand[] on the legacy reader", () => {
  it("still lists the declared relations in stream metadata", async () => {
    const res = await getLegacy("/streams/conversations");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.query.expand.map((e: { name: string }) => e.name)).toEqual([
      "messages",
      "owner",
    ]);
  });

  it("serves a declared has_many on a list, in the same shape and order", async () => {
    const res = await getLegacy(
      "/streams/conversations/records?expand[]=messages",
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    const c1 = body.data.find((r: { id: string }) => r.id === "c1");
    expect(c1.expanded.messages.object).toBe("list");
    expect(c1.expanded.messages.has_more).toBe(true);
    expect(c1.expanded.messages.data.map((r: { id: string }) => r.id)).toEqual([
      "m4",
      "m1",
    ]);
    expect(c1.expanded.messages.data[0].object).toBe("record");
    expect(c1.expanded.messages.data[0].stream).toBe("messages");
    const c2 = body.data.find((r: { id: string }) => r.id === "c2");
    expect(c2.expanded.messages).toEqual({
      object: "list",
      data: [expect.objectContaining({ id: "mx" })],
      has_more: false,
    });
  });

  it("serves a single-record read with expand_limit, without other instances' children", async () => {
    const res = await getLegacy(
      "/streams/conversations/records/c1?expand[]=messages&expand_limit[messages]=3",
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(
      body.expanded.messages.data.map((r: { id: string }) => r.id),
    ).toEqual(["m4", "m1", "m2"]);
    expect(body.expanded.messages.has_more).toBe(true);
  });

  it("serves has_one as one record, or null when none matches", async () => {
    const one = await (
      await getLegacy("/streams/conversations/records/c1?expand[]=owner")
    ).json();
    expect(one.expanded.owner.id).toBe("p1");
    const none = await (
      await getLegacy("/streams/conversations/records/c2?expand[]=owner")
    ).json();
    expect(none.expanded.owner).toBeNull();
  });

  it("still refuses an undeclared relation as invalid_expand", async () => {
    const res = await getLegacy("/streams/conversations/records?expand[]=nope");
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe("invalid_expand");
  });
});
