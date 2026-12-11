/**
 * Owner-token record reads: the schema-required floor and the known-field set
 * (spec-core §8 "List records" `fields`; "Absent and null fields"; the
 * `unknown_field` error).
 *
 * "For an owner token, the effective projection is the read's `fields` or
 * resolved `view` projection plus schema-required fields." (Effective
 * projection; 8.L2223e). `unknown_field` (400): "Owner-token current-capability
 * read requests a field absent from the current stream schema" (8.L2416a).
 *
 * An owner token can cover instances of several sources, and each source
 * declares the stream on its own. A row's required fields and the known-field
 * set therefore come from the declaration of the instance the row belongs to,
 * never from the first candidate. Core says nothing about an owner read over
 * declarations that disagree about a requested field, so that read is refused
 * with an explicit `invalid_request` instead of being answered from one of them.
 */
import { describe, expect, it } from "vitest";
import type {
  RecordQuery,
  StoredRecord,
} from "@opendatalabs/personal-server-ts-core/localdb";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import {
  createMemoryRecordStore,
  createSourceStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import { pdppRecordsRoutes } from "./pdpp-records.js";

const SOURCE_A = "https://example.test/connectors/a";
const SOURCE_B = "https://example.test/connectors/b";

const BODIES: Record<string, Record<string, Record<string, unknown>>> = {
  a1: { r1: { id: "r1", name: "Ann", title: "Mrs", secret: "s-a" } },
  b1: { k1: { key: "k1", name: "Bob", secret: "s-b" } },
};

function stored(
  recordKey: string,
  body: Record<string, unknown>,
): StoredRecord {
  return {
    stream: "items",
    recordKey,
    pkHash: `h-${recordKey}`,
    body: JSON.stringify(body),
    emittedAt: 1_700_000_000_000,
  };
}

const recordQuery = {
  async listRecords(input: { connectionId: string }) {
    const rows = BODIES[input.connectionId] ?? {};
    return {
      records: Object.entries(rows).map(([key, body]) => stored(key, body)),
      nextCursor: null,
    };
  },
  async getRecord(input: { connectionId: string; recordKey: string }) {
    const body = BODIES[input.connectionId]?.[input.recordKey];
    return body ? stored(input.recordKey, body) : null;
  },
} as unknown as RecordQuery;

function app(token: Partial<PdppTokenContext>) {
  return pdppRecordsRoutes({
    store: createMemoryRecordStore(),
    auth: createFixtureAuthorizationService({
      owner: { active: true, tokenKind: "owner", subjectId: "sub_1", ...token },
    }),
    declarations: createSourceStreamDeclarationRegistry([
      {
        sourceId: SOURCE_A,
        instance: "a1",
        streams: [
          {
            name: "items",
            semantics: "mutable_state",
            primaryKey: ["id"],
            requiredFields: ["id"],
            declaredFields: ["id", "name", "title", "secret"],
          },
        ],
      },
      {
        sourceId: SOURCE_B,
        instance: "b1",
        streams: [
          {
            name: "items",
            semantics: "mutable_state",
            primaryKey: ["key"],
            requiredFields: ["key"],
            declaredFields: ["key", "name", "secret"],
          },
        ],
      },
    ]),
    ownerSubjectId: "sub_1",
    accountStorageMode: { owner: "sub_1", read: () => "switched" },
    recordQuery,
    instancesForSubject: () => ["a1", "b1"],
    instancesForSource: (_subject, sourceId) =>
      sourceId === SOURCE_A ? ["a1"] : sourceId === SOURCE_B ? ["b1"] : [],
    sourceIdForConnector: (connector) =>
      ({ a: SOURCE_A, b: SOURCE_B })[connector],
  });
}

const get = (a: ReturnType<typeof app>, path: string) =>
  a.request(`/streams/items/records${path}`, {
    headers: { Authorization: "Bearer owner" },
  });

const dataOf = async (response: Response) =>
  (
    (await response.json()) as {
      data: { instance_id: string; data: unknown }[];
    }
  ).data;

describe("owner read of one source", () => {
  const owner = () => app({ sourceId: SOURCE_A });

  it("keeps the schema-required fields in a sparse list (8.L2223e)", async () => {
    const res = await get(owner(), "?fields=name");
    expect(res.status).toBe(200);
    expect((await dataOf(res)).map((row) => row.data)).toEqual([
      { id: "r1", name: "Ann" },
    ]);
  });

  it("keeps the schema-required fields in a sparse single-record read", async () => {
    const res = await get(owner(), "/r1?fields=name");
    expect(res.status).toBe(200);
    expect(((await res.json()) as { data: unknown }).data).toEqual({
      id: "r1",
      name: "Ann",
    });
  });

  it("refuses an undeclared field in a list with 400 unknown_field (8.L2416a)", async () => {
    const res = await get(owner(), "?fields=name,not_a_field");
    expect(res.status).toBe(400);
    const { error } = (await res.json()) as {
      error: { code: string; param?: string; message: string };
    };
    expect(error.code).toBe("unknown_field");
    expect(error.param).toBe("fields");
    expect(error.message).toContain("not_a_field");
  });

  it("refuses an undeclared field in a single-record read with 400 unknown_field", async () => {
    const res = await get(owner(), "/r1?fields=not_a_field");
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe(
      "unknown_field",
    );
  });

  it("serves the whole record when no fields are named", async () => {
    const res = await get(owner(), "");
    expect((await dataOf(res)).map((row) => row.data)).toEqual([BODIES.a1!.r1]);
  });
});

describe("owner read across sources that declare the stream differently", () => {
  const owner = () => app({ instanceIds: ["a1", "b1"] });

  it("gives each row the required fields of its own instance's declaration", async () => {
    const res = await get(owner(), "?fields=name");
    expect(res.status).toBe(200);
    const byInstance = Object.fromEntries(
      (await dataOf(res)).map((row) => [row.instance_id, row.data]),
    );
    expect(byInstance).toEqual({
      a1: { id: "r1", name: "Ann" },
      b1: { key: "k1", name: "Bob" },
    });
  });

  it("gives a single record the required fields of the instance it belongs to", async () => {
    const res = await get(owner(), "/k1?instance_id=b1&fields=name");
    expect(res.status).toBe(200);
    expect(((await res.json()) as { data: unknown }).data).toEqual({
      key: "k1",
      name: "Bob",
    });
  });

  it("refuses a field that only some of the declarations know, naming the ambiguity", async () => {
    const res = await get(owner(), "?fields=name,title");
    expect(res.status).toBe(400);
    const { error } = (await res.json()) as {
      error: { code: string; param?: string; message: string };
    };
    expect(error.code).toBe("invalid_request");
    expect(error.param).toBe("fields");
    expect(error.message).toContain("title");
    expect(error.message).toMatch(/not all|some/);
  });

  it("answers the same field from one source once the read names that source", async () => {
    const res = await get(owner(), "?source=a&fields=name,title");
    expect(res.status).toBe(200);
    expect((await dataOf(res)).map((row) => row.data)).toEqual([
      { id: "r1", name: "Ann", title: "Mrs" },
    ]);
  });

  it("refuses a field that none of the declarations know with unknown_field", async () => {
    const res = await get(owner(), "?fields=not_a_field");
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe(
      "unknown_field",
    );
  });
});
