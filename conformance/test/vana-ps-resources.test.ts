// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  assessFamilies,
  ObservedConformanceFailure,
  RESOURCE_CASES,
  runFamilyAssertions,
  runFamilyCase,
} from "@pdpp/conformance-suite";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies, vanaFamiliesWithSetup } from "../src/vana-ps-families.ts";
import {
  VANA_RESOURCES_SOURCE_ID,
  VANA_SECOND_CONNECTION_ID,
  vanaResources,
  vanaResourcesDeclaration,
  vanaResourcesScopes,
} from "../src/vana-ps-resources.ts";
import { answeredBy, stoppedWith } from "./stops.ts";

const TEST_ROUTE_INGEST = /^\/v1\/streams\/(?<stream>[^/]+)\/records\/ingest$/u;
const TEST_ROUTE_RECORD = /^\/v1\/streams\/(?<stream>[^/]+)\/records\/(?<id>[^/]+)$/u;
const SERVER_BLOB = /^token-/u;
const REVIEW_SENTINEL = /review-sentinel-fx24/u;
const IRRELEVANT_REVIEW_FIELD = /irrelevant-review-field/u;
interface DeclaredStream {
  readonly consent_time_field: string;
  readonly cursor_field: string;
  readonly schema: { readonly properties: Record<string, { readonly format?: string }> };
  readonly selection: unknown;
}

const OWNER = "owner-bearer";
const HANDLE = "conformance-notes:0xowner";
const config = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
};

interface Call {
  readonly body: string;
  readonly headers: Headers;
  readonly method: string;
  readonly path: string;
}

/** A fake Personal Server: the owner's connection, an owner connection route, an owner ingest route, an authorization journey. */
function fakeServer() {
  const calls: Call[] = [];
  const connections = new Set<string>([HANDLE]);
  const store = new Map<string, Record<string, unknown>>();
  const sessions: { streams: Record<string, unknown>[] }[] = [];
  let refuse = (_streams: readonly Record<string, unknown>[]): boolean => false;
  let reviewDrift: Record<string, unknown> = {};
  let reviewStatus = 200;
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    return request.text().then((body) => {
      const url = new URL(request.url);
      const call = { path: url.pathname + url.search, method: request.method, headers: request.headers, body };
      calls.push(call);
      const path = url.pathname;
      if (path === "/pdpp/v1/owner/token") {
        return Response.json({ access_token: OWNER });
      }
      if (path === "/pdpp/connections") {
        return Response.json({ connections: [...connections].map((connection_id) => ({ connection_id })) });
      }
      if (path.startsWith("/pdpp/connections/") && request.method === "PUT") {
        connections.add(path.split("/").at(-1) as string);
        return Response.json({ connection_id: path.split("/").at(-1) });
      }
      if (path === "/pdpp/v1/authorize") {
        const [detail] = JSON.parse(body).authorization_details;
        if (refuse(detail.streams)) {
          return Response.json({ error: "invalid_request" }, { status: 400 });
        }
        sessions.push({ streams: detail.streams });
        return Response.json({ session_id: `s${sessions.length}` }, { status: 201 });
      }
      if (path.endsWith("/review")) {
        if (reviewStatus !== 200) {
          return Response.json({ marker: "irrelevant-review-field" }, { status: reviewStatus });
        }
        const session = sessions[Number(path.split("/").at(-2)?.slice(1)) - 1];
        const streams = (session?.streams ?? []).map((stream) => ({
          name: stream.name,
          fields: stream.fields,
          instance_ids: stream.instance_ids ?? [HANDLE],
          ...reviewDrift,
        }));
        return Response.json({ review: { review_digest: "digest", data: { streams } } });
      }
      if (path.endsWith("/approve")) {
        return Response.json({ redirect_uri: "https://app.example.com/callback?code=the-code", grant_id: "g1" });
      }
      if (path === "/pdpp/v1/token") {
        return Response.json({ access_token: `token-${sessions.length}` });
      }
      if (path === "/v1/blobs/ingest") {
        return Response.json({ blob_id: "blob_server_minted" });
      }
      const ingest = TEST_ROUTE_INGEST.exec(path);
      if (ingest?.groups) {
        const envelopes = JSON.parse(body) as { instance: string; key: string; op?: string; data?: object }[];
        for (const envelope of envelopes) {
          const key = `${ingest.groups.stream}/${envelope.instance}/${envelope.key}`;
          if (envelope.op === "delete") {
            store.delete(key);
          } else {
            store.set(key, envelope.data as Record<string, unknown>);
          }
        }
        return Response.json({ accepted: envelopes.length, rejected: [] });
      }
      const record = TEST_ROUTE_RECORD.exec(path);
      if (record?.groups) {
        // A read over more than one connection names the instance it reads (Core 2336).
        const instance = url.searchParams.get("instance_id") ?? (connections.size === 1 ? HANDLE : undefined);
        if (instance === undefined || !connections.has(instance)) {
          return Response.json({ error: { code: "invalid_request" } }, { status: 400 });
        }
        const data = store.get(`${record.groups.stream}/${instance}/${record.groups.id}`);
        return data ? Response.json({ data }) : Response.json({ error: { code: "not_found" } }, { status: 404 });
      }
      return Response.json({}, { status: 404 });
    });
  }) as typeof fetch;
  return {
    calls,
    connections,
    http,
    store,
    refuseWhen: (rule: typeof refuse) => {
      refuse = rule;
    },
    reviewShows: (drift: Record<string, unknown>) => {
      reviewDrift = drift;
    },
    reviewStatus: (status: number) => {
      reviewStatus = status;
    },
  };
}

const seeded = async () => {
  const server = fakeServer();
  const { family, prepare } = vanaResources(config, server.http);
  await prepare();
  return { family, server };
};

test("every stream with a consent-time field declares a range filter on it, in the shipped profile shape", () => {
  const declaration = vanaResourcesDeclaration() as {
    streams: (DeclaredStream & { name: string; query?: { range_filters?: Record<string, string[]> } })[];
  };
  const dated = declaration.streams.filter(({ consent_time_field }) => typeof consent_time_field === "string");
  assert.deepEqual(dated.map(({ name }) => name).sort(), ["days", "moments", "notes"]);
  for (const stream of dated) {
    const field = String(stream.consent_time_field);
    const operators = stream.query?.range_filters?.[field];
    assert.ok(operators, `${stream.name} declares range_filters on ${field}`);
    assert.deepEqual(Object.keys(stream.query?.range_filters ?? {}), [field]);
    // The primary stream leaves `lte` out so a case can show an operator its field does not list is refused.
    assert.deepEqual(operators, stream.name === "notes" ? ["gte", "gt", "lt"] : ["gte", "gt", "lte", "lt"]);
  }
  for (const stream of declaration.streams.filter(({ consent_time_field }) => consent_time_field === undefined)) {
    assert.equal(stream.query?.range_filters, undefined, `${stream.name} has no time field to filter on`);
  }
});

test("the expansion streams declare each expandable relation under both relationships and query.expand", () => {
  const declaration = vanaResourcesDeclaration() as {
    streams: {
      name: string;
      query?: { expand?: { name: string }[] };
      relationships?: { name: string; stream: string; foreign_key: string; cardinality: string }[];
      schema: { properties: Record<string, unknown> };
    }[];
  };
  const streams = new Map(declaration.streams.map((stream) => [stream.name, stream]));
  const parent = streams.get("expansion_parents");
  const child = streams.get("expansion_children");
  assert.ok(parent && child, "both expansion streams are declared");
  const expandable = (parent.query?.expand ?? []).map(({ name }) => name);
  const related = (parent.relationships ?? []).map(({ name }) => name);
  assert.deepEqual(expandable, ["children", "single"]);
  assert.deepEqual(related, ["children", "single", "structural"]);
  for (const relation of parent.relationships ?? []) {
    assert.ok(streams.has(relation.stream), `${relation.name} targets a declared stream`);
    assert.ok(relation.foreign_key in (child.schema.properties as object), `${relation.name} names a child field`);
  }
  assert.equal(parent.relationships?.find(({ name }) => name === "single")?.cardinality, "has_one");
  assert.ok(!expandable.includes("structural"), "one relation is listed under relationships only");
});

test("the seeded expansion rows sit in the first and second connection and join on the parent key", async () => {
  const { family, server } = await seeded();
  const expansion = family.fixture.ownerQuery?.expansion;
  assert.ok(expansion, "the owner-query fixture carries an expansion fixture");
  assert.equal(expansion.stream, "expansion_parents");
  // The scope leg reads related rows held by other scopes: the second connection's child and the seed source's child.
  assert.deepEqual(expansion.outsideScope, ["child-other-instance", "child-other-source"]);
  const written = [...server.store.keys()]
    .map((key) => key.split("/") as [string, string, string])
    .filter(([stream]) => stream.startsWith("expansion_"));
  for (const id of [...expansion.sameInstance, expansion.otherInstance, expansion.parent]) {
    assert.ok(written.some(([, , key]) => key === id), `${id} is seeded`);
  }
  const other = written.find(([, , key]) => key === expansion.otherInstance);
  const same = written.find(([, , key]) => key === expansion.sameInstance[0]);
  assert.notEqual(other?.[1], same?.[1]);
  for (const id of expansion.sameInstance) {
    assert.equal(server.store.get(`expansion_children/${same?.[1]}/${id}`)?.parent, expansion.parent);
  }
});

test("the declaration declares every stream the cast names, with a scope row each", () => {
  const declaration = vanaResourcesDeclaration() as {
    source: { id: string };
    streams: (DeclaredStream & { name: string })[];
  };
  assert.equal(declaration.source.id, VANA_RESOURCES_SOURCE_ID);
  const names = declaration.streams.map(({ name }) => name);
  assert.deepEqual(
    names.sort((a, b) => String(a).localeCompare(String(b))),
    ["days", "expansion_children", "expansion_parents", "folders", "moments", "notes", "tags"]
  );
  const alphabetical = (a: string, b: string) => a.localeCompare(b);
  assert.deepEqual(
    vanaResourcesScopes().sort(alphabetical),
    names.map((name) => `conformance-notes.${name}`).sort(alphabetical)
  );
  const notes = declaration.streams.find(({ name }) => name === "notes");
  assert.deepEqual(Object.keys(notes?.schema.properties ?? {}), [
    "id",
    "title",
    "body",
    "created_at",
    "blob_ref",
    "folder",
  ]);
  assert.equal(notes?.consent_time_field, "created_at");
  assert.equal(notes?.cursor_field, "created_at");
  assert.deepEqual(notes?.selection, { fields: true, resources: true });
  const days = declaration.streams.find(({ name }) => name === "days");
  assert.equal(days?.schema.properties.day?.format, "date", "a date stream declares a date, not a date-time");
});

test("preparing learns the server's instance handle and seeds the cast under it", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  assert.equal(cast.instances.first, HANDLE);
  assert.equal(cast.instances.second, VANA_SECOND_CONNECTION_ID);
  assert.ok(server.connections.has(VANA_SECOND_CONNECTION_ID), "the second connection is registered through the owner route");
  assert.ok(server.store.has(`notes/${HANDLE}/${cast.records.shared}`));
  assert.ok(server.store.has(`days/${HANDLE}/d1`));
  assert.ok(
    server.store.has(`notes/${VANA_SECOND_CONNECTION_ID}/${cast.records.shared}`),
    "the second connection holds its own seeded records"
  );
  assert.equal(
    [...server.store.keys()].some((key) => key.includes(cast.instances.absent)),
    false,
    "no record is written under an instance the server does not hold"
  );
  assert.equal(family.ownerToken, OWNER);
});

test("the fixture carries no ownerExportRecords key unless the product acknowledged a single placement", async () => {
  const { family } = await seeded();
  const fixture = family.fixture as { ownerExportRecords?: unknown };
  assert.notDeepEqual(fixture.ownerExportRecords, {}, "an empty map would be read as supplied evidence");
  if (fixture.ownerExportRecords === undefined) assert.equal("ownerExportRecords" in fixture, false);
});

test("the fixture blob is uploaded and the record that references it carries the server's blob id", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const blobbed = server.store.get(`notes/${HANDLE}/${cast.records.blobbed}`) as { blob_ref: { blob_id: string } };
  assert.equal(blobbed.blob_ref.blob_id, "blob_server_minted");
  const [blob, ...more] = family.fixture.blobs;
  assert.equal(more.length, 0);
  const { bytes, ...named } = blob ?? {};
  assert.deepEqual(named, {
    id: "blob_server_minted",
    instanceId: HANDLE,
    recordId: cast.records.blobbed,
    contentType: "text/plain",
  });
  // The witness a blob fetch is compared with is the bytes the family uploaded, never a read-back.
  const uploaded = server.calls.find(({ path }) => path.startsWith("/v1/blobs/ingest"));
  assert.equal(Buffer.from(bytes ?? []).toString(), uploaded?.body);
});

test("a grant goes through the real journey and returns the bearer the token route issued", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const granted = await family.grant([
    {
      name: cast.streams.primary,
      fields: ["id", "title"],
      instanceIds: [cast.instances.first],
      resources: [cast.records.shared],
      timeRange: { since: "2026-01-01T00:00:00Z", until: "2027-01-01T00:00:00Z" },
    },
  ]);
  assert.equal(granted.grantId, "g1");
  assert.match(granted.token, SERVER_BLOB);
  const authorize = server.calls.filter(({ path }) => path === "/pdpp/v1/authorize").at(-1);
  const [detail] = JSON.parse(authorize?.body ?? "{}").authorization_details;
  assert.deepEqual(detail.streams, [
    {
      name: "notes",
      fields: ["id", "title"],
      instance_ids: [HANDLE],
      resources: [cast.records.shared],
      time_range: { since: "2026-01-01T00:00:00Z", until: "2027-01-01T00:00:00Z" },
    },
  ]);
  assert.equal(detail.source.id, VANA_RESOURCES_SOURCE_ID);
});

test("a grant that names the second instance asks the server for it, and the server's answer stands", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const granted = await family.grant([
    { name: cast.streams.primary, fields: ["id"], instanceIds: [cast.instances.second] },
  ]);
  assert.ok(granted.token);
  const asked = server.calls.filter(({ path }) => path === "/pdpp/v1/authorize").at(-1);
  assert.deepEqual(JSON.parse(asked?.body ?? "{}").authorization_details[0].streams[0].instance_ids, [
    cast.instances.second,
  ]);
  server.refuseWhen((streams) => JSON.stringify(streams).includes(cast.instances.second));
  await assert.rejects(
    family.grant([
      { name: cast.streams.primary, fields: ["id"], instanceIds: [cast.instances.first, cast.instances.second] },
    ]),
    answeredBy("authorization.submit", 400)
  );
});

test("writes go through the owner ingest route, and a patch keeps the fields it does not name", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const write = family.controls?.write;
  assert.ok(write);
  await write({
    kind: "patch",
    stream: cast.streams.primary,
    instanceId: HANDLE,
    id: cast.records.shared,
    data: { title: "Alpha again" },
  });
  const patched = server.store.get(`notes/${HANDLE}/${cast.records.shared}`);
  assert.equal(patched?.title, "Alpha again");
  assert.equal(patched?.body, "body of Alpha", "an untouched field survives the patch");
  assert.deepEqual(
    family.fixture.storedInstances,
    [HANDLE, VANA_SECOND_CONNECTION_ID],
    "the family declares both instances the server stores, so cases name the instance on a detail read"
  );
  assert.equal(patched?.id, cast.records.shared);
  await write({ kind: "remove", stream: cast.streams.primary, instanceId: HANDLE, id: cast.records.deletable });
  assert.equal(server.store.has(`notes/${HANDLE}/${cast.records.deletable}`), false);
  const ingests = server.calls.filter(({ path }) => path.endsWith("/records/ingest"));
  assert.ok(ingests.every(({ headers }) => headers.get("authorization") === `Bearer ${OWNER}`));
});

test("each case starts from the seeded store: a removed record returns and an added one is gone", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const write = family.controls?.write;
  assert.ok(write);
  await write({ kind: "remove", stream: cast.streams.primary, instanceId: HANDLE, id: cast.records.deletable });
  await write({
    kind: "upsert",
    stream: cast.streams.primary,
    instanceId: HANDLE,
    id: cast.records.added,
    data: { title: "Seventh", created_at: "2026-04-01T00:00:00Z" },
  });
  assert.ok(server.store.has(`notes/${HANDLE}/${cast.records.added}`));
  await family.beforeCase?.();
  assert.ok(server.store.has(`notes/${HANDLE}/${cast.records.deletable}`));
  assert.equal(server.store.has(`notes/${HANDLE}/${cast.records.added}`), false);
});

test("a case that starts after the owner token's lifetime reseeds with a newly minted token", async () => {
  // The server's owner token lives 15 minutes; a run reaches this family's cases later than that.
  const { family, server } = await seeded();
  // The owner blob scope's tokens (one connection, or the seed source) are not this source's owner token; count that one.
  const mints = () =>
    server.calls.filter(
      ({ path, body }) =>
        path === "/pdpp/v1/owner/token" && !String(body).includes("instance_id") && !String(body).includes("/source/seed")
    ).length;
  const before = mints();
  await family.beforeCase?.();
  assert.equal(mints(), before, "a token minted minutes ago is kept");
  const realNow = Date.now;
  Date.now = () => realNow() + 10 * 60 * 1000;
  try {
    await family.beforeCase?.();
  } finally {
    Date.now = realNow;
  }
  assert.equal(mints(), before + 1, "a token older than the refresh interval is replaced before the reseed");
});

test("a grant keeps the records its case wrote before asking for it", async () => {
  // A case that seeds its own records and then asks for a grant (4.6-5b) reads those records under the grant.
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const write = family.controls?.write;
  assert.ok(write);
  await write({ kind: "remove", stream: cast.streams.primary, instanceId: HANDLE, id: cast.records.deletable });
  await write({
    kind: "upsert",
    stream: cast.streams.primary,
    instanceId: HANDLE,
    id: "Probe-Key",
    data: { title: "Probe-Key" },
  });
  await family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]);
  assert.ok(server.store.has(`notes/${HANDLE}/Probe-Key`));
  assert.equal(server.store.has(`notes/${HANDLE}/${cast.records.deletable}`), false);
});

test("a family used before it is prepared names the missing fixture rather than guessing identities", () => {
  const { family } = vanaResources(config, fakeServer().http);
  assert.throws(() => family.fixture, stoppedWith("fixture:"));
});

test("the server's families now include resources, and preparing them is part of setup", async () => {
  const server = fakeServer();
  const full = {
    ...config,
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    stream: { name: "top_artists", fields: ["id"] },
  } satisfies VanaFamilyConfig;
  assert.ok(vanaFamilies(full, server.http).resources);
  const { families, prepare } = vanaFamiliesWithSetup(full, server.http);
  await prepare();
  assert.equal(families.resources?.fixture.cast.instances.first, HANDLE);
});

test("a case runs against a prepared fake server and reads the cast the server was seeded with", async () => {
  const { family } = await seeded();
  const probe = RESOURCE_CASES.find(({ caseId }) => caseId.startsWith("RS-16a/metadata-names-issuer-and-query-base"));
  assert.ok(probe);
  const outcome = await runFamilyCase(probe, { families: { resources: family } });
  assert.notEqual(outcome.outcome, undefined);
});

test("an ordinary resource probe requires Core 0.1 before judging the record projection", async (t) => {
  const { family } = await seeded();
  const versions: (string | null)[] = [];
  const send: typeof fetch = (input, init) => {
    const request = new Request(input, init);
    const version = request.headers.get("PDPP-Version");
    versions.push(version);
    const headers = { "PDPP-Version": "2026-04-06" };
    return Promise.resolve(
      version === "0.1"
        ? Response.json({ error: { code: "unsupported_version" } }, { status: 400, headers })
        : Response.json({ data: [{ data: { id: "n1", title: "Synthetic title" } }] }, { headers })
    );
  };
  t.mock.method(globalThis, "fetch", send);
  const read = RESOURCE_CASES.find(({ caseId }) => caseId.endsWith("/required-fields-survive-narrowing"));
  assert.ok(read);

  const [result] = await runFamilyAssertions(read, { families: { resources: family } });

  assert.equal(result?.outcome, "not-run");
  // The version duty (8.17-12) owns the confirmation; a probe that cannot confirm Core 0.1 waits on it.
  assert.ok(result && "reason" in result && result.reason.code === "blocked-by:8.17-12", JSON.stringify(result));
  assert.deepEqual(versions, ["0.1"]);
});

test("no resource case without a prepared family passes or fails", async () => {
  const unprepared = vanaResources(config, fakeServer().http).family;
  const report = await assessFamilies({ families: { resources: unprepared }, targetId: "t", targetVersion: "1" }, [
    "resource-server",
  ]);
  const resourceCases = report.required.filter(({ caseId }) => caseId.startsWith("RS-"));
  assert.ok(resourceCases.length > 0);
  assert.ok(resourceCases.every(({ outcome }) => outcome !== "pass" && outcome !== "fail"));
  assert.ok(resourceCases.some(({ outcome }) => outcome === "not-run"));
});

test("a reseed removes every record an earlier case wrote that the fixture does not hold", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const write = family.controls?.write;
  assert.ok(write);
  await write({
    kind: "upsert",
    stream: cast.streams.primary,
    instanceId: HANDLE,
    id: "stray-record",
    data: { title: "Stray", created_at: "2026-04-01T00:00:00Z" },
  });
  assert.ok(server.store.has(`notes/${HANDLE}/stray-record`));
  await family.beforeCase?.();
  assert.equal(server.store.has(`notes/${HANDLE}/stray-record`), false);
});

test("a decoded review that shows a broader selection than requested is a conformance failure", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  server.reviewShows({ fields: ["id", "title", "body"] });
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    ObservedConformanceFailure
  );
  server.reviewShows({ instance_ids: [HANDLE, `${HANDLE}-other`] });
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    ObservedConformanceFailure
  );
  server.reviewShows({ name: "other_stream" });
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    ObservedConformanceFailure
  );
});

test("review mismatch evidence excludes irrelevant server-controlled fields", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  server.reviewShows({ fields: ["id", "title", "body"], inert_marker: "review-sentinel-fx24" });
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    (error: unknown) => {
      assert.ok(error instanceof ObservedConformanceFailure);
      assert.doesNotMatch(JSON.stringify(error.evidence), REVIEW_SENTINEL);
      return true;
    }
  );
});

test("a decoded review that names no streams is a conformance failure", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  server.reviewShows({ fields: undefined });
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    ObservedConformanceFailure
  );
});

test("a review 503 is the server's answer passed through, and its body does not enter failure evidence", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  server.reviewStatus(503);
  await assert.rejects(
    family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [HANDLE] }]),
    (error: unknown) => {
      assert.ok(answeredBy("authorization.review", 503)(error));
      assert.doesNotMatch((error as Error).message, IRRELEVANT_REVIEW_FIELD);
      return true;
    }
  );
});

test("a patch whose current record could not be read is the server's answer passed through, not a patch over nothing", async () => {
  const { family, server } = await seeded();
  const { cast } = family.fixture;
  const write = family.controls?.write;
  assert.ok(write);
  server.store.delete(`notes/${HANDLE}/${cast.records.shared}`);
  await assert.rejects(
    write({
      kind: "patch",
      stream: cast.streams.primary,
      instanceId: HANDLE,
      id: cast.records.shared,
      data: { title: "x" },
    }),
    answeredBy("record.read", 404)
  );
});

/**
 * The fake server, with its co-located introspection answering the RS-side bindings given for a client token, and
 * its token response naming the same handles per stream. Like the pinned server, the owner token's introspection
 * carries no bindings.
 */
async function seededWithBindings(bindings: (token: string) => readonly Record<string, unknown>[]) {
  const server = fakeServer();
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === "/pdpp/v1/token") {
      return server.http(request).then(async (response) => {
        const issued = (await response.json()) as { access_token: string };
        const byStream = Map.groupBy(bindings(issued.access_token), ({ stream }) => String(stream));
        const streams = [...byStream].map(([name, rows]) => ({
          name,
          instance_ids: rows.map((row) => row.instance_id),
        }));
        return Response.json({
          ...issued,
          authorization_details: [{ type: "https://pdpp.dev/data-access", grant: { streams } }],
        });
      });
    }
    if (path !== "/pdpp/v1/introspect") {
      return server.http(request);
    }
    return request.text().then((body) => {
      const token = new URLSearchParams(body).get("token") ?? "";
      if (request.headers.get("authorization") !== `Bearer ${OWNER}`) {
        return Response.json({ error: "invalid_client" }, { status: 401 });
      }
      return token === OWNER
        ? Response.json({ active: true, pdpp_token_kind: "owner" })
        : Response.json({ active: true, pdpp_instance_bindings: bindings(token) });
    });
  }) as typeof fetch;
  const { family, prepare } = vanaResources(config, http);
  await prepare();
  return { family, server };
}

const notes = (family: { fixture: { cast: { streams: { primary: string }; instances: { first: string } } } }) => [
  { name: family.fixture.cast.streams.primary, fields: ["id"], instanceIds: [family.fixture.cast.instances.first] },
];

test("a grant names the pairwise handle its client is served, from the server's own RS-side binding", async () => {
  const { family } = await seededWithBindings(() => [
    { source_id: VANA_RESOURCES_SOURCE_ID, stream: "notes", instance_id: "pwi_client", rs_instance: HANDLE },
  ]);
  const granted = await family.grant(notes(family));
  assert.deepEqual(granted.handles, { [HANDLE]: "pwi_client" });
});

test("a grant names no client handle when the binding is not the cast's instance, or is ambiguous", async () => {
  for (const bindings of [
    [{ stream: "notes", instance_id: "pwi_client", rs_instance: "some-other-store" }],
    [
      { stream: "notes", instance_id: "pwi_a", rs_instance: HANDLE },
      { stream: "tags", instance_id: "pwi_b", rs_instance: HANDLE },
    ],
    [{ stream: "notes", instance_id: HANDLE, rs_instance: HANDLE }],
  ]) {
    // biome-ignore lint/performance/noAwaitInLoops: one fake server per binding set, in order
    const { family } = await seededWithBindings(() => bindings);
    const granted = await family.grant(notes(family));
    assert.equal(granted.handles, undefined, JSON.stringify(bindings));
  }
});

