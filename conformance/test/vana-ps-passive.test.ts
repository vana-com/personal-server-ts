// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The passive operator records are what the server answered, whatever it answered, and a section the server would
// not let the kit arrange is left out.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { FixtureRecordWrite, RecordOperatorFixture, TargetAdapter } from "@pdpp/conformance-suite";
import { makeContext, pass, runCase } from "@pdpp/conformance-suite";
import { vanaPassiveOperatorEvidence } from "../src/vana-ps-passive.ts";

const BASE = "http://ps.test";

interface Call {
  readonly method: string;
  readonly url: string;
}

/** A server whose DELETE answers with the given status; everything else is live and accepted. */
function server(deleteStatus: number) {
  const calls: Call[] = [];
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ method, url });
    const headers = { "pdpp-version": "0.1" };
    if (url.endsWith("/pdpp/v1/owner/token")) {
      return Response.json({ access_token: "source-token" });
    }
    if (url.endsWith("/pdpp/v1/introspect")) {
      return Response.json({ active: true, pdpp_token_kind: "owner", source_id: "s", instance_ids: ["conn_1"], subject_id: "o" });
    }
    if (method === "DELETE") {
      return deleteStatus === 204
        ? new Response(null, { status: 204, headers })
        : Response.json({ error: { code: "not_implemented", type: "api_error" } }, { status: deleteStatus, headers });
    }
    return Response.json({ object: "record", id: "x", instance_id: "conn_1", stream: "operator_mutable", data: {} }, { headers });
  }) as typeof fetch;
  return { calls, http };
}

const fixture = (): RecordOperatorFixture => ({
  instanceId: "conn_1",
  ownerToken: "scoped",
  stream: "operator_mutable",
  write: (_record: FixtureRecordWrite) => Promise.resolve("accepted"),
});
const noSeed = {
  singleInstanceClientReadFixture: () => Promise.resolve(null),
  singleInstanceOwnerReadFixture: () => Promise.resolve(null),
};

test("an owner DELETE the server refused is recorded as refused, not as 204", async () => {
  const { http, calls } = server(405);
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const evidence = await passive.read();
  assert.equal(evidence?.ownerDelete?.response.status, 405);
  assert.equal(evidence?.ownerDelete?.response.code, "not_implemented");
  assert.equal(evidence?.ownerDelete?.authorization.active, true);
  assert.equal(evidence?.ownerDelete?.request.path, "/v1/streams/operator_mutable/records/passive-delete-1");
  assert.equal(calls.filter(({ method }) => method === "DELETE").length > 0, true);
});

test("a record the server will not write leaves the section out", async () => {
  const { http } = server(204);
  const refusing = { ...fixture(), write: () => Promise.resolve("rejected" as const) };
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(refusing),
    http
  );
  await passive.capture();
  const evidence = await passive.read();
  assert.equal(evidence?.ownerDelete, undefined);
  assert.equal(evidence?.withheldRecord, undefined);
});

test("reading before capture sends nothing and returns no records", async () => {
  const { http, calls } = server(204);
  const passive = vanaPassiveOperatorEvidence({ baseUrl: BASE, ownerBootstrapToken: "boot" }, noSeed, () => Promise.resolve(null), http);
  assert.equal(await passive.read(), null);
  assert.equal(calls.length, 0);
});

test("a case that names its section gets that capture's exchanges, the DELETE it rests on unmarked", async () => {
  const { http } = server(405);
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const adapter = { targetId: "fake", targetVersion: "0", baseUrl: BASE, roles: ["resource-server"] } as unknown as TargetAdapter;
  const result = await runCase(
    {
      caseId: "RS-1/passive-exchanges",
      requirementId: "RS-1",
      assertion: "test double",
      run: async () => {
        await passive.read("ownerDelete");
        return pass();
      },
    },
    makeContext(adapter, [])
  );
  const rows = (result.evidence ?? []) as readonly { appended?: boolean; request: { method: string }; response: { status: number } }[];
  const deleted = rows.filter((row) => row.request.method === "DELETE");
  const reads = rows.filter((row) => row.request.method === "GET");
  assert.equal(deleted.length, 1);
  assert.equal(deleted[0]?.response.status, 405);
  assert.ok(!deleted[0]?.appended, "the DELETE is the exchange the verdict rests on");
  assert.ok(reads.length > 0 && reads.every((row) => row.appended === true), "the setup read is context");
  assert.ok(!JSON.stringify(rows).includes("scoped"), "the owner credential is not kept");
});

test("reading another section, or none, hands no exchanges to the case", async () => {
  const { http } = server(204);
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const adapter = { targetId: "fake", targetVersion: "0", baseUrl: BASE, roles: ["resource-server"] } as unknown as TargetAdapter;
  const result = await runCase(
    {
      caseId: "RS-1/passive-none",
      requirementId: "RS-1",
      assertion: "test double",
      run: async () => {
        await passive.read();
        await passive.read("withheldRecord");
        return pass();
      },
    },
    makeContext(adapter, [])
  );
  assert.equal("evidence" in result ? result.evidence : undefined, undefined);
});

test("a withheld-record case gets only its own trial's exchanges, the next session's reads marked", async () => {
  const { http: base } = server(204);
  let counter = 0;
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    if ((init?.method ?? "GET") === "GET" && url.pathname.endsWith("/records")) {
      const more = !url.searchParams.has("cursor");
      counter += 1;
      return Response.json(
        { object: "list", data: [{ object: "record", id: more ? "withheld-a-deleted" : "withheld-b-deleted", instance_id: "conn_1", stream: "operator_mutable", data: {} }], has_more: more, ...(more ? { next_cursor: `c${counter}` } : { next_changes_since: `t${counter}` }) },
        { headers: { "pdpp-version": "0.1" } }
      );
    }
    return base(input, init);
  }) as typeof fetch;
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const adapter = { targetId: "fake", targetVersion: "0", baseUrl: BASE, roles: ["resource-server"] } as unknown as TargetAdapter;
  const result = await runCase(
    {
      caseId: "RS-7/passive-withheld",
      requirementId: "RS-7",
      assertion: "test double",
      run: async () => {
        await passive.read("withheldRecord", "deleted");
        return pass();
      },
    },
    makeContext(adapter, [])
  );
  const rows = (result.evidence ?? []) as readonly { appended?: boolean; request: { url: string } }[];
  const deciding = rows.filter((row) => row.appended !== true);
  assert.ok(deciding.length > 0, "the next session's reads decide");
  assert.ok(rows.some((row) => row.appended === true), "earlier sessions are context");
});

test("a session the delete ends with 410 keeps its pages and the error code, leaves next empty and still records the fresh session", async () => {
  const { http: base } = server(204);
  let sessions = 0;
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    if ((init?.method ?? "GET") === "GET" && url.pathname.endsWith("/records")) {
      const cursor = url.searchParams.get("cursor");
      if (cursor === "across") {
        return Response.json({ error: { code: "cursor_expired", message: "gone" } }, { status: 410 });
      }
      if (!cursor) {
        sessions += 1;
      }
      const more = !cursor;
      // Session 3 is the one the delete lands in: its first page points on to a cursor that then answers 410.
      const nextCursor = sessions === 3 ? "across" : `c${sessions}`;
      return Response.json(
        {
          object: "list",
          data: [{ object: "record", id: more ? "withheld-a-deleted" : "withheld-b-deleted", instance_id: "conn_1", stream: "operator_mutable", data: {} }],
          has_more: more,
          ...(more ? { next_cursor: nextCursor } : { next_changes_since: `t${sessions}` }),
        },
        { headers: { "pdpp-version": "0.1" } }
      );
    }
    return base(input, init);
  }) as typeof fetch;
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const evidence = await passive.read();
  const kept = evidence?.withheldRecord?.deleted;
  assert.ok(kept, "the section is kept");
  assert.deepEqual(kept.original.map((page) => page.status), [200, 410]);
  assert.deepEqual(kept.original[1]?.error, { code: "cursor_expired" });
  assert.equal(kept.original[0]?.error, undefined);
  assert.deepEqual(kept.next, []);
  assert.deepEqual(kept.current.map((page) => page.status), [200, 200]);
});
