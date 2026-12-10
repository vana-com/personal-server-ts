// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaSubjectIdForGrant } from "../src/vana-ps-subject-binding.ts";

const SUBJECT = `0x${"ab".repeat(20)}`;
const grant = { grantId: "grant_1", token: "client-token" } as Parameters<ReturnType<typeof vanaSubjectIdForGrant>>[0];

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A server whose two owner reads answer as given; every call is kept so a test can check what was sent. */
function server(introspect: () => Response, grants: () => Response) {
  const calls: { path: string; method: string; authorization: string | null; body: string }[] = [];
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    calls.push({
      path: url.pathname,
      method: init?.method ?? "GET",
      authorization: new Headers(init?.headers).get("authorization"),
      body: String(init?.body ?? ""),
    });
    return url.pathname.endsWith("/introspect") ? introspect() : grants();
  }) as typeof fetch;
  return { calls, http };
}

const lookup = (http: typeof fetch, owner: string | null = "owner-token") =>
  vanaSubjectIdForGrant("http://rs.test", http, async () => owner ?? undefined)(grant);

test("the subject id is read from the owner's introspection of the grant's token, with the grant it names", async () => {
  const { calls, http } = server(
    () => reply(200, { active: true, grant_id: "grant_1", subject_id: SUBJECT }),
    () => reply(500, {})
  );
  const found = await lookup(http);
  assert.deepEqual(found && { grantId: found.grantId, id: found.id, source: found.source }, {
    grantId: "grant_1",
    id: SUBJECT,
    source: "introspection",
  });
  assert.equal(JSON.stringify(found).includes(SUBJECT), true); // the id itself
  assert.equal(found?.evidence.includes(SUBJECT), false, "evidence never carries the id");
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.authorization, "Bearer owner-token");
  assert.equal(calls[0]?.body, "token=client-token");
});

test("an answer for another grant is returned with that grant, so the suite can refuse the binding", async () => {
  const { http } = server(() => reply(200, { active: true, grant_id: "grant_2", subject_id: SUBJECT }), () => reply(500, {}));
  assert.equal((await lookup(http))?.grantId, "grant_2");
});

test("an inactive introspection falls to the owner grant listing, and without a subject there nothing is supplied", async () => {
  const listed = server(
    () => reply(200, { active: false }),
    () => reply(200, { grants: [{ grant_id: "grant_1", subject_id: SUBJECT }] })
  );
  const found = await lookup(listed.http);
  assert.equal(found?.source, "owner-grant-listing");
  assert.equal(found?.grantId, "grant_1");
  const silent = server(
    () => reply(200, { active: false }),
    () => reply(200, { grants: [{ grant_id: "grant_1", status: "active" }] })
  );
  assert.equal(await lookup(silent.http), undefined);
  assert.deepEqual(
    silent.calls.map(({ method }) => method),
    ["POST", "GET"],
    "only a token lookup and a listing read: nothing is written"
  );
});

test("with no owner bearer nothing is asked and nothing is supplied", async () => {
  const { calls, http } = server(() => reply(200, {}), () => reply(200, {}));
  assert.equal(await lookup(http, null), undefined);
  assert.equal(calls.length, 0);
});
