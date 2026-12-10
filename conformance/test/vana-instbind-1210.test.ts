// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The client handle a fresh client token holds maps to a stored instance only by the server's own statement: the
// owner-authenticated introspection of that token (`pdpp_instance_bindings`). The adapter transcribes it, and supplies
// nothing when the server states nothing.

import assert from "node:assert/strict";
import { test } from "node:test";
import { instanceBindingsOf } from "../src/vana-ps-families.ts";

const issued = { status: 200, body: { access_token: "tok-1", token_type: "Bearer" } };
const answer = {
  active: true,
  grant_id: "grant-1",
  client_id: "client-1",
  pdpp_instance_bindings: [
    { source_id: "src", stream: "s1", instance_id: "handle-a", rs_instance: "stored-1" },
    { source_id: "src", stream: "s2", instance_id: "handle-b", rs_instance: "stored-1" },
  ],
};

test("transcribes each handle the introspection binds, for the grant and client it names", async () => {
  const asked: string[] = [];
  const bindings = await instanceBindingsOf(
    async (token) => {
      asked.push(token);
      return answer;
    },
    "client-1",
    issued
  );
  assert.deepEqual(asked, ["tok-1"]);
  assert.deepEqual(bindings, [
    { authority: "rs-enforcement", clientHandle: "handle-a", clientId: "client-1", grantId: "grant-1", ownerInstanceId: "stored-1", sourceId: "src", stream: "s1" },
    { authority: "rs-enforcement", clientHandle: "handle-b", clientId: "client-1", grantId: "grant-1", ownerInstanceId: "stored-1", sourceId: "src", stream: "s2" },
  ]);
});

test("supplies nothing when the server states no binding", async () => {
  const { pdpp_instance_bindings: _omitted, ...without } = answer;
  assert.deepEqual(await instanceBindingsOf(async () => without, "client-1", issued), []);
  assert.deepEqual(await instanceBindingsOf(async () => ({ active: false }), "client-1", issued), []);
  assert.deepEqual(await instanceBindingsOf(async () => answer, "other-client", issued), []);
});

test("supplies nothing for a refused token exchange or a failed introspection", async () => {
  let asked = 0;
  const introspect = async () => {
    asked += 1;
    return answer;
  };
  assert.deepEqual(await instanceBindingsOf(introspect, "client-1", { status: 400, body: { error: "invalid_grant" } }), []);
  assert.equal(asked, 0);
  assert.deepEqual(
    await instanceBindingsOf(
      async () => {
        throw new Error("introspection refused");
      },
      "client-1",
      issued
    ),
    []
  );
});

test("skips a binding row that lacks a part", async () => {
  const partial = { ...answer, pdpp_instance_bindings: [{ source_id: "src", stream: "s1", instance_id: "handle-a" }] };
  assert.deepEqual(await instanceBindingsOf(async () => partial, "client-1", issued), []);
});
