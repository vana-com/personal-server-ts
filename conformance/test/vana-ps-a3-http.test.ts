// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import type { OperatorHttpFixture } from "@pdpp/conformance-suite";
import { vanaSortDeclaration, vanaSortScopes, withOwnerListSort } from "../src/vana-ps-a3-http.ts";
import { DENIED_FIELDS, refusalDeclaration } from "../src/vana-ps-blobhttp.ts";

const declared = (declaration: unknown) =>
  Object.keys((declaration as { streams: { schema: { properties: object } }[] }).streams[0]?.schema.properties ?? {});

test("the staged field-refusal declarations drop both denied fields, then add back only the first", () => {
  const absent = declared(refusalDeclaration("v-absent", []));
  const present = declared(refusalDeclaration("v-present", [DENIED_FIELDS[0]]));
  assert.ok(DENIED_FIELDS.every((field) => !absent.includes(field)));
  assert.deepEqual(present, [...absent, DENIED_FIELDS[0]]);
});

test("the sort source boots with its prior cursor field, a nullable current date and one scope row", () => {
  const stream = (vanaSortDeclaration() as { streams: { cursor_field: string; primary_key: string[]; schema: { properties: Record<string, { type: unknown }>; required: string[] } }[] }).streams[0];
  assert.equal(stream?.cursor_field, "prior_at");
  assert.deepEqual(stream?.primary_key, ["id"]);
  assert.deepEqual(stream?.schema.required, ["id"]);
  assert.deepEqual(stream?.schema.properties.current_at?.type, ["string", "null"]);
  assert.deepEqual(vanaSortScopes(), ["a3sort.owner_sort"]);
});

test("the sort member is left out when the operator credential is absent, and the base fixture passes through", async () => {
  const base: OperatorHttpFixture = {};
  const config = {
    baseUrl: "http://127.0.0.1:1",
    clientId: "c",
    ownerBootstrapToken: "t",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    redirectUri: "http://127.0.0.1/cb",
  };
  const fixture = await withOwnerListSort(async () => base, config, async () => Response.json({}, { status: 500 }))();
  assert.equal(fixture, base);
  assert.equal(await withOwnerListSort(async () => null, config)(), null);
});
