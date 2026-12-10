// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { sortDeclaration, withOwnerListSort } from "../src/vana-s-crvf2.ts";

const config = {
  baseUrl: "http://127.0.0.1:1",
  clientId: "client",
  ownerBootstrapToken: "boot",
  purposeCode: "purpose",
  redirectUri: "http://127.0.0.1/cb",
};

test("the two sort declarations differ only in version and cursor field, and both date fields are date-formatted", () => {
  const prior = sortDeclaration("v-prior", "prior_at");
  const current = sortDeclaration("v-current", "current_at");
  const [priorStream] = prior.streams as Record<string, unknown>[];
  const [currentStream] = current.streams as Record<string, unknown>[];
  assert.equal(priorStream?.cursor_field, "prior_at");
  assert.equal(currentStream?.cursor_field, "current_at");
  assert.deepEqual(priorStream?.schema, currentStream?.schema);
  const props = (priorStream?.schema as { properties: Record<string, { format?: string }> }).properties;
  assert.equal(props.prior_at?.format, "date");
  assert.equal(props.current_at?.format, "date");
  assert.deepEqual(priorStream?.primary_key, ["id"]);
});

test("without an operator token the sort history is left out and nothing is sent", async () => {
  const sent: string[] = [];
  const http: typeof fetch = async (input) => {
    sent.push(String(input));
    return new Response("{}", { status: 500 });
  };
  const base = { operatorHttp: true } as never;
  const wrapped = withOwnerListSort(async () => base, config, http);
  assert.equal(await wrapped(), base);
  assert.deepEqual(sent, []);
  assert.equal(await withOwnerListSort(async () => null, config, http)(), null);
});
