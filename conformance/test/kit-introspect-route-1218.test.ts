// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The Personal Server answers RFC 7662 introspection at `/pdpp/v1/introspect` (packages/core/src/pdpp-http/pdpp-auth.ts
// `app.post("/introspect")`): a form body `token=`, and a bearer that is an owner token whose scope holds the grant. The
// kit names that route so the suite asks the product, instead of stopping on a missing introspection member.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const auth = JSON.parse(readFileSync(new URL("../v3/parts/auth.json", import.meta.url), "utf8")) as {
  routes: Record<string, { as?: string; method?: string; url?: string; headers?: Record<string, string>; body?: string }>;
};

test("the kit declares the introspection route as an owner form POST carrying the suite's token", () => {
  const route = auth.routes.introspect;
  assert.equal(route?.as, "owner");
  assert.equal(route?.method, "POST");
  assert.equal(route?.url, "{as}/introspect");
  assert.equal(route?.headers?.["content-type"], "application/x-www-form-urlencoded");
  assert.equal(route?.body, "token={token}");
});

test("the route is on the server's own contract, so the kit names nothing the product lacks", () => {
  const contract = JSON.parse(readFileSync(new URL("../../packages/core/contracts/routes.json", import.meta.url), "utf8")) as {
    routes?: { path: string; methods: string[] }[];
  };
  const rows = contract.routes ?? (contract as unknown as { path: string; methods: string[] }[]);
  assert.ok(rows.some((row) => row.path === "/pdpp/v1/introspect" && row.methods.includes("POST")));
});
