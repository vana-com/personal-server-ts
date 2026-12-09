// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyLifecycleRequest } from "../src/vana-ps-lifecycle-hold.ts";

const FORM = { "content-type": "application/x-www-form-urlencoded; charset=utf-8" };
const send = (body: string, over: Partial<Parameters<typeof classifyLifecycleRequest>[0]> = {}) =>
  classifyLifecycleRequest({ method: "POST", path: "/pdpp/v1/grant-lifecycle", requestHeaders: FORM, requestBody: Buffer.from(body), ...over });

test("a single delete or keep is a write; no disposition with other fields is a query", () => {
  assert.equal(send("pdpp_disposition=delete&token=t"), "write");
  assert.equal(send("pdpp_disposition=keep"), "write");
  assert.equal(send("token=t"), "query");
});

test("ambiguous or malformed requests are neither operation", () => {
  assert.equal(send("pdpp_disposition=delete&pdpp_disposition=keep"), undefined);
  assert.equal(send("pdpp_disposition=delete&pdpp_disposition=delete"), undefined);
  assert.equal(send("pdpp_disposition=purge"), undefined);
  assert.equal(send("pdpp_disposition="), undefined);
  assert.equal(send(""), undefined);
  assert.equal(send("token=t", { path: "/pdpp/v1/grant-lifecycle?pdpp_disposition=keep" }), undefined);
  assert.equal(send("token=t", { requestHeaders: {} }), undefined);
  assert.equal(send("token=t", { requestHeaders: { "content-type": "application/json" } }), undefined);
  assert.equal(send("token=t", { method: "GET" }), undefined);
  assert.equal(send("token=t", { path: "/pdpp/v1/token/revoke" }), undefined);
});
