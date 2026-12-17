// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyLifecycleRequest } from "../src/vana-ps-lifecycle-hold.ts";

const FORM = ["Content-Type", "application/x-www-form-urlencoded; charset=utf-8"];
const send = (body: string, over: Partial<Parameters<typeof classifyLifecycleRequest>[0]> = {}) =>
  classifyLifecycleRequest({ method: "POST", path: "/pdpp/v1/grant-lifecycle", forwardedHeaders: FORM, requestBody: Buffer.from(body), ...over });

test("the canonical delete write and the canonical query are classified", () => {
  assert.equal(send("grant_id=g&token=t&pdpp_disposition=delete"), "write");
  assert.equal(send("grant_id=g&token=t&client_id=c"), "query");
});

test("a form that is not the canonical query shape is not a query (finding 2)", () => {
  assert.equal(send("token=t"), undefined);
  assert.equal(send("grant_id=g"), undefined);
  assert.equal(send("grant_id=g&token="), undefined);
  assert.equal(send("unrelated=1"), undefined);
  assert.equal(send("grant_id=g&token=t&report=received&instruction_id=i&reported_at=2026-01-01T00:00:00Z"), undefined);
  assert.equal(send("grant_id=g&token=t&reported_at=2026-01-01T00:00:00Z"), undefined);
  assert.equal(send("grant_id=g&grant_id=h&token=t"), undefined);
  assert.equal(send("grant_id=g&token=t&token=u"), undefined);
});

test("ambiguous dispositions are not a write", () => {
  assert.equal(send("grant_id=g&token=t&pdpp_disposition=keep"), undefined);
  assert.equal(send("grant_id=g&token=t&pdpp_disposition=delete&pdpp_disposition=delete"), undefined);
  assert.equal(send("grant_id=g&token=t&pdpp_disposition="), undefined);
  assert.equal(send("grant_id=g&token=t&pdpp_disposition=delete&report=received"), undefined);
});

test("only the forwarded representation decides (finding 1)", () => {
  const body = "grant_id=g&token=t";
  assert.equal(send(body, { forwardedHeaders: [] }), undefined);
  assert.equal(send(body, { forwardedHeaders: ["content-type", "application/json"] }), undefined);
  assert.equal(send(body, { forwardedHeaders: [...FORM, "Content-Type", "text/plain"] }), undefined);
  assert.equal(send(body, { forwardedHeaders: [...FORM, "Content-Encoding", "gzip"] }), undefined);
  assert.equal(send(body, { forwardedHeaders: ["CONTENT-TYPE", "application/x-www-form-urlencoded"] }), "query");
  assert.equal(send(body, { path: "/pdpp/v1/grant-lifecycle?pdpp_disposition=delete" }), undefined);
  assert.equal(send(body, { method: "GET" }), undefined);
  assert.equal(send(body, { path: "/pdpp/v1/token/revoke" }), undefined);
});

test("a content type the route's case-sensitive check rejects is not an operation (round 3)", () => {
  const body = "grant_id=g&token=t";
  assert.equal(send(body, { forwardedHeaders: ["Content-Type", "Application/X-Www-Form-Urlencoded"] }), undefined);
  assert.equal(send(body, { forwardedHeaders: ["content-type", "application/x-www-form-urlencoded"] }), "query");
});

test("a token_type_hint the route rejects is not an operation (round 3)", () => {
  assert.equal(send("grant_id=g&token=t&token_type_hint="), undefined);
  assert.equal(send("grant_id=g&token=t&token_type_hint=id_token"), undefined);
  assert.equal(send("grant_id=g&token=t&token_type_hint=access_token&pdpp_disposition=delete"), "write");
  assert.equal(send("grant_id=g&token=t&token_type_hint=refresh_token"), "query");
});
