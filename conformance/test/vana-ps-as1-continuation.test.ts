// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { observedEntryContinuation } from "../src/vana-ps-as1-continuation.ts";
import type { ObservedEntryContinuation, ObservedEntryRedirect } from "../src/vana-ps-as1-continuation.ts";

const origin = "https://account.example.test";
const route = { accountOrigin: origin, path: "/fixture-continue" };
const digest = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
const initial = `${origin}/pdpp/authorize?item=first&item=second&flag=1`;
const carried = "/fixture-continue?item=second&flag=1&item=first";
const credentialMode = "credentials";

// Both artifacts are fictional, constructed separately. Neither test uses fetch.
const entry: ObservedEntryRedirect = Object.freeze({
  requestUrl: initial,
  requestSha256: digest(initial),
  location: carried,
  locationSha256: digest(carried),
  responseSha256: digest("a fictional first response"),
  status: 302,
});
const observed = (url: string, init: RequestInit = {}) =>
  new Request(url, { redirect: "manual", [credentialMode]: "omit", ...init });
const independent = `${origin}/fixture-continue?item=second&flag=1&item=first`;
const witness: ObservedEntryContinuation = Object.freeze({
  provenance: "independently-observed-signed-out-next-get",
  entry: Object.freeze({
    requestSha256: entry.requestSha256,
    responseSha256: entry.responseSha256,
    locationSha256: entry.locationSha256,
    status: entry.status,
  }),
  request: observed(independent),
});

test("joins independently observed values, keeping repeated value order, and reports only a digest", () => {
  const joined = observedEntryContinuation(entry, route, [witness]);
  assert.deepEqual(joined, { mode: "next-hop", parametersSha256: digest("flag=1&item=second&item=first") });
  assert.notEqual(joined?.parametersSha256, digest("flag=1&item=first&item=second"));
});

test("absent, unrelated, ambiguous and stale wire bindings remain missing", () => {
  const unrelated = { ...witness, entry: { ...witness.entry, requestSha256: digest("a different first request") } };
  const stale = { ...witness, entry: { ...witness.entry, responseSha256: digest("a different first response") } };
  const relocated = { ...witness, entry: { ...witness.entry, locationSha256: digest("/another-fixture") } };
  assert.equal(observedEntryContinuation(entry, route, null), null);
  assert.equal(observedEntryContinuation(entry, route, [unrelated]), null);
  assert.deepEqual(observedEntryContinuation(entry, route, [unrelated, witness]), observedEntryContinuation(entry, route, [witness]));
  assert.equal(observedEntryContinuation(entry, route, [stale]), null);
  assert.equal(observedEntryContinuation(entry, route, [relocated]), null);
  assert.equal(observedEntryContinuation(entry, route, [witness, stale]), null);
  assert.equal(observedEntryContinuation(entry, route, Array.from({ length: 17 }, () => unrelated)), null);
});

test("a first Location is not evidence of an actual exact second request", () => {
  for (const request of [
    observed(`${origin}/fixture-continue?item=other&flag=1`),
    observed(independent, { redirect: "follow" }),
    observed(independent, { [credentialMode]: "same-origin" }),
    observed(independent, { headers: { "x-fixture": "already present" } }),
  ]) assert.equal(observedEntryContinuation(entry, route, [{ ...witness, request }]), null);
  assert.equal(observedEntryContinuation(entry, { ...route, path: "/different-approved-path" }, [witness]), null);
  assert.equal(observedEntryContinuation(entry, { ...route, accountOrigin: "https://other.example.test" }, [witness]), null);
});

test("do not form a continuation from an error or unverified first Location", () => {
  assert.equal(observedEntryContinuation({ ...entry, status: 503 }, route, [witness]), null);
  assert.equal(observedEntryContinuation({ ...entry, location: "/different-fixture" }, route, [witness]), null);
  const barePath = "/fixture-continue";
  const bare = { ...entry, location: barePath, locationSha256: digest(barePath) };
  assert.equal(observedEntryContinuation(bare, route, [{
    ...witness, entry: bare, request: observed(origin + barePath),
  }]), null);
});
