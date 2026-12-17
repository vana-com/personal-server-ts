// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaResourceObservation } from "../src/vana-ps-resource-observation.ts";

const origin = "https://assessed.example";
const route = origin + "/.well-known/oauth-protected-resource";
function response(status: number, url: string, body: unknown): Response {
  const out = new Response(JSON.stringify(body), { status });
  Object.defineProperty(out, "url", { value: url });
  return out;
}

test("attributes only the exact advertised identifier from this run and this route", async () => {
  const advertised = origin + "/public-resource/";
  let reply = response(200, route, { resource: advertised });
  const observation = vanaResourceObservation(origin, async (input, init) => {
    assert.equal(input, route);
    assert.equal(init?.redirect, "manual");
    return reply;
  });
  const target = observation.attach({});
  assert.equal(target.providerNativeResourceId, undefined);
  await observation.capture();
  assert.equal(target.providerNativeResourceId, advertised);
  reply = response(200, route + "/different", { resource: advertised });
  await observation.capture();
  assert.equal(target.providerNativeResourceId, undefined);
  reply = response(200, route, { resource: 7 });
  await observation.capture();
  assert.equal(target.providerNativeResourceId, undefined);
  reply = response(302, route, { resource: advertised });
  await observation.capture();
  assert.equal(target.providerNativeResourceId, undefined);
  reply = response(200, route, { resource: advertised });
  await observation.capture();
  observation.clear();
  assert.equal(target.providerNativeResourceId, undefined);
});
