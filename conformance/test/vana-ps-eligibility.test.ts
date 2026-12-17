// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CaseStop, ProductAnswer, SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { vanaEligibility } from "../src/vana-ps-eligibility.ts";

/** A fake server holding the fixture source's connections; it records each call the control makes. */
function server(initial: string[]) {
  const live = new Set(initial);
  const calls: string[] = [];
  let reseeded = 0;
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(`${request.method} ${pathname}`);
    if (request.method === "GET") {
      return Promise.resolve(Response.json({ connections: [...live].map((id) => ({ connection_id: id })) }));
    }
    const id = decodeURIComponent(pathname.split("/").pop() ?? "");
    if (request.method === "DELETE") {
      live.delete(id);
    } else {
      live.add(id);
    }
    return Promise.resolve(Response.json({ connection_id: id }));
  }) as typeof fetch;
  const control = vanaEligibility({
    baseUrl: "http://ps.test",
    http,
    ownerBearer: () => Promise.resolve("owner"),
    reseed: () => {
      reseeded += 1;
      return Promise.resolve();
    },
  });
  return { calls, control, live, reseeded: () => reseeded };
}

test("no-instance deletes every connection of the fixture source through the owner route", async () => {
  const { calls, control, live } = server(["selection:0xowner", "conn_a"]);
  await control.controls.setEligibility("no-instance");
  assert.equal(live.size, 0);
  assert.deepEqual(calls.filter((call) => call.startsWith("DELETE")).length, 2);
});

test("eligible does nothing while a connection is live", async () => {
  const { calls, control, reseeded } = server(["conn_a"]);
  await control.controls.setEligibility("eligible");
  assert.deepEqual(calls, ["GET /pdpp/connections"]);
  assert.equal(reseeded(), 0);
});

test("eligible after no-instance registers a new connection and seeds the fixture again", async () => {
  const { calls, control, live, reseeded } = server(["conn_a"]);
  await control.controls.setEligibility("no-instance");
  await control.controls.setEligibility("eligible");
  assert.equal(live.size, 1);
  assert.equal([...live][0]?.startsWith("conn_"), true);
  assert.equal(calls.filter((call) => call.startsWith("PUT /pdpp/connections/conn_")).length, 1);
  assert.equal(reseeded(), 1);
});

test("restore calls nothing until a case removed the connection", async () => {
  const { calls, control, reseeded } = server(["conn_a"]);
  await control.restore();
  assert.deepEqual(calls, []);
  await control.controls.setEligibility("no-instance");
  await control.restore();
  assert.equal(reseeded(), 1);
});

test("states no owner route can make stop the case naming the control", async () => {
  const { calls, control } = server(["conn_a"]);
  for (const state of ["optional-ineligible", "temporal-capability", "view-availability", "declaration-acceptance"] as const) {
    await assert.rejects(control.controls.setEligibility(state), CaseStop);
  }
  assert.deepEqual(calls, []);
});

test("a refusal by the product is its answer, not a missing input", async () => {
  const http = (() => Promise.resolve(Response.json({ error: "x" }, { status: 409 }))) as typeof fetch;
  const control = vanaEligibility({
    baseUrl: "http://ps.test",
    http,
    ownerBearer: () => Promise.resolve("owner"),
    reseed: () => Promise.resolve(),
  });
  await assert.rejects(control.controls.setEligibility("no-instance"), ProductAnswer);
  assert.ok(FIXTURE.source);
});
