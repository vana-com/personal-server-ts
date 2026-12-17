// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's declared `declare` control: each supported request becomes the ordinary route call, and anything else
// is declined as not supported.

import assert from "node:assert/strict";
import test from "node:test";
import { vanaDeclareControl } from "../src/vana-ctlchan-declare.ts";
import { DENIED_FIELDS, VANA_FIELD_REFUSAL_STREAM } from "../src/vana-ps-blobhttp.ts";
import { VANA_SEED_SOURCE_ID } from "../src/vana-ps-seed-fixtures.ts";
import { VANA_PROJECTION_MEANING_STREAM } from "../src/vana-ps-selection-s4.ts";

function setup(options: { operatorToken?: string; status?: number; noEligibility?: boolean } = {}) {
  const requests: { url: string; method: string | undefined; authorization: string | undefined; body: any }[] = [];
  const eligibility: string[] = [];
  const http = (async (url: string, init?: RequestInit) => {
    requests.push({
      url,
      method: init?.method,
      authorization: (init?.headers as Record<string, string> | undefined)?.authorization,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    return new Response("{}", { status: options.status ?? 200 });
  }) as typeof fetch;
  const control = vanaDeclareControl({
    baseUrl: "http://ps.test/",
    http,
    operatorToken: options.operatorToken ?? "op-token",
    setEligibility: () => (options.noEligibility ? undefined : async (value) => void eligibility.push(value)),
  });
  const run = control.declare?.kind === "binding" ? control.declare.run : undefined;
  assert.ok(run);
  return { requests, eligibility, run };
}

const revise = (declared: boolean, extra: Record<string, unknown> = {}) =>
  ({
    action: "revise",
    source: VANA_FIELD_REFUSAL_STREAM,
    revision: "r",
    declaration: { stream: VANA_FIELD_REFUSAL_STREAM, field: DENIED_FIELDS[0], declared, ...extra },
  }) as const;

test("revise publishes the declaration through the operator route", async () => {
  for (const declared of [true, false]) {
    const { requests, run } = setup();
    const seen = await run(revise(declared));
    assert.equal(requests.length, 1);
    assert.equal(requests[0]?.url, "http://ps.test/pdpp/declarations");
    assert.equal(requests[0]?.method, "POST");
    assert.equal(requests[0]?.authorization, "Bearer op-token");
    const properties = requests[0]?.body.streams[0].properties ?? requests[0]?.body.streams[0].schema.properties;
    assert.equal(Object.hasOwn(properties, DENIED_FIELDS[0]), declared);
    assert.equal(seen.revision, requests[0]?.body.declaration_version);
  }
});

test("revise republishes the seed source with the priced stream's unit declared or not, and nothing else changed", async () => {
  const request = (declared: boolean) =>
    ({
      action: "revise",
      source: VANA_PROJECTION_MEANING_STREAM,
      revision: "r",
      declaration: { stream: VANA_PROJECTION_MEANING_STREAM, field: "unit", declared },
    }) as const;
  const bodies: any[] = [];
  for (const declared of [true, false]) {
    const { requests, run } = setup();
    const seen = await run(request(declared));
    assert.equal(requests[0]?.url, "http://ps.test/pdpp/declarations");
    assert.equal(requests[0]?.authorization, "Bearer op-token");
    assert.equal(requests[0]?.body.source.id, VANA_SEED_SOURCE_ID);
    assert.equal(seen.revision, requests[0]?.body.declaration_version);
    bodies.push(requests[0]?.body);
  }
  const priced = (body: any) => body.streams.find((s: any) => s.name === VANA_PROJECTION_MEANING_STREAM);
  assert.ok(Object.hasOwn(priced(bodies[0]).schema.properties, "unit"));
  assert.ok(Object.hasOwn(priced(bodies[0]).display.fields, "unit"));
  assert.ok(!Object.hasOwn(priced(bodies[1]).schema.properties, "unit"));
  assert.ok(!Object.hasOwn(priced(bodies[1]).display.fields, "unit"));
  assert.ok(Object.hasOwn(priced(bodies[1]).schema.properties, "amount"));
  assert.equal(bodies[0].streams.length, bodies[1].streams.length);
  const others = (body: any) => body.streams.filter((s: any) => s.name !== VANA_PROJECTION_MEANING_STREAM);
  assert.deepEqual(others(bodies[0]), others(bodies[1]));
});

test("a refused publication throws, and a foreign field is not supported", async () => {
  await assert.rejects(setup({ status: 400 }).run(revise(true)), /answered 400/u);
  await assert.rejects(setup().run(revise(true, { field: "other" })), { name: "NotSupportedError" });
  await assert.rejects(setup({ operatorToken: "" }).run(revise(true)), { name: "NotSupportedError" });
});

test("set-owner-eligibility maps to the owner's connections", async () => {
  const { eligibility, run } = setup();
  const base = { action: "set-owner-eligibility", source: "s", owner: "o" } as const;
  assert.deepEqual(await run({ ...base, eligible: false }), { source: "s", eligibility: false });
  await run({ ...base, eligible: true });
  assert.deepEqual(eligibility, ["no-instance", "eligible"]);
  await assert.rejects(setup({ noEligibility: true }).run({ ...base, eligible: true }), { name: "NotSupportedError" });
});

test("other request kinds are not supported", async () => {
  const { run } = setup();
  for (const action of ["publish", "read"] as const) {
    await assert.rejects(run({ action, source: "s" }), { name: "NotSupportedError" });
  }
});
