// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The "temporal-capability" state switches the family to a second server for one case and no longer.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuthorizationFamily } from "@pdpp/conformance-suite";
import type { VanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { withNoConsentTimeVariant } from "../src/vana-ps-eligibility-variant.ts";

const familyOn = (name: string, seen: string[], states: string[]) =>
  ({
    kind: "authorization",
    limits: [name],
    client: { id: "client", redirectUri: "https://client.example/cb" },
    metadataUrl: `http://${name}/meta`,
    controls: { setEligibility: async (value: string) => void states.push(`${name}:${value}`) },
    request: async (request: Request) => {
      seen.push(`${name}:${request.method}:${request.url}:${await request.clone().text()}`);
      return new Response("ok");
    },
  }) as unknown as AuthorizationFamily;

function harness() {
  const seen: string[] = [];
  const states: string[] = [];
  const launched: string[] = [];
  const closed: string[] = [];
  const base = familyOn("main", seen, states);
  const launch = (async (_boot: string, _time: number, _host: unknown, options?: { variant?: string }) => {
    launched.push(String(options?.variant));
    return {
      baseUrl: "http://127.0.0.1:2222",
      advanceTo: async () => undefined,
      close: async () => void closed.push("variant"),
    } as unknown as VanaClockProcess;
  }) as never;
  const wrapped = withNoConsentTimeVariant(base, {
    bootPath: "boot",
    baseUrl: "http://127.0.0.1:1111",
    purposeCode: "p",
    stream: { name: "s", fields: [] },
    launch,
    build: async () => familyOn("variant", seen, states),
  });
  return { ...wrapped, seen, states, launched, closed };
}

test("temporal-capability boots the variant and sends later requests to it, then switches back", async () => {
  const h = harness();
  const control = h.family.controls?.setEligibility;
  assert.ok(control);
  await h.family.request(new Request("http://127.0.0.1:1111/a"));
  await control("temporal-capability");
  await h.family.request(new Request("http://127.0.0.1:1111/pdpp/v1/authorize?x=1"));
  await h.family.request(new Request("http://127.0.0.1:1111/par", { method: "POST", body: new URLSearchParams({ a: "b" }) }));
  assert.deepEqual(h.launched, ["no-consent-time"]);
  assert.deepEqual(h.family.limits, ["main"]);
  await control("eligible");
  await h.family.request(new Request("http://127.0.0.1:1111/b"));
  assert.deepEqual(h.seen, [
    "main:GET:http://127.0.0.1:1111/a:",
    "variant:GET:http://127.0.0.1:2222/pdpp/v1/authorize?x=1:",
    "variant:POST:http://127.0.0.1:2222/par:a=b",
    "main:GET:http://127.0.0.1:1111/b:",
  ]);
  assert.deepEqual(h.states, ["main:eligible"]);
  await control("temporal-capability");
  assert.equal(h.launched.length, 1, "one boot per case, not per use");
  await h.close();
  assert.deepEqual(h.closed, ["variant"]);
});

test("the next case starts on the main server", async () => {
  const h = harness();
  await h.family.controls?.setEligibility?.("temporal-capability");
  assert.ok("beforeCase" in h.family);
  await (h.family as unknown as { beforeCase: () => Promise<void> }).beforeCase();
  await h.family.request(new Request("http://127.0.0.1:1111/c"));
  assert.deepEqual(h.seen, ["main:GET:http://127.0.0.1:1111/c:"]);
  await h.close();
});
