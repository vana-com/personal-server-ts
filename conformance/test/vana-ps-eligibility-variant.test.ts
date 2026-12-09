// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The "temporal-capability" state switches the family to a second server for one case and no longer.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuthorizationFamily } from "@pdpp/conformance-suite";
import type { VanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { defaultVerifyVariant, withNoConsentTimeVariant } from "../src/vana-ps-eligibility-variant.ts";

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

function harness(extra: Record<string, unknown> = {}) {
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
    verifyVariant: async () => ["/pdpp/v1/authorize", "/par", "/a"],
    ...extra,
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

test("a request to a path the variant's own discovery does not name is not sent to it", async () => {
  const h = harness();
  await h.family.controls?.setEligibility?.("temporal-capability");
  await assert.rejects(h.family.request(new Request("http://127.0.0.1:1111/unrelated")));
  assert.deepEqual(h.seen, []);
  await h.close();
});

test("a variant that cannot be shown to be the assessed build with the intended declaration stays unused and is closed", async () => {
  const h = harness({ verifyVariant: async () => { throw new Error("declaration still has the field"); } });
  await assert.rejects(h.family.controls?.setEligibility?.("temporal-capability") as Promise<void>);
  await h.family.request(new Request("http://127.0.0.1:1111/a"));
  assert.deepEqual(h.seen, ["main:GET:http://127.0.0.1:1111/a:"]);
  assert.deepEqual(h.closed, ["variant"]);
});

test("the next case boots its own variant instead of inheriting the seeded one", async () => {
  const h = harness();
  const control = h.family.controls?.setEligibility;
  await control?.("temporal-capability");
  await (h.family as unknown as { beforeCase: () => Promise<void> }).beforeCase();
  assert.deepEqual(h.closed, ["variant"]);
  await control?.("temporal-capability");
  assert.equal(h.launched.length, 2);
  await h.close();
  assert.deepEqual(h.closed, ["variant", "variant"]);
});

test("a method reference kept from before the switch is bound to the instance current at call time", async () => {
  const h = harness();
  const kept = h.family.request;
  const control = h.family.controls?.setEligibility;
  await kept(new Request("http://127.0.0.1:1111/a"));
  await control?.("temporal-capability");
  await kept(new Request("http://127.0.0.1:1111/a"));
  await control?.("eligible");
  await kept(new Request("http://127.0.0.1:1111/a"));
  assert.deepEqual(h.seen.map((line) => line.split(":")[0]), ["main", "variant", "main"]);
  await h.close();
});

test("the default verification needs the variant's own discovery to match the main's and its declaration to lack the field", async () => {
  const doc = (origin: string) => ({ issuer: `${origin}/pdpp/v1`, authorization_endpoint: `${origin}/pdpp/v1/authorize` });
  const answer = (consentTimeField: unknown, variantMetadata?: unknown): typeof fetch =>
    (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === "http://127.0.0.1:1111/meta") return Response.json(doc("http://127.0.0.1:1111"));
      if (url === "http://127.0.0.1:2222/meta") return Response.json(variantMetadata ?? doc("http://127.0.0.1:2222"));
      if (url.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "t" });
      return Response.json({ object: "stream_metadata", name: "fixture_events", consent_time_field: consentTimeField });
    }) as typeof fetch;
  const process = { baseUrl: "http://127.0.0.1:2222", ownerBootstrapToken: "b", sourceId: "s" } as unknown as VanaClockProcess;
  const verify = (http: typeof fetch) => defaultVerifyVariant("http://127.0.0.1:1111/meta", "http://127.0.0.1:1111", "fixture_events", http)(process);
  assert.deepEqual(await verify(answer(null)), ["/meta", "/pdpp/v1", "/pdpp/v1/authorize"]);
  await assert.rejects(verify(answer("created_at")), /lacking the consent-time/);
  await assert.rejects(verify(answer(null, { ...doc("http://127.0.0.1:2222"), extra: 1 })), /differs/);
  await assert.rejects(verify(answer(null, doc("http://127.0.0.1:1111"))), /differs|names the main origin/);
});
