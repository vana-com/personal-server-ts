// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaIndependentLookup, withIndependentLookup } from "../src/vana-ps-a3-lookup.ts";
import type { VanaSeedKit } from "../src/vana-ps-seed-fixtures.ts";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const config = {
  baseUrl: "http://ps.test",
  clientId: "client",
  ownerBootstrapToken: "boot",
  purposeCode: "purpose",
  redirectUri: "http://client.test/cb",
};

/** A product that echoes each grant request back as the issued grant, with a handle per stream. */
function product(refuse?: string, freshHandles = false, alter?: (stream: Record<string, unknown>) => Record<string, unknown>, tokenStatus = 200) {
  const sessions = new Map<string, Record<string, unknown>[]>();
  const tokens = new Map<string, string[]>();
  const handleSuffix = new Map<string, string>();
  let count = 0;
  const http = (async (input: unknown, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = typeof init?.body === "string" ? init.body : "";
    if (url.pathname === refuse) {
      return json({}, 400);
    }
    if (url.pathname === "/pdpp/v1/authorize") {
      const id = `s${++count}`;
      sessions.set(id, JSON.parse(body).authorization_details[0].streams);
      return json({ session_id: id }, 201);
    }
    if (url.pathname.endsWith("/review")) {
      return json({ review: { review_digest: "d" } });
    }
    if (url.pathname.endsWith("/approve")) {
      const id = url.pathname.split("/")[4] as string;
      return json({ grant_id: `g-${id}`, redirect_uri: `http://client.test/cb?code=${id}` });
    }
    if (url.pathname === "/pdpp/v1/token") {
      const id = new URLSearchParams(body).get("code") as string;
      const streams = (sessions.get(id) ?? []).map((s) => (alter ?? ((x) => x))({
        name: s.name,
        fields: s.fields,
        instance_ids: [freshHandles ? `h-${s.name}-${id}` : `h-${s.name}`],
        ...(s.time_range ? { time_constraint: { type: "date-time", field: "event_at", ...(s.time_range as object) } } : {}),
      }));
      tokens.set(`t-${id}`, (sessions.get(id) ?? []).map((s) => String(s.name)));
      handleSuffix.set(`t-${id}`, freshHandles ? `-${id}` : "");
      return json({
        access_token: `t-${id}`,
        authorization_details: [{ type: "https://pdpp.dev/data-access", grant: { grant_id: `g-${id}`, streams } }],
      }, tokenStatus);
    }
    if (url.pathname === "/pdpp/v1/introspect") {
      const token = new URLSearchParams(body).get("token") as string;
      return json({
        pdpp_instance_bindings: (tokens.get(token) ?? []).map((stream) => ({
          stream,
          instance_id: `h-${stream}${handleSuffix.get(token) ?? ""}`,
          rs_instance: "conn_1",
        })),
      });
    }
    return json({}, 404);
  }) as typeof fetch;
  return { http, sessions };
}

const kit = (ingested: string[] = [], ok = true) =>
  ({
    sourceOwner: async () => "owner",
    openInstance: async () => ({ id: "conn_1", scoped: "scoped" }),
    ingest: async (_o: string, _i: string, _rows: unknown, stream = "seed_records") => {
      ingested.push(stream);
      return ok;
    },
  }) as unknown as VanaSeedKit;

test("issues a target-only, a source-only and a time-limited grant over one seeded pair", async () => {
  const ingested: string[] = [];
  const { http } = product();
  const made = await vanaIndependentLookup(kit(ingested), config, http)();
  assert.deepEqual(ingested.sort(), ["seed_records", "seed_records", "seed_ref_targets"]);
  assert.ok(made);
  assert.deepEqual(made.independentLookup?.expectedData, { id: "lookup-target-1", event_at: "2026-04-03T19:00:00-05:00" });
  assert.deepEqual(made.restricted.map((leg) => leg.constraint), ["stream", "time"]);
  assert.equal(made.target.instanceId, "h-seed_ref_targets");
  const [stream, time] = made.restricted;
  assert.deepEqual((stream?.grant.rawGrant as { streams: { name: string }[] }).streams.map((s) => s.name), ["seed_records"]);
  const timed = (time?.grant.rawGrant as { streams: { name: string; time_constraint?: { until: string } }[] }).streams;
  assert.equal(timed.find((s) => s.name === "seed_ref_targets")?.time_constraint?.until, "2026-04-04T00:00:00Z");
  const only = made.independentLookup?.targetOnly.rawGrant as { streams: { time_constraint?: { until: string } }[] };
  assert.equal(only.streams[0]?.time_constraint?.until, "2026-04-04T00:00:01Z");
  assert.equal(new Set([made.independentLookup?.targetOnly.grantId, made.allowed.grant.grantId, ...made.restricted.map((l) => l.grant.grantId)]).size, 4);
  // The allowed grant covers both streams without a window, and the owner-scope pair names the same target.
  const open = (made.allowed.grant.rawGrant as { streams: { name: string; time_constraint?: unknown }[] }).streams;
  assert.deepEqual(open.map((s) => s.name), ["seed_records", "seed_ref_targets"]);
  assert.ok(open.every((s) => s.time_constraint === undefined));
  assert.equal(made.allowed.referringInstanceId, "h-seed_records");
  assert.equal(made.ownerLookup?.targetInstanceId, "conn_1");
  assert.equal(made.referring.id, "lookup-referrer-1");
});

test("a refused grant or a refused row leaves the fixture out and the base unchanged", async () => {
  assert.equal(await vanaIndependentLookup(kit(), config, product("/pdpp/v1/token").http)(), null);
  assert.equal(await vanaIndependentLookup(kit([], false), config, product().http)(), null);
  // A product that names the target differently in each grant gives no coherent world: the base is used instead.
  assert.equal(await vanaIndependentLookup(kit(), config, product(undefined, true).http)(), null);
  const base = { marker: true } as never;
  const wrapped = withIndependentLookup(async () => base, async () => null);
  assert.equal(await wrapped(), base);
  const whole = { whole: true } as never;
  assert.equal(await withIndependentLookup(async () => base, async () => whole)(), whole);
});

test("a grant whose returned terms differ from the request is not labelled and the base is used", async () => {
  const base = { marker: true } as never;
  const moved = (until: string) => (s: Record<string, unknown>) =>
    s.name === "seed_ref_targets" && s.time_constraint ? { ...s, time_constraint: { ...(s.time_constraint as object), until } } : s;
  // The time window comes back moved: the time-limited leg would be credited to a different restriction.
  assert.equal(await vanaIndependentLookup(kit(), config, product(undefined, false, moved("2026-04-05T00:00:00Z")).http)(), null);
  // A since bound, a different field, dropped fields and a dropped window are each refused.
  const withSince = (s: Record<string, unknown>) => (s.time_constraint ? { ...s, time_constraint: { ...(s.time_constraint as object), since: "2026-01-01T00:00:00Z" } } : s);
  const otherField = (s: Record<string, unknown>) => (s.time_constraint ? { ...s, time_constraint: { ...(s.time_constraint as object), field: "other" } } : s);
  const fewer = (s: Record<string, unknown>) => ({ ...s, fields: (s.fields as string[]).slice(0, 1) });
  const unwindowed = (s: Record<string, unknown>) => ({ ...s, time_constraint: undefined });
  for (const alter of [withSince, otherField, fewer, unwindowed]) {
    assert.equal(await vanaIndependentLookup(kit(), config, product(undefined, false, alter).http)(), null);
  }
  assert.equal(await withIndependentLookup(async () => base, vanaIndependentLookup(kit(), config, product(undefined, false, moved("2026-04-05T00:00:00Z")).http))(), base);
});

test("a token exchange that is not a 200 is not accepted", async () => {
  assert.equal(await vanaIndependentLookup(kit(), config, product(undefined, false, undefined, 201).http)(), null);
});

test("when the client legs cannot be made the base fixture comes back whole, owner lookup included", async () => {
  const base = { ownerLookup: { targetInstanceId: "base-instance" } } as never;
  const answer = await withIndependentLookup(async () => base, vanaIndependentLookup(kit(), config, product("/pdpp/v1/token").http))();
  assert.equal(answer, base);
});
