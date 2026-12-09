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
function product(refuse?: string) {
  const sessions = new Map<string, Record<string, unknown>[]>();
  const tokens = new Map<string, string[]>();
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
      const streams = (sessions.get(id) ?? []).map((s) => ({
        name: s.name,
        fields: s.fields,
        instance_ids: [`h-${s.name}`],
        ...(s.time_range ? { time_constraint: { type: "date-time", field: "event_at", ...(s.time_range as object) } } : {}),
      }));
      tokens.set(`t-${id}`, (sessions.get(id) ?? []).map((s) => String(s.name)));
      return json({
        access_token: `t-${id}`,
        authorization_details: [{ type: "https://pdpp.dev/data-access", grant: { grant_id: `g-${id}`, streams } }],
      });
    }
    if (url.pathname === "/pdpp/v1/introspect") {
      const token = new URLSearchParams(body).get("token") as string;
      return json({
        pdpp_instance_bindings: (tokens.get(token) ?? []).map((stream) => ({
          stream,
          instance_id: `h-${stream}`,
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
  assert.deepEqual(ingested.sort(), ["seed_records", "seed_ref_targets"]);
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
  assert.equal(new Set([made.independentLookup?.targetOnly.grantId, ...made.restricted.map((l) => l.grant.grantId)]).size, 3);
});

test("a refused grant or a refused row leaves the fixture out and the base unchanged", async () => {
  assert.equal(await vanaIndependentLookup(kit(), config, product("/pdpp/v1/token").http)(), null);
  assert.equal(await vanaIndependentLookup(kit([], false), config, product().http)(), null);
  const base = { marker: true } as never;
  const wrapped = withIndependentLookup(async () => base, async () => null);
  assert.equal(await wrapped(), base);
});
