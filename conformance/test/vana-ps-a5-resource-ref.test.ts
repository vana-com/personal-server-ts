// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaResourceReferenceChangeFixture } from "../src/vana-ps-a5-resource-ref.ts";
import type { VanaSeedKit } from "../src/vana-ps-seed-fixtures.ts";
import { VANA_SEED_SOURCE_ID, VANA_SEED_TARGET_STREAM } from "../src/vana-ps-seed-fixtures.ts";

const config = {
  baseUrl: "http://ps.test",
  clientId: "client-1",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "purpose",
  redirectUri: "http://cb/",
};
const REACHING = "conn_reaching";
const MISSING = "conn_missing";

interface Options {
  /** Change what introspection reports for the Nth grant (1 = allowed, 2 = stream-only, 3 = instance-only). */
  readonly bindings?: (grant: number, bindings: Record<string, string>[]) => Record<string, string>[];
  readonly active?: (grant: number) => boolean;
  /** Keep answering 200 for the target after a 204 delete. */
  readonly deleteIsNoop?: boolean;
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

function world(options: Options = {}) {
  const sessions = new Map<string, { streams: { name: string; instance_ids: string[] }[] }>();
  const tokens = new Map<string, number>();
  let granted = 0;
  let present = false;
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : "";
    if (url.pathname === "/pdpp/v1/authorize" && method === "POST") {
      const details = JSON.parse(body).authorization_details[0];
      granted += 1;
      sessions.set(`s${granted}`, { streams: details.streams });
      return json(201, { session_id: `s${granted}` });
    }
    const review = /^\/pdpp\/v1\/authorize\/(?<id>s\d+)\/review$/u.exec(url.pathname);
    if (review) {
      return json(200, { review: { review_digest: "d" } });
    }
    const approve = /^\/pdpp\/v1\/authorize\/(?<id>s\d+)\/approve$/u.exec(url.pathname);
    if (approve?.groups) {
      const n = Number(approve.groups.id?.slice(1));
      return json(200, { grant_id: `g${n}`, redirect_uri: `http://cb/?code=c${n}` });
    }
    if (url.pathname === "/pdpp/v1/token") {
      const n = Number(new URLSearchParams(body).get("code")?.slice(1));
      tokens.set(`t${n}`, n);
      const session = sessions.get(`s${n}`);
      return json(200, {
        access_token: `t${n}`,
        authorization_details: [
          {
            type: "https://pdpp.dev/data-access",
            grant: { grant_id: `g${n}`, streams: session?.streams.map((s) => ({ name: s.name, fields: [] })) },
          },
        ],
      });
    }
    if (url.pathname === "/pdpp/v1/introspect") {
      const n = tokens.get(new URLSearchParams(body).get("token") ?? "") ?? 0;
      const session = sessions.get(`s${n}`);
      const bindings = (session?.streams ?? []).flatMap((s) =>
        s.instance_ids.map((id) => ({
          source_id: VANA_SEED_SOURCE_ID,
          stream: s.name,
          instance_id: `h-${id}`,
          rs_instance: id,
        }))
      );
      return json(200, {
        active: options.active?.(n) ?? true,
        grant_id: `g${n}`,
        client_id: config.clientId,
        pdpp_instance_bindings: options.bindings ? options.bindings(n, bindings) : bindings,
      });
    }
    if (url.pathname.includes(`/streams/${VANA_SEED_TARGET_STREAM}/records/`)) {
      if (method === "DELETE") {
        present = options.deleteIsNoop ? present : false;
        return new Response(null, { status: 204 });
      }
      return present ? json(200, { id: "a5-target", instance_id: REACHING }) : json(404, { error: "not_found" });
    }
    return json(500, {});
  }) as typeof fetch;
  const kit = {
    sourceOwner: async () => "owner",
    openInstance: async (_owner: string, label: string) =>
      label.includes("in scope") ? { id: REACHING, scoped: "scoped-reaching" } : { id: MISSING, scoped: "scoped-missing" },
    ingest: async (_owner: string, _instance: string, _rows: unknown, stream?: string) => {
      if (stream === VANA_SEED_TARGET_STREAM) {
        present = true;
      }
      return true;
    },
  } as unknown as VanaSeedKit;
  return () => vanaResourceReferenceChangeFixture(kit, config, http)();
}

test("a grant that matches every label supplies all legs and the owner lookup", async () => {
  const fixture = await world()();
  assert.deepEqual(fixture?.restricted.map((leg) => leg.constraint), ["stream", "instance"]);
  assert.equal(fixture?.ownerLookup?.targetInstanceId, REACHING);
});

test("a leg whose issued grant reaches more than its label says is not supplied", async () => {
  // The stream-only grant also binds the target stream: its redaction could not be credited to the stream restriction.
  const fixture = await world({
    bindings: (grant, bindings) =>
      grant === 2 ? [...bindings, { ...bindings[0], stream: VANA_SEED_TARGET_STREAM, instance_id: "h-x" } as Record<string, string>] : bindings,
  })();
  assert.deepEqual(fixture?.restricted.map((leg) => leg.constraint), ["instance"]);
});

test("an instance leg bound to the wrong connection is not supplied", async () => {
  const fixture = await world({
    bindings: (grant, bindings) => (grant === 3 ? bindings.map((b) => ({ ...b, rs_instance: REACHING })) : bindings),
  })();
  assert.deepEqual(fixture?.restricted.map((leg) => leg.constraint), ["stream"]);
});

test("a mislabelled allowed grant leaves no client legs but keeps the owner lookup", async () => {
  const fixture = await world({ bindings: (grant, bindings) => (grant === 1 ? bindings.slice(0, 1) : bindings) })();
  assert.deepEqual(fixture?.restricted, []);
  assert.equal(fixture?.sync, undefined);
  assert.equal(fixture?.ownerLookup?.allowed.referringInstanceId, REACHING);
});

test("an inactive token supplies no client legs", async () => {
  const fixture = await world({ active: (grant) => grant !== 2 })();
  assert.deepEqual(fixture?.restricted.map((leg) => leg.constraint), ["instance"]);
});

test("delete counts only when the same target reads present, then absent", async () => {
  const good = await world()();
  assert.equal(await good?.sync?.deleteTarget(), true);
  assert.equal(await good?.sync?.restoreTarget(), true);
  const noop = await world({ deleteIsNoop: true })();
  assert.equal(await noop?.sync?.deleteTarget(), false);
});
