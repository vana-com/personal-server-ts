// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-ending members send what the case gives and pass the server's answer through; the members the server
// has no route for stop with the member named.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { readdirSync, readFileSync } from "node:fs";
import { INVENTORY_URL, PS_OWNER_REVIEW_ID, SEPARATE_FROM_OWNER_ENDING, vanaOwnerHistory } from "../src/vana-ps-owner-history-ending.ts";
import { stoppedWith } from "./stops.ts";

async function server(status: number, replyFor?: (url: string | undefined, method: string | undefined) => unknown) {
  const seen: { method: string | undefined; url: string | undefined; auth: string | undefined; body: string }[] = [];
  const http = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("end", () => {
      seen.push({ method: request.method, url: request.url, auth: request.headers.authorization, body });
      // A reply the test names for a path is a read that succeeds; every other path answers with `status`.
      const custom = replyFor?.(request.url, request.method);
      response.writeHead(custom === undefined ? status : 200, { "content-type": "application/json", "pdpp-version": "0.1" });
      response.end(JSON.stringify(custom ?? (status === 200 ? { data: [{ id: "r1" }] } : { error: "disposition_required" })));
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  return { baseUrl, seen, close: () => new Promise<void>((resolve) => http.close(() => resolve())) };
}

const AFFECTED = (url: string | undefined) => (url?.startsWith("/pdpp/v1/owner/grants/affected") ? { grants: [] } : undefined);

test("the ending surface sends the choices unchanged and returns the server's refusal", async () => {
  const fake = await server(400, AFFECTED);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    const surface = history.endingSurfaces.find(({ id }) => id === "ps-owner-grants-end");
    assert.equal(surface?.kind, "programmatic");
    assert.equal(surface?.endpoint, `${fake.baseUrl}/pdpp/v1/owner/grants/end`);
    const choices = { a: "keep", b: "invalid-disposition" } as never;
    const reply = await surface!.submit({ clientId: "c1" }, choices);
    assert.equal(reply.status, 400);
    await surface!.submit({ grantId: "g1" }, {});
    const [first, second] = fake.seen.filter(({ method }) => method === "POST");
    assert.equal(first?.method, "POST");
    assert.equal(first?.url, "/pdpp/v1/owner/grants/end");
    assert.equal(first?.auth, "Bearer owner-1");
    assert.deepEqual(JSON.parse(first!.body), { action: "disconnect_client", client_id: "c1", dispositions: choices });
    assert.deepEqual(JSON.parse(second!.body), { action: "revoke", grant_ids: ["g1"], dispositions: {} });
  } finally {
    await fake.close();
  }
});

test("the ordinary read carries the issued credential and is bound to the records route", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "a b", ownerToken: async () => null });
    assert.equal(history.captures?.endpoints.read, `${fake.baseUrl}/v1/streams/a%20b/records`);
    const reply = await history.read({ accessToken: "tok" } as never);
    assert.equal(reply.status, 200);
    assert.equal(fake.seen[0]?.auth, "Bearer tok");
    assert.equal(fake.seen[0]?.url, "/v1/streams/a%20b/records?limit=1");
  } finally {
    await fake.close();
  }
});

test("without an owner token the ending stops as a missing fixture and sends nothing", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => null });
    for (const surface of history.endingSurfaces) {
      await assert.rejects(surface.submit({ clientId: "c" }, {}), stoppedWith("fixture:disposable-lifecycle-owner"));
    }
    assert.equal(fake.seen.length, 0);
  } finally {
    await fake.close();
  }
});

test("the members the server has no route for stop with the member named", async () => {
  const history = vanaOwnerHistory({ baseUrl: "http://127.0.0.1:1", stream: "s", ownerToken: async () => "o" });
  await assert.rejects(history.instruction("g"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.instruction"));
  await assert.rejects(history.securityEnd("g", "x"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.securityEnd"));
  await assert.rejects(history.view("decommission"), stoppedWith("control:tokens.openOwnerLifecycle.ownerHistory.view.decommission"));
  assert.equal(history.endingSurfaces[0]?.review, undefined);
});

test("the history currency read is the owner's own GET of the history route, bound to that URL", async () => {
  const fake = await server(200);
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    assert.equal(history.captures?.endpoints.historyCurrency, `${fake.baseUrl}/pdpp/v1/owner/lifecycle/history`);
    const reply = await history.historyCurrency!();
    assert.equal(reply.status, 200);
    assert.equal(fake.seen[0]?.method, "GET");
    assert.equal(fake.seen[0]?.url, "/pdpp/v1/owner/lifecycle/history");
    assert.equal(fake.seen[0]?.auth, "Bearer owner-1");
  } finally {
    await fake.close();
  }
});

const GRANTS = [
  { grant_id: "g1", client_id: "c1" },
  { grant_id: "g2", client_id: "c1" },
];

test("the revoke route is sent one grant at a time, and a grant with no valid choice holds the others back", async () => {
  const fake = await server(400, (url) => (url?.startsWith("/pdpp/v1/owner/grants/affected") ? { grants: GRANTS } : undefined));
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    const revoke = history.endingSurfaces.find(({ id }) => id === "ps-revoke")!;
    assert.equal(revoke.endpoint, `${fake.baseUrl}/pdpp/v1/revoke`);
    // Only g1 has a choice: g1 is held back and only g2 is sent, with no disposition at all.
    await revoke.submit({ clientId: "c1" }, { g1: "keep" });
    // An invalid value is sent as given.
    await revoke.submit({ clientId: "c1" }, { g1: "keep", g2: "invalid-disposition" as never });
    const posts = fake.seen.filter(({ method }) => method === "POST");
    assert.deepEqual(
      posts.map(({ body }) => body),
      ["grant_id=g2", "grant_id=g2&disposition=invalid-disposition"]
    );
    assert.equal(fake.seen[0]?.url, "/pdpp/v1/owner/grants/affected?action=disconnect_client&client_id=c1");
  } finally {
    await fake.close();
  }
});

test("a complete submission to the revoke route sends every grant of the scope with its own choice", async () => {
  const fake = await server(200, (url) => (url?.startsWith("/pdpp/v1/owner/grants/affected") ? { grants: GRANTS } : { ok: true }));
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    const revoke = history.endingSurfaces.find(({ id }) => id === "ps-revoke")!;
    const reply = await revoke.submit({ clientId: "c1" }, { g1: "keep", g2: "delete" });
    assert.equal(reply.status, 200);
    assert.deepEqual(
      fake.seen.filter(({ method }) => method === "POST").map(({ body }) => body),
      ["grant_id=g1&disposition=keep", "grant_id=g2&disposition=delete"]
    );
    await revoke.submit({ grantId: "g9" }, { g9: "delete" });
    assert.equal(fake.seen.at(-1)?.body, "grant_id=g9&disposition=delete");
  } finally {
    await fake.close();
  }
});

test("the decommission confirm decides other clients' grants as kept and sends the scope's choices as given", async () => {
  const view = {
    grants: [
      { grant_id: "g1", client_id: "c1", stage: "offered" },
      { grant_id: "g2", client_id: "c1", stage: "offered" },
      { grant_id: "x1", client_id: "other", stage: "offered" },
      { grant_id: "x2", client_id: "other", stage: "recorded", disposition: "delete" },
    ],
  };
  const fake = await server(400, (url) => (url === "/pdpp/v1/owner/decommission" ? view : undefined));
  try {
    const history = vanaOwnerHistory({
      baseUrl: fake.baseUrl,
      stream: "s",
      ownerToken: async () => "owner-1",
      wholeServerOwnerToken: () => "boot-1",
    });
    const confirm = history.endingSurfaces.find(({ id }) => id === "ps-decommission-confirm")!;
    await confirm.submit({ clientId: "c1" }, {});
    await confirm.submit({ clientId: "c1" }, { g1: "keep", g2: "delete" });
    const posts = fake.seen.filter(({ method }) => method === "POST");
    assert.equal(posts[0]?.url, "/pdpp/v1/owner/decommission/confirm");
    // The whole-server route is asked with the server's own credential; the review is read as the owner.
    assert.equal(posts[0]?.auth, "Bearer boot-1");
    assert.equal(fake.seen.find(({ url }) => url === "/pdpp/v1/owner/decommission")?.auth, "Bearer owner-1");
    assert.deepEqual(JSON.parse(posts[0]!.body), { dispositions: { x1: "keep" } });
    assert.deepEqual(JSON.parse(posts[1]!.body), { dispositions: { x1: "keep", g1: "keep", g2: "delete" } });
  } finally {
    await fake.close();
  }
});

test("Account's own ending route is a surface only in the Account entry, and carries the session and the owner's token", async () => {
  const fake = await server(400, AFFECTED);
  try {
    const plain = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    assert.equal(plain.endingSurfaces.some(({ id }) => id === "account-end-grants"), false);
    const history = vanaOwnerHistory({
      baseUrl: fake.baseUrl,
      stream: "s",
      ownerToken: async () => "owner-1",
      account: { origin: fake.baseUrl, sessionCookie: "sess", personalServerOrigin: "http://ps.example" },
    });
    const surface = history.endingSurfaces.find(({ id }) => id === "account-end-grants")!;
    await surface.submit({ clientId: "c1" }, { g1: "keep" });
    const sent = fake.seen.find(({ method }) => method === "POST");
    assert.equal(sent?.url, "/api/pdpp-grants/end");
    const body = JSON.parse(sent!.body);
    assert.equal(body.action, "disconnect_client");
    assert.equal(body.client_id, "c1");
    assert.deepEqual(body.dispositions, { g1: "keep" });
    assert.match(body.action_id, /^act_/u);
  } finally {
    await fake.close();
  }
});

test("the inventory is the kit's own statement: bound to its reserved URL, one entry per surface, the interactive review included", async () => {
  for (const account of [undefined, { origin: "http://127.0.0.1:2", sessionCookie: "s", personalServerOrigin: "http://ps" }]) {
    const history = vanaOwnerHistory({ baseUrl: "http://127.0.0.1:1", stream: "s", ownerToken: async () => null, ...(account && { account }) });
    assert.equal(history.captures?.endpoints.inventory, INVENTORY_URL);
    const reply = await history.captures!.endingInventory!();
    assert.equal(reply.status, 200);
    const listed = (reply.json as { interfaces: { id: string; kind: string }[]; separate: unknown[] }).interfaces;
    // Every surface this module supplies is listed under its own id and kind, and the one it does not (the interactive
    // review, composed in by the caller with PS_OWNER_REVIEW_ID) is listed too.
    for (const surface of history.endingSurfaces) {
      assert.ok(listed.some(({ id, kind }) => id === surface.id && kind === surface.kind), `${surface.id} is listed`);
    }
    assert.deepEqual(
      listed.map(({ id }) => id).sort(),
      [...history.endingSurfaces.map(({ id }) => id), PS_OWNER_REVIEW_ID].sort()
    );
    assert.equal(new Set(listed.map(({ id }) => id)).size, listed.length);
    assert.equal(listed.find(({ id }) => id === PS_OWNER_REVIEW_ID)?.kind, "interactive");
    assert.deepEqual((reply.json as { separate: unknown[] }).separate, SEPARATE_FROM_OWNER_ENDING);
    assert.equal(listed.some(({ id }) => id === "account-end-grants"), account !== undefined);
  }
});

test("every driven surface's 200 answer has a declared decoder, so the suite can read it", () => {
  for (const account of [undefined, { origin: "http://127.0.0.1:2", sessionCookie: "s", personalServerOrigin: "http://ps" }]) {
    const history = vanaOwnerHistory({ baseUrl: "http://127.0.0.1:1", stream: "s", ownerToken: async () => null, ...(account && { account }) });
    const declared = (history.captures?.ownerLifecycleView ?? []).map(({ url }) => url);
    assert.ok(declared.includes("http://127.0.0.1:1/pdpp/v1/revoke"));
    assert.equal(declared.includes("http://127.0.0.1:2/api/pdpp-grants/end"), account !== undefined);
  }
});

// The inventory is the kit's statement about the product, so it is pinned to the product's code: every route of the
// server that ends grants must be driven (listed) or classified as not an owner's ending screen. A route added to the
// server that ends grants and is in neither list fails here, not silently in a measurement. The routes are read from
// every route file of the server package as well as the core file, each under the prefix the server mounts it at.
const ENDING_MARKERS = [
  "applyOwnerEnding(",
  "confirmDecommission(",
  "endGrantsForOwner(",
  "reestablishHistory(",
  "requestErasureForOwner(",
  "securityRevoke(",
  "securityEnd(",
  "revokeClientToken",
];

/** The routes a file declares as `app.<method>("<path>"` whose handler holds an ending call, as `METHOD <prefix><path>`. */
function endingRoutesOf(source: string, prefix: string): { all: string[]; ending: string[] } {
  const calls = [...source.matchAll(/\n  app\.(get|post|put|patch|delete)\(\s*"([^"]+)"/gu)];
  const all: string[] = [];
  const ending: string[] = [];
  calls.forEach((call, index) => {
    const start = call.index!;
    const next = calls[index + 1]?.index ?? source.length;
    // A route's handler ends at the next route or at the next top-level helper function.
    const rest = source.slice(start + 1, next);
    const helper = rest.search(/\n  (async )?function /u);
    const handler = helper === -1 ? rest : rest.slice(0, helper);
    const route = `${call[1]!.toUpperCase()} ${prefix}${call[2]}`;
    all.push(route);
    if (ENDING_MARKERS.some((marker) => handler.includes(marker))) ending.push(route);
  });
  return { all, ending };
}

test("every route in the server that can end grants is listed or classified as separate", () => {
  const read = (path: string) => readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");
  const core = endingRoutesOf(read("packages/core/src/pdpp-http/pdpp-auth.ts"), "/pdpp/v1");
  const ending = new Set<string>(core.ending);
  const served = new Set<string>(core.all);
  // The server package's route files, each mounted by app.ts as `app.route("<prefix>", <factory>(`.
  const app = read("packages/server/src/app.ts");
  const mounts = new Map([...app.matchAll(/app\.route\(\s*"([^"]*)",\s*(\w+)\(/gu)].map((m) => [m[2]!, m[1]!] as const));
  const directory = new URL("../../packages/server/src/routes/", import.meta.url);
  for (const name of readdirSync(directory).filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts"))) {
    const source = readFileSync(new URL(name, directory), "utf8");
    const factory = source.match(/export function (\w+)\(/u)?.[1];
    const prefix = factory === undefined ? undefined : mounts.get(factory);
    if (prefix === undefined) {
      // Not mounted by prefix in app.ts: its ending calls, if any, must still be seen.
      assert.ok(!ENDING_MARKERS.some((marker) => source.includes(marker)), `${name} calls an ending function but app.ts mounts no factory of it by prefix`);
      continue;
    }
    const found = endingRoutesOf(source, prefix);
    found.ending.forEach((route) => ending.add(route));
    found.all.forEach((route) => served.add(route));
  }
  const listed = new Set(
    ["POST /pdpp/v1/owner/grants/end", "POST /pdpp/v1/revoke", "POST /pdpp/v1/owner/decommission/confirm"].concat(
      SEPARATE_FROM_OWNER_ENDING.map(({ route }) => route)
    )
  );
  // The disable-tokens route ends no grant, so no marker finds it; it stays classified because it is an access-ending lookalike.
  listed.delete("POST /pdpp/v1/owner/lifecycle/disable-tokens");
  assert.deepEqual([...ending].sort(), [...listed].sort());
  // The routes the list names are routes the files serve.
  for (const route of [...listed, "POST /pdpp/v1/owner/lifecycle/disable-tokens", "GET /pdpp/v1/owner/grants/affected"]) {
    assert.ok(served.has(route), `${route} is served`);
  }
});

test("a client-wide ending also carries keep for grants that already ended, and never for the case's own grants", async () => {
  const grants = [
    { grant_id: "g1", effect: "end" },
    { grant_id: "g2", effect: "end" },
    { grant_id: "old", effect: "record" },
  ];
  const fake = await server(400, (url) => (url?.startsWith("/pdpp/v1/owner/grants/affected") ? { grants } : undefined));
  try {
    const history = vanaOwnerHistory({ baseUrl: fake.baseUrl, stream: "s", ownerToken: async () => "owner-1" });
    const end = history.endingSurfaces.find(({ id }) => id === "ps-owner-grants-end")!;
    await end.submit({ clientId: "c1" }, {});
    await end.submit({ clientId: "c1" }, { g1: "keep", old: "delete" });
    await end.submit({ grantId: "g1" }, {});
    const posts = fake.seen.filter(({ method }) => method === "POST").map(({ body }) => JSON.parse(body).dispositions);
    // The case's missing choices stay missing; the earlier-ended grant is kept unless the case names it.
    assert.deepEqual(posts, [{ old: "keep" }, { old: "delete", g1: "keep" }, {}]);
  } finally {
    await fake.close();
  }
});
