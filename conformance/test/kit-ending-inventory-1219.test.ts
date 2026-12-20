// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's `ownerEndings` is its statement of every interface through which the owner ends a grant (Core 7.15-9b: each must
// require an explicit choice for every grant in the action's scope). The Personal Server serves no list of its own, so the
// list is pinned to the product's code here: every route of the server that ends grants must be driven (listed under
// `interfaces`) or classified under `separate` with the reason it is not an owner's ending screen. A route added to the server
// that ends grants and is in neither list fails here, not silently in a measurement.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

interface Endings {
  evidence: { test: string; name: string };
  interfaces: { id: string; kind: string; route: string; source: string; use: string }[];
  separate: { route: string; source: string; why: string }[];
}
const { ownerEndings } = JSON.parse(readFileSync(new URL("../v3/parts/endings.json", import.meta.url), "utf8")) as { ownerEndings: Endings };

const ENDING_MARKERS = ["applyOwnerEnding(", "confirmDecommission(", "endGrantsForOwner(", "reestablishHistory(", "requestErasureForOwner(", "securityRevoke(", "securityEnd(", "revokeClientToken"];

/** The routes a file declares as `app.<method>("<path>"` whose handler holds an ending call, as `METHOD <prefix><path>`. */
function endingRoutesOf(source: string, prefix: string): { all: string[]; ending: string[] } {
  const calls = [...source.matchAll(/\n  app\.(get|post|put|patch|delete)\(\s*"([^"]+)"/gu)];
  const all: string[] = [];
  const ending: string[] = [];
  calls.forEach((call, index) => {
    const start = call.index as number;
    const next = calls[index + 1]?.index ?? source.length;
    // A route's handler ends at the next route or at the next top-level helper function.
    const rest = source.slice(start + 1, next);
    const helper = rest.search(/\n  (async )?function /u);
    const handler = helper === -1 ? rest : rest.slice(0, helper);
    const route = `${(call[1] as string).toUpperCase()} ${prefix}${call[2]}`;
    all.push(route);
    if (ENDING_MARKERS.some((marker) => handler.includes(marker))) ending.push(route);
  });
  return { all, ending };
}

const routesIn = (text: string) => [...text.matchAll(/(GET|POST) (\/pdpp\/\S+?)(?=;|$)/gu)].map((match) => `${match[1]} ${match[2]}`);

test("the inventory has distinct ids, a kind each, and separate entries that say why", () => {
  assert.equal(new Set(ownerEndings.interfaces.map(({ id }) => id)).size, ownerEndings.interfaces.length);
  assert.ok(ownerEndings.interfaces.some(({ kind }) => kind === "interactive"));
  assert.ok(ownerEndings.separate.every(({ why }) => why.length > 20));
});

test("every route in the server that can end grants is listed or classified as separate", () => {
  const read = (path: string) => readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");
  const core = endingRoutesOf(read("packages/core/src/pdpp-http/pdpp-auth.ts"), "/pdpp/v1");
  const ending = new Set<string>(core.ending);
  const served = new Set<string>(core.all);
  // The server package's route files, each mounted by app.ts as `app.route("<prefix>", <factory>(`.
  const app = read("packages/server/src/app.ts");
  const mounts = new Map([...app.matchAll(/app\.route\(\s*"([^"]*)",\s*(\w+)\(/gu)].map((m) => [m[2] as string, m[1] as string] as const));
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
  // The routes the list names that end grants; a GET (the owner's review) ends none.
  const listed = new Set(
    ownerEndings.interfaces.flatMap(({ route }) => routesIn(route)).filter((route) => route.startsWith("POST ")).concat(ownerEndings.separate.map(({ route }) => route))
  );
  // The disable-tokens route ends no grant, so no marker finds it; it stays classified because it is an access-ending lookalike.
  listed.delete("POST /pdpp/v1/owner/lifecycle/disable-tokens");
  assert.deepEqual([...ending].sort(), [...listed].sort());
  // The routes the list names are routes the files serve.
  for (const route of [...listed, "POST /pdpp/v1/owner/lifecycle/disable-tokens", "GET /pdpp/v1/owner/grants/affected"]) {
    assert.ok(served.has(route), `${route} is served`);
  }
});

test("each route a driven interface sends to is declared in the routes the kit gives the suite", () => {
  const { routes } = JSON.parse(readFileSync(new URL("../v3/parts/endings.json", import.meta.url), "utf8")) as { routes: Record<string, { url: string }> };
  assert.match(routes.ownerRevoke?.url ?? "", /\/revoke$/u);
  assert.match(routes.decommissionConfirm?.url ?? "", /\/owner\/decommission\/confirm$/u);
  assert.match(routes.accountEnd?.url ?? "", /\/api\/pdpp-grants\/end$/u);
});

test("the evidence names this file and a test in it, and each route's source is a file here or a pinned component's", () => {
  assert.equal(ownerEndings.evidence.test, "conformance/test/kit-ending-inventory-1219.test.ts");
  assert.ok(readFileSync(new URL(import.meta.url), "utf8").includes(`test("${ownerEndings.evidence.name}"`));
  const parameters = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8")) as { subject: { pins: { components: Record<string, string> } } };
  for (const entry of [...ownerEndings.interfaces, ...ownerEndings.separate]) {
    const component = "component" in entry ? (entry as { component: string }).component : undefined;
    if (component !== undefined) assert.ok(component in parameters.subject.pins.components, `${component} is pinned`);
    else assert.ok(readFileSync(new URL(`../../${entry.source}`, import.meta.url), "utf8").length > 0, `${entry.source} is here`);
  }
});
