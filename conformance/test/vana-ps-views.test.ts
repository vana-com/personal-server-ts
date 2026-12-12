// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { vanaViewHooks } from "../src/vana-ps-views.ts";

const declaration = {
  declaration_version: "v1",
  views: [{ name: "basics", fields: ["id", "name"] }],
  streams: [
    { name: "other", schema: { properties: { id: {} } } },
    { name: "artists", schema: { properties: { id: {}, name: {}, genres: {} } } },
  ],
};

async function withDeclaration<T>(run: (path: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "vana-views-"));
  try {
    const path = join(dir, "spotify.json");
    await writeFile(path, JSON.stringify(declaration));
    return await run(path);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("a declared view is paired with the first stream whose schema carries all its fields", async () => {
  await withDeclaration(async (declarationPath) => {
    const hooks = vanaViewHooks({ baseUrl: "http://x", http: fetch, declarationPath });
    assert.deepEqual(await hooks.declaredViews(), [{ stream: "artists", view: "basics", fields: ["id", "name"] }]);
  });
});

test("widening publishes a new revision through the operator route and reports the product's field list", async () => {
  await withDeclaration(async (declarationPath) => {
    const sent: { auth: string | null; body: Record<string, unknown> }[] = [];
    const http = (async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      sent.push({ auth: new Headers(init.headers).get("authorization"), body });
      return Response.json({ version: body.declaration_version, digest: "abc" });
    }) as typeof fetch;
    const hooks = vanaViewHooks({ baseUrl: "http://x", http, declarationPath, operatorToken: "op" });
    assert.deepEqual(await hooks.widenView("artists", "basics", "genres"), ["id", "name", "genres"]);
    assert.equal(sent[0]?.auth, "Bearer op");
    assert.match(String(sent[0]?.body.declaration_version), /^v1-widened-[0-9a-f]{8}$/u);
    assert.deepEqual((await hooks.declaredViews())[0]?.fields, ["id", "name", "genres"]);
  });
});

test("a refused revision, a missing credential or a field outside the schema leaves the view unevolved", async () => {
  await withDeclaration(async (declarationPath) => {
    const refuse = (async () => new Response("{}", { status: 400 })) as unknown as typeof fetch;
    const refused = vanaViewHooks({ baseUrl: "http://x", http: refuse, declarationPath, operatorToken: "op" });
    assert.equal(await refused.widenView("artists", "basics", "genres"), null);
    assert.equal(await refused.widenView("artists", "basics", "absent"), null);
    const noToken = vanaViewHooks({ baseUrl: "http://x", http: fetch, declarationPath });
    assert.equal(await noToken.widenView("artists", "basics", "genres"), null);
    assert.deepEqual((await refused.declaredViews())[0]?.fields, ["id", "name"]);
  });
});
