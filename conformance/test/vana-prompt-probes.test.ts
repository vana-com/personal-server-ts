// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// prompt=none probes: the same request three ways at each entry point the run reaches, nothing labelled.

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaPromptProbes } from "../src/vana-ps-prompt-probes.ts";

const config = {
  baseUrl: "http://ps.invalid",
  clientId: "client",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "https://pdpp.dev/purpose/test",
  redirectUri: "https://app.invalid/cb",
};

function server(options: { mcp: boolean }) {
  const authorizeBodies: Record<string, unknown>[] = [];
  const mcpQueries: URLSearchParams[] = [];
  let sessions = 0;
  const http = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.pathname.endsWith("/pdpp/v1/owner/token")) {
      return json(200, { access_token: "owner-token" });
    }
    if (url.pathname.endsWith("/pdpp/v1/authorize")) {
      authorizeBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      sessions += 1;
      return json(201, { session_id: `s${sessions}` });
    }
    if (url.pathname === "/mcp/oauth/register") {
      return options.mcp ? json(201, { client_id: "mcp-client" }) : json(404, {});
    }
    if (url.pathname === "/mcp/oauth/authorize") {
      mcpQueries.push(url.searchParams);
      return new Response(null, { status: 302, headers: { location: `https://account.invalid/approve?id=${mcpQueries.length}` } });
    }
    return json(404, {});
  }) as typeof fetch;
  return { http, authorizeBodies, mcpQueries };
}

test("the Personal Server's authorize is probed ordinary twice, with prompt=none, and with prompt=none and a hint", async () => {
  const { http, authorizeBodies } = server({ mcp: false });
  const probes = await vanaPromptProbes(config, http)();
  assert.equal(probes?.length, 1);
  assert.equal(probes?.[0]?.entryPoint, "Personal Server POST /pdpp/v1/authorize");
  assert.deepEqual(
    authorizeBodies.map((body) => [body.prompt, body.login_hint !== undefined]),
    [[undefined, false], [undefined, false], ["none", false], ["none", true]]
  );
  assert.equal(probes?.[0]?.promptNone.status, 201);
});

test("MCP OAuth authorize is probed when registration works, and left out when it is not configured", async () => {
  const withMcp = server({ mcp: true });
  const probes = await vanaPromptProbes(config, withMcp.http)();
  assert.equal(probes?.length, 2);
  assert.deepEqual(
    withMcp.mcpQueries.map((query) => [query.get("prompt"), query.has("login_hint")]),
    [[null, false], [null, false], ["none", false], ["none", true]]
  );
  assert.equal(probes?.[1]?.promptNone.status, 302);
  const without = await vanaPromptProbes(config, server({ mcp: false }).http)();
  assert.equal(without?.length, 1);
});

test("an entry point that cannot be probed is left out, never invented", async () => {
  const http = (async () => new Response("down", { status: 503 })) as typeof fetch;
  assert.equal(await vanaPromptProbes(config, http)(), undefined);
});
