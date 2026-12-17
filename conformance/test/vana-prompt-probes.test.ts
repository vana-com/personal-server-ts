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
  const pars: Record<string, unknown>[] = [];
  const pages: URL[] = [];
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
    if (url.pathname === "/api/pdpp/par") {
      pars.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return json(201, { request_uri: `urn:par:${pars.length}`, expires_in: 90 });
    }
    if (url.pathname === "/pdpp/authorize") {
      pages.push(url);
      return new Response(null, { status: 307, headers: { location: `/login?next=${encodeURIComponent(url.search)}` } });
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
  return { http, authorizeBodies, mcpQueries, pars, pages };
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

test("with an Account origin, its pushed request carries the prompt and its page is requested with no cookie", async () => {
  const before = process.env.PDPP_VANA_ACCOUNT_URL;
  process.env.PDPP_VANA_ACCOUNT_URL = "http://account.invalid";
  try {
    const { http, pars, pages } = server({ mcp: false });
    const probes = await vanaPromptProbes(config, http)();
    assert.deepEqual(probes?.map((probe) => probe.entryPoint), [
      "Personal Server POST /pdpp/v1/authorize",
      "Account POST /api/pdpp/par",
      "Account GET /pdpp/authorize",
    ]);
    assert.deepEqual(
      pars.slice(0, 4).map((body) => [body.prompt, body.login_hint !== undefined]),
      [[undefined, false], [undefined, false], ["none", false], ["none", true]]
    );
    assert.deepEqual(
      pages.map((page) => [page.searchParams.get("prompt"), page.searchParams.has("login_hint")]),
      [[null, false], [null, false], ["none", false], ["none", true]]
    );
    assert.equal(probes?.[2]?.promptNone.status, 307);
  } finally {
    if (before === undefined) {
      // biome-ignore lint/performance/noDelete: an unset variable must be absent, not the string "undefined"
      delete process.env.PDPP_VANA_ACCOUNT_URL;
    } else {
      process.env.PDPP_VANA_ACCOUNT_URL = before;
    }
  }
});

/** The stand-in's answers as `fetch` gives them: each carries the URL it answers. */
function withUrls(http: typeof fetch): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const response = await http(input, init);
    Object.defineProperty(response, "url", { value: String(input) });
    return response;
  }) as typeof fetch;
}

test("each probe answer names the request the suite's recorder kept, and each call takes its own answers", async () => {
  const stand = server({ mcp: true });
  const take = vanaPromptProbes(config, withUrls(stand.http));
  const probes = await take();
  const named = (probes ?? []).flatMap((probe) => [...probe.control, probe.promptNone, probe.promptNoneWithHint]);
  assert.equal(named.length, 8);
  assert.deepEqual(
    named.map((answer) => [answer.recorded?.method, new URL(answer.recorded?.url ?? "x:").pathname]),
    [
      ...Array.from({ length: 4 }, () => ["POST", "/pdpp/v1/authorize"]),
      ...Array.from({ length: 4 }, () => ["GET", "/mcp/oauth/authorize"]),
    ]
  );
  // A second case asks again: the probes are sent again, so they are recorded with that case.
  await take();
  assert.equal(stand.authorizeBodies.length, 8);
});

test("an answer with no URL names no recorded request", async () => {
  const probes = await vanaPromptProbes(config, server({ mcp: false }).http)();
  assert.equal(probes?.[0]?.promptNone.recorded, undefined);
});

test("in Account entry the server's own authorize route is not probed: the kit opens no owner session there", async () => {
  const saved = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  try {
    const { http, authorizeBodies } = server({ mcp: true });
    const probes = await vanaPromptProbes(config, http)();
    assert.deepEqual(authorizeBodies, []);
    assert.deepEqual(probes?.map((probe) => probe.entryPoint), ["Personal Server GET /mcp/oauth/authorize"]);
  } finally {
    if (saved === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = saved;
  }
});
