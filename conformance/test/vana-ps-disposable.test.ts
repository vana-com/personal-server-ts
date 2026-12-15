// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { restartAfterPublish } from "../src/vana-ps-disposable.ts";

function fixture(status = 200) {
  const log: string[] = [];
  const proc = {
    baseUrl: "http://127.0.0.1:4100",
    ownerBootstrapToken: "boot-1",
    async restart() {
      log.push("restart");
      proc.ownerBootstrapToken = "boot-2";
    },
  };
  const base: typeof fetch = async (input, init) => {
    const auth = new Headers(init?.headers).get("authorization") ?? "-";
    log.push(`${init?.method ?? "GET"} ${String(input)} ${auth}`);
    return new Response("{}", { status });
  };
  return { log, proc, wrapped: restartAfterPublish(base, proc) };
}

test("a 200 declaration publish on the disposable server is followed by a restart and a readiness read", async () => {
  const { log, wrapped } = fixture();
  await wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST", body: "{}" });
  assert.deepEqual(log, [
    "POST http://127.0.0.1:4100/pdpp/declarations -",
    "restart",
    "GET http://127.0.0.1:4100/.well-known/oauth-protected-resource -",
  ]);
});

test("a refused publish, another origin and other paths never restart", async () => {
  const refused = fixture(400);
  await refused.wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST" });
  const other = fixture();
  await other.wrapped("http://127.0.0.1:9999/pdpp/declarations", { method: "POST" });
  await other.wrapped("http://127.0.0.1:4100/v1/streams", { method: "POST" });
  assert.equal(refused.log.includes("restart"), false);
  assert.equal(other.log.includes("restart"), false);
});

test("after a restart the previous boot credential is replaced by the current one on the disposable origin only", async () => {
  const { log, wrapped } = fixture();
  await wrapped("http://127.0.0.1:4100/pdpp/declarations", { method: "POST" });
  log.length = 0;
  await wrapped("http://127.0.0.1:4100/x", { headers: { authorization: "Bearer boot-1" } });
  await wrapped("http://127.0.0.1:9999/x", { headers: { authorization: "Bearer boot-1" } });
  assert.deepEqual(log, ["GET http://127.0.0.1:4100/x Bearer boot-2", "GET http://127.0.0.1:9999/x Bearer boot-1"]);
});

test("AS-22a, AS-22b and 5.R798-2 run on the disposable server, which is not restarted after their publishes", async () => {
  const { DISPOSABLE_DECLARATION_CASES, DISPOSABLE_NO_RESTART_CASES, vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  const id = "AS-22a/authorization-family-closed-declaration-enums-and-languages";
  assert.ok(DISPOSABLE_DECLARATION_CASES.has(id));
  assert.ok(DISPOSABLE_NO_RESTART_CASES.has(id));
  const target = vanaDisposableTarget({
    bootPath: "unused",
    configPath: "unused",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened");
    },
  });
  assert.equal(target.matches(id), true);
});

test("an Account-fronted case gets the run's owner key, keeps its Account env and is listed at the Gateway only while it runs", async () => {
  const { mkdtemp, readFile, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  const dir = await mkdtemp(join(tmpdir(), "disp-test-"));
  const configPath = join(dir, "target.json");
  await writeFile(configPath, JSON.stringify({ streams: [] }));
  const origins = join(dir, "gateway-origins");
  await writeFile(origins, "http://127.0.0.1:1111\n");
  const seen: { launch?: unknown; env?: NodeJS.ProcessEnv; listedDuring?: string } = {};
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0]) => {
    const path = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url).pathname;
    const body = path.endsWith("/owner/token")
      ? { access_token: "o" }
      : path.endsWith("/authorize")
        ? { session_id: "s" }
        : path.endsWith("/review")
          ? { review: { data: { streams: [{ instance_ids: ["i"] }] } } }
          : { accepted: path.includes("conformance_disposable") || path.includes("saved_tracks") || path.includes("playlists") ? (path.includes("saved_tracks") || path.includes("playlists") ? 3 : 6) : 5 };
    return new Response(JSON.stringify(body), { status: 200 });
  }) as typeof fetch;
  try {
    const run = async (caseId: string) => {
      const target = vanaDisposableTarget({
        bootPath: "boot",
        configPath,
        env: {
          PDPP_VANA_ACCOUNT_URL: "http://account",
          PDPP_VANA_ACCOUNT_SESSION: "sess",
          PDPP_VANA_ACCOUNT_CHECKOUT: "/co",
          PDPP_VANA_OWNER_KEY: "0xkey",
          PDPP_VANA_GATEWAY_ORIGINS_FILE: origins,
        },
        operatorToken: "op",
        cases: new Set([caseId]),
        launch: (async (_boot: string, _host: unknown, config: unknown) => {
          seen.launch = config;
          return {
            baseUrl: "http://127.0.0.1:2222",
            ownerBootstrapToken: "b",
            clientId: "c",
            redirectUri: "r",
            sourceId: "s",
            close: async () => {},
          };
        }) as never,
        create: (_path, env) => {
          seen.env = env;
          return { setup: async () => ({ streams: [] }) } as never;
        },
      });
      const opened = await target.open(caseId);
      seen.listedDuring = await readFile(origins, "utf8");
      await opened.close();
    };
    await run("AS-57a/authorization-family-matched-private-selection-variants");
    assert.deepEqual(seen.launch, { operatorToken: "op", ownerKey: "0xkey" });
    assert.equal(seen.env?.PDPP_VANA_OWNER_KEY, "0xkey");
    assert.equal(seen.env?.PDPP_VANA_ACCOUNT_URL, "http://account");
    assert.equal(seen.listedDuring, "http://127.0.0.1:1111\nhttp://127.0.0.1:2222\n");
    assert.equal(await readFile(origins, "utf8"), "http://127.0.0.1:1111\n");

    await run("RS-7/other-case");
    assert.deepEqual(seen.launch, { operatorToken: "op" });
    assert.equal(seen.env?.PDPP_VANA_OWNER_KEY, undefined);
    assert.equal(seen.env?.PDPP_VANA_ACCOUNT_URL, undefined);
    assert.equal(seen.listedDuring, "http://127.0.0.1:1111\n");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("Account's consent routes are told which server the owner means only when one is named", async () => {
  const { ownerHeadersFor } = await import("../src/vana-w4-acc-b.ts");
  const review = new URL("http://account/api/pdpp-consent/s/review");
  const account = { origin: "http://account", sessionCookie: "c" };
  assert.deepEqual(ownerHeadersFor(review, account, "o"), {
    cookie: "vana_account_session=c",
    "x-pdpp-owner-token": "o",
  });
  assert.deepEqual(ownerHeadersFor(review, { ...account, personalServerOrigin: "http://127.0.0.1:2222" }, "o"), {
    cookie: "vana_account_session=c",
    "x-pdpp-owner-token": "o",
    "x-personal-server-origin": "http://127.0.0.1:2222",
  });
});

test("the six W-RV-A cases run on the disposable server; the other cases do not", async () => {
  const { vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  const target = vanaDisposableTarget({
    bootPath: "unused",
    configPath: "unused",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened");
    },
  });
  for (const id of [
    "8.L2014c/owner-list-follows-remaining-bindings",
    "8.L2247a/page-cursor-binds-full-first-page-context",
    "RS-21/owner-page-cursor-binds-subject-stream-fields-view-and-order",
    "RS-21/owner-sync-checkpoint-binds-subject-stream-fields-view-and-order",
    "AS-13c/authorization-family-client-read-refuses-current-view",
    "RS-23b/client-and-owner-reference-visibility-at-sync-horizons",
  ]) {
    assert.equal(target.matches(id), true, id);
  }
  assert.equal(target.matches("RS-21/client-page-cursor-binds-grant-stream-fields-and-order"), false);
});

test("AS-13a runs on the disposable server, with one source-level view per sort stream", async () => {
  const { vanaDisposableTarget, DISPOSABLE_CHRONOLOGICAL_VIEWS } = await import("../src/vana-ps-disposable.ts");
  const target = vanaDisposableTarget({
    bootPath: "unused",
    configPath: "unused",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened");
    },
  });
  assert.equal(target.matches("AS-13a/authorization-family-resolved-views-and-frozen-sort"), true);
  // Vana refuses a view naming a field its stream lacks, so each sort stream gets its own view: the floor and its cursor.
  assert.deepEqual(
    DISPOSABLE_CHRONOLOGICAL_VIEWS.map(({ stream, view }) => [stream, view.name, [...view.fields]]),
    [
      ["fixture_sort_dates", "chronological-fixture_sort_dates", ["id", "edited_day"]],
      ["fixture_sort_instants", "chronological-fixture_sort_instants", ["id", "edited_at"]],
    ]
  );
});

test("the retired-refresh disposition case runs on a throwaway server with a confidential client, an interruption, a restart and a real-time wait", async () => {
  const { CONFIDENTIAL_DISPOSITION_CASE, vanaDisposableTarget, withConfidentialTokenFamily } = await import("../src/vana-ps-disposable.ts");
  const armed: string[] = [];
  const proc = {
    redirectUri: "http://127.0.0.1:4100/callback",
    stateDir: "/nonexistent",
    onClose: () => undefined,
    crash: async () => undefined,
    restart: async () => undefined,
    proxy: {
      afterNextAnswer: () => {
        armed.push("armed");
        return { disarm: () => undefined };
      },
    },
  } as unknown as Parameters<typeof withConfidentialTokenFamily>[1];
  const tokens = { kind: "tokens", client: { id: "public", redirectUri: "x", authentication: "public" }, controls: { endGrant: async () => undefined } };
  const adapter = { families: { tokens, authorization: {} } } as unknown as Parameters<typeof withConfidentialTokenFamily>[0];
  const wrapped = withConfidentialTokenFamily(adapter, proc, "s3cret");
  const family = wrapped.families?.tokens as unknown as typeof tokens & {
    controls: { crashAfterNextRevocation: () => Promise<void>; advanceTo: (at: number) => Promise<void>; restart: () => Promise<void> };
  };
  assert.equal(family.client.authentication, "confidential");
  assert.equal(family.client.id, "confidential_probe");
  assert.equal(
    (family.client as unknown as { headers: { authorization: string } }).headers.authorization,
    `Basic ${Buffer.from("confidential_probe:s3cret").toString("base64")}`
  );
  await family.controls.crashAfterNextRevocation();
  assert.deepEqual(armed, ["armed"]);
  await family.controls.advanceTo(Date.now() - 1);
  await assert.rejects(() => family.controls.advanceTo(Date.now() + 10 * 60_000));
  await assert.rejects(() => family.controls.restart(), /did not happen/);
  assert.equal(typeof family.controls.endGrant, "function");
  const target = vanaDisposableTarget({ bootPath: "x", configPath: "y", env: {}, operatorToken: "t", create: () => ({}) as never });
  assert.equal(target.matches(CONFIDENTIAL_DISPOSITION_CASE), true);
});

test("the lifecycle answer case runs with the confidential client, the only kind that may ask about two grants at once", async () => {
  const { CONFIDENTIAL_CLIENT_CASES, CONFIDENTIAL_LIFECYCLE_ANSWER_CASE, vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  assert.equal(CONFIDENTIAL_CLIENT_CASES.has(CONFIDENTIAL_LIFECYCLE_ANSWER_CASE), true);
  const target = vanaDisposableTarget({ bootPath: "x", configPath: "y", env: {}, operatorToken: "t", create: () => ({}) as never });
  assert.equal(target.matches(CONFIDENTIAL_LIFECYCLE_ANSWER_CASE), true);
});

test("the revoked-credential retry case runs with the confidential client the product's metadata declares", async () => {
  const { CONFIDENTIAL_CLIENT_CASES, CONFIDENTIAL_REVOCATION_RETRY_CASE, vanaDisposableTarget } = await import("../src/vana-ps-disposable.ts");
  assert.equal(CONFIDENTIAL_CLIENT_CASES.has(CONFIDENTIAL_REVOCATION_RETRY_CASE), true);
  const target = vanaDisposableTarget({ bootPath: "x", configPath: "y", env: {}, operatorToken: "t", create: () => ({}) as never });
  assert.equal(target.matches(CONFIDENTIAL_REVOCATION_RETRY_CASE), true);
});

test("the trust-signal case runs on a throwaway server behind Account only when the run has a document tunnel", async () => {
  const { vanaDisposableTarget, DISPOSABLE_HOSTED_ACCOUNT_CASES } = await import("../src/vana-ps-disposable.ts");
  const caseId = "6.R1032-1/authorization-family-trust-signal-and-logo-rendering";
  const target = (env: NodeJS.ProcessEnv) =>
    vanaDisposableTarget({ bootPath: "boot", configPath: "config", env, operatorToken: "op", create: (() => undefined) as never });
  assert.equal(target({}).matches(caseId), false);
  assert.equal(target({ PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "/bin/cloudflared" }).matches(caseId), true);
  assert.equal(DISPOSABLE_HOSTED_ACCOUNT_CASES.has(caseId), true);
  // The hosted-identity case that needs no page stays off Account.
  assert.equal(DISPOSABLE_HOSTED_ACCOUNT_CASES.has("AS-50a/authorization-family-hosted-identity-and-policy"), false);
});

test("the Gateway fake lists the server under test and the extra origins, or only the origin marked `only`", async () => {
  const { spawn } = await import("node:child_process");
  const { mkdtemp, writeFile } = await import("node:fs/promises");
  const { createServer } = await import("node:net");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = await mkdtemp(join(tmpdir(), "gw-fake-"));
  const origins = join(dir, "origins");
  const port = await new Promise<number>((resolve) => {
    const probe = createServer().listen(0, "127.0.0.1", () => {
      const { port: free } = probe.address() as { port: number };
      probe.close(() => resolve(free));
    });
  });
  const child = spawn(process.execPath, [new URL("../scripts/vana-gateway-fake.mjs", import.meta.url).pathname, String(port), "http://main", origins], {
    stdio: "ignore",
  });
  try {
    const listed = async () => {
      for (let attempt = 0; ; attempt += 1) {
        try {
          const body = (await (await fetch(`http://127.0.0.1:${port}/v1/servers?owner=0x1`)).json()) as { active: { serverUrl: string }[] };
          return body.active.map((entry) => entry.serverUrl);
        } catch (error) {
          if (attempt > 50) throw error;
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
      }
    };
    assert.deepEqual(await listed(), ["http://main"]);
    await writeFile(origins, "http://extra\n");
    assert.deepEqual(await listed(), ["http://main", "http://extra"]);
    await writeFile(origins, "http://extra\nonly http://throwaway\n");
    assert.deepEqual(await listed(), ["http://throwaway"]);
  } finally {
    child.kill();
  }
});
