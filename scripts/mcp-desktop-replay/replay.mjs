#!/usr/bin/env node
// Replays the Maple x Desktop MCP flow against a built Personal Server booted
// offline on a COPY of a Desktop server directory:
//   1. as an MCP client: OAuth discovery, dynamic client registration and an
//      authorization request with PKCE, which leaves a pending authorization;
//   2. as Desktop: list the owner's scopes, split them with the approval
//      screen's `partitionMcpScopes`, approve ChatGPT, GitHub and Instagram
//      scopes (desktop-approve.replay.ts, run with the Desktop checkout's code);
//   3. as the MCP client: exchange the code, connect with the MCP SDK client,
//      list tools and read each approved scope.
// Prints statuses and counts only, never record contents. Exit 0 = pass.
//
// Env: PS_CHECKOUT, PS_ROOT, PS_PORT, DESKTOP_CHECKOUT, OWNER_ADDRESS,
// VANA_MASTER_KEY_SIGNATURE, PS_CHAIN_ID, PS_GATEWAY_URL (see boot-server.mjs).
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const port = need("PS_PORT");
const desktop = need("DESKTOP_CHECKOUT");
const base = `http://localhost:${port}`;
const log = (...a) => console.log(...a);
let failedStep = null;
const fail = (step, detail) => {
  failedStep ??= step;
  log(`FAIL ${step}: ${detail}`);
};

// Boot the server and wait for its ready line.
const server = spawn(process.execPath, [path.join(here, "boot-server.mjs")], {
  stdio: ["ignore", "pipe", "pipe"],
  env: process.env,
});
log(`server pid ${server.pid}`);
let serverErr = "";
server.stderr.on("data", (chunk) => {
  serverErr = (serverErr + chunk).slice(-20000);
});
const ready = await new Promise((resolve, reject) => {
  const lines = createInterface({ input: server.stdout });
  lines.on("line", (line) => {
    try {
      const parsed = JSON.parse(line);
      if (parsed.ready) resolve(parsed);
      // Server warnings and errors, without request or record bodies.
      else if (parsed.level >= 40)
        log(
          `  server ${parsed.level >= 50 ? "error" : "warn"}: ${parsed.msg ?? ""} ${parsed.err?.type ?? ""} ${String(parsed.err?.message ?? "").slice(0, 300)}`,
        );
    } catch {
      // server log line
    }
  });
  server.on("exit", (code) =>
    reject(new Error(`server exited ${code}: ${serverErr}`)),
  );
});
const stopServer = async () => {
  if (server.exitCode !== null) return;
  server.kill("SIGTERM");
  await new Promise((resolve) => server.on("exit", resolve));
  const refused = serverErr.match(/outbound requests refused: .*/u)?.[0];
  if (refused) log(refused);
  if (failedStep) log(`server stderr tail:\n${serverErr.slice(-2500)}`);
};

try {
  // Step 1: what an MCP client like Maple does before the owner sees anything.
  const mcpUrl = new URL(`${base}/mcp`);
  const resource = await discoverOAuthProtectedResourceMetadata(mcpUrl);
  const authServer = resource.authorization_servers?.[0] ?? base;
  const metadata = await discoverAuthorizationServerMetadata(authServer);
  const redirectUrl = "http://127.0.0.1:53682/callback";
  const clientInformation = await registerClient(authServer, {
    metadata,
    clientMetadata: {
      client_name: "MCP replay (Maple flow)",
      redirect_uris: [redirectUrl],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
  });
  const { authorizationUrl, codeVerifier } = await startAuthorization(
    authServer,
    {
      metadata,
      clientInformation,
      redirectUrl,
      state: "replay-state",
      resource: new URL(resource.resource ?? mcpUrl),
    },
  );
  const authorize = await fetch(authorizationUrl, { redirect: "manual" });
  const approvalLocation = authorize.headers.get("location") ?? "";
  const authorizationId = approvalLocation
    ? new URL(approvalLocation).searchParams.get("mcp_authorization")
    : null;
  log(
    `step 1: registered ${clientInformation.client_id.slice(0, 16)}…, authorize HTTP ${authorize.status}, pending authorization ${authorizationId ? "yes" : "no"}`,
  );
  if (!authorizationId) {
    fail("1 authorize", `HTTP ${authorize.status} ${await authorize.text()}`);
    throw new Error("stop");
  }

  // Step 2: the Desktop approval screen's own client code.
  const outFile = path.join(
    mkdtempSync(path.join(os.tmpdir(), "mcp-replay-")),
    "approve.json",
  );
  const vitest = path.join(desktop, "apps/desktop/node_modules/.bin/vitest");
  const approveCode = await new Promise((resolve) => {
    const child = spawn(
      vitest,
      ["run", "--config", path.join(here, "vitest.desktop.config.mjs")],
      {
        cwd: path.join(desktop, "apps/desktop"),
        stdio: ["ignore", "ignore", "pipe"],
        env: {
          ...process.env,
          VANA_MASTER_KEY_SIGNATURE: "",
          PS_OWNER_BEARER: ready.devToken,
          MCP_AUTHORIZATION_ID: authorizationId,
          REPLAY_OUT: outFile,
        },
      },
    );
    let err = "";
    child.stderr.on("data", (c) => (err = (err + c).slice(-3000)));
    child.on("exit", (code) => {
      if (code !== 0) log(`desktop step stderr: ${err}`);
      resolve(code);
    });
  });
  let approved;
  try {
    approved = JSON.parse(readFileSync(outFile, "utf8"));
  } catch {
    fail("2 desktop approval", `no result (vitest exit ${approveCode})`);
    throw new Error("stop");
  }
  log(`step 2: Desktop listed ${approved.listed.length} scopes`);
  for (const s of approved.listed)
    log(`  ${s.scope} dataStatus=${s.dataStatus} records=${s.records}`);
  log(
    `  partitionMcpScopes: ready ${approved.readyScopes.length}, indexing ${approved.indexingScopes.length}`,
  );
  log(`  chosen: ${approved.chosen.join(", ")}`);
  if (approved.approveError) {
    fail(
      "2 approveMcpOAuthAuthorization",
      `HTTP ${approved.approveStatus}: ${approved.approveError}`,
    );
    throw new Error("stop");
  }
  const callback = new URL(approved.redirectTo);
  const code = callback.searchParams.get("code");
  log(`  approved; redirect carries code ${code ? "yes" : "no"}`);
  if (!code) {
    fail("2 approval redirect", approved.redirectTo);
    throw new Error("stop");
  }

  // Step 3: the MCP client gets its token and reads.
  const tokens = await exchangeAuthorization(authServer, {
    metadata,
    clientInformation,
    authorizationCode: code,
    codeVerifier,
    redirectUri: redirectUrl,
    resource: new URL(resource.resource ?? mcpUrl),
  });
  log(`step 3: token ${tokens.access_token ? "issued" : "missing"}`);
  const client = new Client({ name: "mcp-replay", version: "1.0.0" });
  await client.connect(
    new StreamableHTTPClientTransport(mcpUrl, {
      requestInit: {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      },
    }),
  );
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  log(`  tools/list: ${names.join(", ")}`);

  const call = async (name, args) => {
    try {
      const result = await client.callTool({ name, arguments: args });
      const text = result.content?.[0]?.text ?? "";
      let parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { text: text.slice(0, 200) };
      }
      return { isError: result.isError === true, parsed };
    } catch (error) {
      return { isError: true, parsed: { thrown: String(error.message) } };
    }
  };

  for (const name of ["schema", "query_records"]) {
    if (!names.includes(name)) {
      const r = await call(name, { scope: approved.chosen[0] });
      log(
        `  ${name}: not offered by this server; tools/call answers ${JSON.stringify(r.parsed).slice(0, 200)}`,
      );
    }
  }

  const listed = await call("list_granted_scopes", {});
  for (const s of listed.parsed?.scopes ?? [])
    log(
      `  list_granted_scopes ${s.scope} dataStatus=${s.dataStatus} collectedAt=${s.collectedAt ? "yes" : "no"}`,
    );
  log(
    `  notShared offered: ${(listed.parsed?.notShared ?? []).length}${listed.parsed?.notSharedUnavailable ? " (unavailable)" : ""}`,
  );

  // Read each approved scope to the end and count what came back.
  for (const scope of approved.chosen) {
    let cursor;
    let pages = 0;
    let blocks = 0;
    let bytes = 0;
    let records = 0;
    let error = null;
    const paths = new Set();
    do {
      const r = await call("read_scope", {
        scope,
        maxBytes: 262_144,
        ...(cursor ? { cursor } : {}),
      });
      if (r.isError) {
        error = JSON.stringify(r.parsed).slice(0, 300);
        break;
      }
      pages += 1;
      for (const block of r.parsed.blocks ?? []) {
        blocks += 1;
        bytes += block.sizeBytes ?? 0;
        // Records arrive as `$.data.records[a:b]` slices, or inside one
        // `$.data` block for a small scope.
        if (Array.isArray(block.value)) records += block.value.length;
        else if (Array.isArray(block.value?.records))
          records += block.value.records.length;
        paths.add(block.path);
      }
      cursor = r.parsed.nextCursor;
    } while (cursor && pages < 500);
    if (error) fail(`3 read_scope ${scope}`, error);
    else
      log(
        `  read_scope ${scope}: pages=${pages} blocks=${blocks} bytes=${bytes} records=${records} block paths=${[...paths].slice(0, 4).join(" ")}${cursor ? " (stopped at page cap)" : ""}`,
      );
  }
  await client.close();
} catch (error) {
  if (error.message !== "stop") fail("replay", error.stack ?? String(error));
} finally {
  await stopServer();
}
log(failedStep ? `RESULT: FAIL at step ${failedStep}` : "RESULT: PASS");
process.exit(failedStep ? 1 : 0);
