import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { get } from "node:https";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Agent, buildConnector } from "undici";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it, vi } from "vitest";
import { createFrontKeeper } from "../person/keeper-client.js";
import { encodeParts } from "../testing/encoding.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { createTestAuthority } from "./certificates.test-utils.js";
import { createFakeClock, deferred } from "./clock.test-utils.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { origin, settings, signIn } from "./oauth.test-utils.js";
import { answerJson, personThat } from "./person.test-utils.js";
import { createReport } from "./report.js";
import { startFrontDoor } from "./https.js";

it("runs OAuth and two MCP clients over verified TLS without crossing answers or logging markers", async () => {
  const ca = createTestAuthority();
  const gateway = createFakeGateway();
  const keys = createFakeKeyDeriver();
  const owners = [
    privateKeyToAccount(`0x${"11".repeat(32)}`),
    privateKeyToAccount(`0x${"22".repeat(32)}`),
  ];
  const logs: string[] = [];
  let chain = "";
  let count = 0;
  const both = deferred<void>();
  const host = createFakeHost({
    person: personThat(async (call) => {
      if (++count === 2) both.resolve();
      await both.promise;
      const { id, params } = call.body.message as {
        id: number;
        params: { arguments: { query: string } };
      };
      answerJson(call, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: `answer-marker ${call.secret.owner} ${params.arguments.query}`,
            },
          ],
        },
      });
    }),
  });
  host.publishCsr = async ({ csr }) => {
    chain = ca.issue(csr, [new URL(origin).hostname]) + ca.intermediate;
  };
  host.tlsChain = async () => chain;
  const keeper = createFakeFrontKeeper({ host, keys });
  for (const owner of owners) await gateway.enrol(keys, owner);
  const server = await startFrontDoor(
    settings,
    {
      host,
      keeper,
      requestFetch: gateway.fetch,
      report: createReport((line) => logs.push(line)),
    },
    {
      port: 0,
      bind: "127.0.0.1",
      roots: [ca.root],
    },
  );
  const connect = buildConnector({ ca: ca.root });
  const agent = new Agent({
    connect: (opts, cb) =>
      connect(
        {
          ...opts,
          hostname: "127.0.0.1",
          port: String(server.port),
          servername: new URL(origin).hostname,
        },
        cb,
      ),
  });
  const local: typeof fetch = (input, init) =>
    fetch(input, { ...init, dispatcher: agent } as RequestInit);
  const clients: Client[] = [];
  try {
    // An empty DELETE has no Content-Length on the wire.
    const missingAuth = await local(origin + "/v1/mcp/connections/unknown", {
      method: "DELETE",
    });
    expect(missingAuth.status).toBe(401);
    const sessions = await Promise.all(
      owners.map((owner) => signIn(local, gateway, owner)),
    );
    await Promise.all(
      sessions.map(async (session, i) => {
        const client = new Client({ name: "client-marker", version: "1" });
        clients.push(client);
        await client.connect(
          new StreamableHTTPClientTransport(new URL(origin + "/mcp"), {
            authProvider: session.provider,
            fetch: local,
          }),
        );
        const names = (await client.listTools()).tools.map((t) => t.name);
        expect(names).not.toContain("remember");
        expect(names).not.toContain("forget");
        expect(names.length).toBeGreaterThan(0);
        const result = await client.callTool({
          name: "search",
          arguments: { query: "search-marker-" + i },
        });
        expect(result.content).toEqual([
          {
            type: "text",
            text: `answer-marker ${owners[i]!.address} search-marker-${i}`,
          },
        ]);
      }),
    );
    await local(origin + "/mcp?query-marker", {
      method: "POST",
      headers: { authorization: "Bearer token-marker" },
    });
    const output = logs.join("") + JSON.stringify(host.reported);
    expect(output).toContain("mcp-answer");
    for (const marker of [
      "-marker",
      "github.profile",
      ...owners.map((o) => o.address),
      ...sessions.flatMap((s) => [s.connectionId, s.token]),
    ])
      expect(output.toLowerCase()).not.toContain(marker.toLowerCase());
  } finally {
    await Promise.all(clients.map((c) => c.close()));
    await agent.destroy();
    await server.drain(0);
    ca.close();
  }
});

it("waits for the keeper before requesting a key and never serves a refused seed", async () => {
  const clock = createFakeClock();
  const host = createFakeHost();
  const keeper = createFakeFrontKeeper({ host });
  const status = await keeper.status();
  const events: string[] = [];
  host.publishCsr = async () => {
    events.push("csr");
  };
  let tries = 0;
  keeper.status = async () => ({
    ...status,
    seed: ++tries === 1 ? "waiting" : "refused",
  });
  const starting = startFrontDoor(settings, {
    host,
    keeper,
    clock,
    report: createReport((line) => events.push(JSON.parse(line).event)),
  });
  const refused = expect(starting).rejects.toThrow("Keeper unavailable");
  await clock.advance(999);
  expect(events).toEqual(["seed-waiting"]);
  await clock.advance(1);
  await refused;
  expect(events).toEqual(["seed-waiting", "seed-refused"]);
});

it("rejects a keeper clock refusal before deriving TLS keys", async () => {
  const host = createFakeHost();
  const keeper = createFakeFrontKeeper({ host });
  const status = await keeper.status();
  keeper.status = async () => ({
    ...status,
    seed: "ready",
    clockDriftMs: 0,
    refusal: "clock",
  });
  keeper.deriveKey = async () => {
    throw new Error("derived before checking clock");
  };
  await expect(startFrontDoor(settings, { host, keeper })).rejects.toThrow(
    "Keeper unavailable",
  );
});

it("publishes a proof of the exact PEM before fetching a chain and refreshes it until drain", async () => {
  const clock = createFakeClock();
  const host = createFakeHost();
  const keeper = createFakeFrontKeeper({ host });
  const publications: string[] = [];
  host.publishCsr = async ({ csr, attestationDocument }) => {
    const hash = createHash("sha256").update(csr).digest();
    expect(attestationDocument).toBe(
      Buffer.from(encodeParts("vana-fd/tls-csr/v1", hash)).toString("hex"),
    );
    publications.push(csr);
    if (publications.length === 1) throw new Error("lost reply");
  };
  let firstFetch = -1;
  host.tlsChain = async () => {
    if (firstFetch < 0) firstFetch = publications.length;
    return "";
  };
  const starting = startFrontDoor(settings, {
    host,
    keeper,
    clock,
    report: createReport(() => {}),
  });
  const stopped = expect(starting).rejects.toThrow();
  await clock.advance(0);
  expect(firstFetch).toBe(1);
  expect(publications[0]).toContain("BEGIN CERTIFICATE REQUEST");
  await clock.advance(30_000 + 300_000);
  expect(publications).toEqual(Array(3).fill(publications[0]));
  host.drain(1000);
  await clock.advance(1000);
  await stopped;
  await clock.advance(300_000);
  expect(publications).toHaveLength(3);
});

it("keeps HTTPS and an assigned session alive when a CSR refresh stalls", async () => {
  const root = await mkdtemp(join(tmpdir(), "keeper-"));
  const path = join(root, "api");
  const clock = createFakeClock();
  const ca = createTestAuthority();
  const host = createFakeHost();
  const fake = createFakeFrontKeeper({ host });
  const status = await fake.status();
  let requests = 0;
  let late: number;
  const api = createServer((socket) => {
    const send = (data: unknown) => socket.write(JSON.stringify(data) + "\n");
    createInterface({ input: socket }).on("line", (line) => {
      const { id, op } = JSON.parse(line);
      if (op === "status") send({ id, ok: status });
      if (op === "assign") send({ id, ok: { sessionId: "active" } });
      if (op === "attestCsr") {
        if (++requests === 2) {
          late = id;
          return;
        }
        if (requests === 3) send({ id: late, ok: "late" });
        send({ id, ok: String(requests) });
      }
      if (op === "release") {
        send({ id, ok: null });
        send({ event: "session-end", sessionId: "active", reason: "released" });
      }
    });
  });
  api.listen(path);
  await once(api, "listening");
  const keeper = createFrontKeeper(path);
  const published: string[] = [];
  const events: string[] = [];
  let chain = "";
  host.publishCsr = async ({ csr, attestationDocument }) => {
    published.push(attestationDocument);
    chain ||= ca.issue(csr, [new URL(origin).hostname]) + ca.intermediate;
  };
  host.tlsChain = async () => chain;
  let server: Awaited<ReturnType<typeof startFrontDoor>> | undefined;
  try {
    server = await startFrontDoor(
      { ...settings, spare: 0 },
      {
        host,
        clock,
        keeper: { ...keeper, deriveKey: fake.deriveKey },
        report: createReport((line) => events.push(JSON.parse(line).event)),
      },
      { bind: "127.0.0.1", port: 0, roots: [ca.root] },
    );
    await clock.advance(299_999);
    const session = await keeper.assign(
      {} as Parameters<typeof keeper.assign>[0],
    );
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await clock.advance(1);
    expect(requests).toBe(2);
    await vi.advanceTimersByTimeAsync(5000);
    vi.useRealTimers();
    expect(events).toContain("csr-unavailable");
    await clock.advance(30_000);
    expect(events).not.toContain("fatal");
    expect(published).toEqual(["1", "3"]);
    const response = get({
      host: "127.0.0.1",
      port: server.port,
      path: "/healthz",
      servername: new URL(origin).hostname,
      ca: ca.root,
      agent: false,
    });
    const [res] = await once(response, "response");
    res.resume();
    expect(res.statusCode).toBe(200);
    await keeper.release(session.sessionId);
    expect(await session.closed).toEqual({ reason: "released" });
  } finally {
    vi.useRealTimers();
    await server?.drain(0);
    keeper.close();
    api.close();
    await rm(root, { recursive: true, force: true });
    ca.close();
  }
});

it("closes unfinished TLS handshakes at the drain deadline", async () => {
  const clock = createFakeClock();
  const ca = createTestAuthority();
  const host = createFakeHost();
  let chain = "";
  host.publishCsr = async ({ csr }) => {
    chain = ca.issue(csr, [new URL(origin).hostname]) + ca.intermediate;
  };
  host.tlsChain = async () => chain;
  const server = await startFrontDoor(
    settings,
    {
      host,
      clock,
      keeper: createFakeFrontKeeper({ host }),
      report: createReport(() => {}),
    },
    {
      port: 0,
      bind: "127.0.0.1",
      roots: [ca.root],
    },
  );
  const tcp = connect(server.port, "127.0.0.1");
  try {
    await once(tcp, "connect");
    await clock.advance(0);
    let done = false;
    void server.drain(50).then(() => (done = true));
    await clock.advance(49);
    expect(done).toBe(false);
    await clock.advance(1);
    expect(done).toBe(true);
    expect(tcp.destroyed).toBe(true);
  } finally {
    tcp.destroy();
    await server.drained;
    ca.close();
  }
});

it.each(["seed", "chain"])(
  "repeats a lost acknowledgement and exits cleanly while waiting for the %s",
  (stage) => {
    const child = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `
      import { createFakeFrontKeeper, createFakeHost } from "./src/testing/fake-host.ts";
      import { runFrontDoor } from "./src/front/https.ts";
      import { readFileSync } from "node:fs";
      const { gateway, ...settings } = JSON.parse(readFileSync("image/test/settings.json"));
      const host = createFakeHost();
      const keeper = createFakeFrontKeeper({ host });
      const status = await keeper.status();
      const drain = () => host.drain(3000);
      const drained = host.drained;
      let lost = false;
      host.drained = () => {
        if (lost) return drained();
        lost = true;
        return Promise.reject(new Error("lost"));
      };
      if (process.argv[1] === "seed") keeper.status = async () => {
        drain();
        return { ...status, seed: "waiting" };
      };
      else host.tlsChain = async () => {
        drain();
        return new Promise(() => {});
      };
      process.on("exit", () => {
        if (host.drainAcknowledgements.length !== 1) process.exitCode = 2;
      });
      setTimeout(() => process.exit(3), 1500);
      await runFrontDoor({ ...settings, gatewayUrl: gateway.url, gatewayConfig: gateway }, { host, keeper });
    `,
        stage,
      ],
      {
        cwd: new URL("../../", import.meta.url),
        encoding: "utf8",
        timeout: 8000,
      },
    );
    expect(child.status, child.stdout + child.stderr).toBe(0);
    expect(child.stdout).toContain('"event":"drained"');
    expect(child.stdout).not.toContain('"event":"fatal"');
  },
  10000,
);
