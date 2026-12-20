// Time and memory of always-on reads of one synthetic source; see README.md.
import { fork, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    mb: { type: "string", default: "5" },
    "max-source-mb": { type: "string" },
    "wait-ms": { type: "string" },
    // The line a remote printed that runs elsewhere, with a reachable `url`.
    remote: { type: "string" },
  },
});
const file = (path) => fileURLToPath(new URL(path, import.meta.url));

let remoteProcess;
async function startRemote() {
  if (values.remote) return JSON.parse(values.remote);
  remoteProcess = spawn(
    process.execPath,
    [
      "--import",
      "tsx",
      file(
        "../../packages/server/src/localdb/bench/hosted-reads-remote.workload.ts",
      ),
      "--mb",
      values.mb,
    ],
    {
      cwd: file("../.."),
      stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, NODE_OPTIONS: "" },
    },
  );
  const lines = createInterface({ input: remoteProcess.stdout });
  const line = await Promise.race([
    once(lines, "line").then(([text]) => text),
    once(remoteProcess, "exit").then(() => {
      throw new Error("the remote did not start");
    }),
  ]);
  return JSON.parse(line);
}

const round = (value) => Math.round(value * 10) / 10;

async function withServer(remote, work) {
  const root = mkdtempSync(join(tmpdir(), "hosted-reads-bench-"));
  const child = fork(file("server.mjs"), [], {
    stdio: ["ignore", "ignore", "inherit", "ipc"],
    env: {
      ...process.env,
      BENCH_REMOTE_URL: remote.url,
      BENCH_SCOPE: remote.scope,
      BENCH_ROOT: root,
      ...(values["max-source-mb"] && {
        BENCH_MAX_SOURCE_BYTES: String(
          Math.round(Number(values["max-source-mb"]) * 1_048_576),
        ),
      }),
      ...(values["wait-ms"] && { BENCH_WAIT_MS: values["wait-ms"] }),
    },
  });
  const exited = once(child, "exit");
  const clean = () => rmSync(root, { recursive: true, force: true });
  // A server that ran out of memory is a result, not a broken benchmark.
  const ended = exited.then(([code, signal]) => ({
    failed: "the server ended",
    code,
    signal,
  }));
  const ready = await Promise.race([
    once(child, "message").then(([message]) => message),
    ended,
  ]);
  if (ready.failed) {
    clean();
    return ready;
  }
  const base = `http://127.0.0.1:${ready.port}/bench`;
  let id = 0;
  const rpc = async (method, params) => {
    const response = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`${method}: ${response.status} ${text}`);
    return JSON.parse(/^data: (.*)$/m.exec(text)?.[1] ?? text).result;
  };
  /** One tool call, asked again while the source still loads. */
  const call = async (name, args = {}) => {
    const started = performance.now();
    let firstAnswerMs;
    for (let calls = 1; ; calls++) {
      const result = await rpc("tools/call", { name, arguments: args });
      const ms = performance.now() - started;
      firstAnswerMs ??= ms;
      const text = result.content[0].text;
      if (text.includes("still loading")) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        continue;
      }
      const body = JSON.parse(text);
      const refusal = body.message ?? body.errors?.[0]?.message;
      return {
        ms: round(ms),
        ...(calls > 1 && { calls, firstAnswerMs: round(firstAnswerMs) }),
        answerBytes: text.length,
        ...(body.results && { results: body.results.length }),
        ...(body.truncated !== undefined && { truncated: body.truncated }),
        ...((result.isError || refusal) && { refused: refusal ?? text }),
      };
    }
  };
  const memory = async () => (await fetch(`${base}/memory`)).json();
  try {
    const result = await work({ rpc, call, memory });
    return { bootMs: round(ready.bootMs), ...result, memory: await memory() };
  } catch (error) {
    const still = new Promise((resolve) => setTimeout(resolve, 2_000, null));
    const end = await Promise.race([ended, still]);
    if (!end) throw error;
    return end;
  } finally {
    if (child.connected) child.send("stop", () => undefined);
    await exited;
    clean();
  }
}

async function open({ rpc }) {
  await rpc("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "bench", version: "1" },
  });
  await rpc("tools/list", {});
}

try {
  const remote = await startRemote();
  const read = { scope: remote.scope };
  const coldList = await withServer(remote, async (server) => {
    await open(server);
    const idle = await server.memory();
    const cold = await server.call("list_granted_scopes");
    const loaded = await server.memory();
    return {
      idleRssBytes: idle.rssBytes,
      coldList: cold,
      loadedRssBytes: loaded.rssBytes,
      warmRead: await server.call("read_scope", read),
      search: await server.call("search_personal_context", {
        query: remote.needle,
      }),
      threeConcurrentReads: await Promise.all(
        [0, 1, 2].map(() => server.call("read_scope", read)),
      ),
    };
  });
  const coldRead = await withServer(remote, async (server) => {
    await open(server);
    return { coldRead: await server.call("read_scope", read) };
  });
  console.log(
    JSON.stringify(
      {
        node: process.version,
        platform: `${process.platform}-${process.arch}`,
        source: {
          records: remote.records,
          encryptedBytes: remote.encryptedBytes,
          objects: remote.objects,
        },
        // Two servers, each started fresh.
        list: coldList,
        read: coldRead,
      },
      null,
      2,
    ),
  );
} finally {
  remoteProcess?.kill();
}
