// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";

const hook = join(import.meta.dirname, "..", "v3", "hooks", "res", "stream-completion.mjs");
const arg = JSON.stringify({ source: "https://x.invalid/connectors/notes", instance: "inst-1", stream: "empty" });
const run = (...args: string[]) => spawnSync("node", [hook, ...args], { encoding: "utf8" });

test("read: a completion row reads complete, no row not-complete, no table is not offered", () => {
  const dir = mkdtempSync(join(tmpdir(), "sc-"));
  assert.equal(run("read", dir, arg).status, 3);
  const db = new DatabaseSync(join(dir, "index.db"));
  assert.equal(run("read", dir, arg).status, 3);
  db.exec("CREATE TABLE pdpp_stream_completion (instance TEXT, stream TEXT, method TEXT, generation INT, source_collected_at TEXT, live_count INT, PRIMARY KEY (instance, stream))");
  assert.equal(JSON.parse(run("read", dir, arg).stdout).state, "not-complete");
  db.prepare("INSERT INTO pdpp_stream_completion VALUES ('inst-1','empty','notes',1,'t',0)").run();
  db.close();
  assert.equal(JSON.parse(run("read", dir, arg).stdout).state, "complete");
});

test("complete: mints an owner token and posts the digest of the empty live set", async () => {
  let posted: any;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString() || "{}");
      res.setHeader("content-type", "application/json");
      if (req.url === "/pdpp/v1/owner/token") {
        res.end(JSON.stringify({ access_token: "tok" }));
        return;
      }
      posted = { auth: req.headers.authorization, url: req.url, body };
      res.end(JSON.stringify({ receipts: [{ stream: "empty", live_count: 0 }] }));
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const child = spawn("node", [hook, "complete", "/nonexistent", arg, base, "boot"], { stdio: ["ignore", "pipe", "inherit"] });
  let stdout = "";
  child.stdout.on("data", (c) => (stdout += c));
  const status = await new Promise((done) => child.on("close", done));
  server.close();
  assert.equal(status, 0);
  assert.deepEqual(JSON.parse(stdout), { liveCount: 0 });
  const digest = createHash("sha256").update(JSON.stringify(["https://x.invalid/connectors/notes", "inst-1", "notes", 1, "empty", []])).digest("hex");
  assert.equal(posted.auth, "Bearer tok");
  assert.match(posted.url, /^\/v1\/records\/completions\?method=notes&binding_generation=1$/u);
  assert.equal(posted.body.streams[0].snapshot_sha256, digest);
  assert.equal(posted.body.streams[0].live_count, 0);
});
