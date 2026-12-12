import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { closeLoopback, listenLoopback } from "@pdpp/conformance-suite";

const SCRIPT = fileURLToPath(new URL("../scripts/vana-target.sh", import.meta.url));

test("an ingest that accepts fewer records names the unchanged count, each rejection and the server log tail", async () => {
  const reason = "the source of instance 'spotify:0x1' does not declare stream 'top_artists'";
  const server = createServer((_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ accepted: 0, unchanged: 1, rejected: [{ index: 1, reason }] }));
  });
  await listenLoopback(server);
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const state = mkdtempSync(path.join(tmpdir(), "vti-ingest-"));
  const log = path.join(state, "server.log");
  writeFileSync(log, "server line before the ingest\n");
  try {
    const { status, stderr } = await new Promise<{ status: number | null; stderr: string }>((resolve) => {
      const child = spawn(
        "bash",
        ["-c", `source "${SCRIPT}"\nBASE_URL=http://127.0.0.1:${address.port}\nLOG_FILE="${log}"\nINGEST_METHOD=m\ningest_stream t spotify:0x1 top_artists 2 artists`],
        { stdio: ["ignore", "ignore", "pipe"] }
      );
      let err = "";
      child.stderr.on("data", (chunk) => {
        err += chunk;
      });
      child.on("close", (code) => resolve({ status: code, stderr: err }));
    });
    assert.notEqual(status, 0);
    assert.match(stderr, /ingest into top_artists accepted 0 of 2 records/);
    assert.match(stderr, /"unchanged": 1/);
    assert.ok(stderr.includes(reason), stderr);
    assert.match(stderr, /server line before the ingest/);
  } finally {
    await closeLoopback(server);
    rmSync(state, { recursive: true, force: true });
  }
});
