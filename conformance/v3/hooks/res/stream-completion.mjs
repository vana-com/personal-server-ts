#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Collection-completeness of one stream (suite adapter contract section 4.12, faults stream-completeness and
// stream-complete). The Personal Server has no route that reads a stream's completion receipt back, so the first verb reads
// it from outside the product: the server's record database, opened read-only, one SELECT on pdpp_stream_completion. A row
// for (instance, stream) reads "complete", none reads "not-complete", a store without the table exits 3 (not offered).
// The second verb records an empty stream complete through the product's own route (POST /v1/records/completions) with
// the owner token minted from the boot credential.
//
//   node stream-completion.mjs read     <stateDir> <json {"source","instance","stream"}>
//   node stream-completion.mjs complete <stateDir> <json> <baseUrl> <bootToken>

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const [verb, stateDir, raw, baseUrl, bootToken] = process.argv.slice(2);
const NOT_OFFERED = 3;
const given = JSON.parse(raw ?? "{}");
for (const key of ["source", "instance", "stream"]) {
  if (typeof given[key] !== "string" || given[key] === "") {
    console.error(`stream-completion: the argument needs "${key}"`);
    process.exit(2);
  }
}
const { source, instance, stream } = given;
const connectorOf = (id) => id.split("/").filter(Boolean).pop() ?? id;

if (verb === "read") {
  const file = join(stateDir, "index.db");
  if (!existsSync(file)) process.exit(NOT_OFFERED);
  const store = new DatabaseSync(file, { readOnly: true });
  try {
    const hasTable = store.prepare("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'pdpp_stream_completion'").get();
    if (!hasTable) process.exit(NOT_OFFERED);
    const row = store.prepare("SELECT method, generation, source_collected_at, live_count FROM pdpp_stream_completion WHERE instance = ? AND stream = ?").get(instance, stream);
    process.stdout.write(`${JSON.stringify({ state: row ? "complete" : "not-complete", read: row ? JSON.stringify(row) : "no row" })}\n`);
  } finally {
    store.close();
  }
} else if (verb === "complete") {
  const minted = await fetch(`${baseUrl}/pdpp/v1/owner/token`, {
    method: "POST",
    headers: { authorization: `Bearer ${bootToken}`, "content-type": "application/json" },
    body: JSON.stringify({ source_id: source }),
  });
  const token = minted.status === 200 ? (await minted.json()).access_token : undefined;
  if (typeof token !== "string") {
    console.error(`stream-completion: the owner token was refused (${minted.status})`);
    process.exit(1);
  }
  const method = connectorOf(source);
  const snapshot = createHash("sha256").update(JSON.stringify([source, instance, method, 1, stream, []])).digest("hex");
  const response = await fetch(`${baseUrl}/v1/records/completions?${new URLSearchParams({ method, binding_generation: "1" })}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({
      source_id: source,
      instance,
      source_collected_at: new Date().toISOString(),
      collection_time_basis: "host_run_finished",
      streams: [{ stream, coverage: "full_stream", live_count: 0, snapshot_sha256: snapshot }],
    }),
  });
  const body = response.status === 200 ? await response.json().catch(() => undefined) : undefined;
  const receipt = (Array.isArray(body?.receipts) ? body.receipts : []).find((entry) => entry?.stream === stream);
  if (typeof receipt?.live_count !== "number") {
    console.error(`stream-completion: the completion was refused (${response.status})`);
    process.exit(1);
  }
  process.stdout.write(`${JSON.stringify({ liveCount: receipt.live_count })}\n`);
} else {
  console.error("stream-completion: read | complete");
  process.exit(2);
}
