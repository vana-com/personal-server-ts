#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Operator receipt for one request: match the product log line inside this hook and emit only a typed, redacted
// receipt (Request-Id, diagnostic kind, interval, and the kind's typed detail). Raw log lines never leave here:
// the log holds a per-boot credential. Usage: operator-receipt.mjs <serverStateDir> <json {requestId,kind,from,to}>
import { readFile } from "node:fs/promises";
import { join } from "node:path";
const [stateDir, arg] = process.argv.slice(2);
const want = JSON.parse(arg ?? "{}");
if (!stateDir || typeof want.requestId !== "string" || !["invalid-stored-time", "internal-fault"].includes(want.kind)) process.exit(1);
const text = await readFile(join(stateDir, "server.log"), "utf8").catch(() => "");
const member = (block, name) => {
  const pretty = new RegExp(`(?:^|\\n)\\s*${name}:\\s*"((?:[^"\\\\]|\\\\.)*)"`, "u").exec(block);
  if (pretty?.[1] !== undefined) return pretty[1];
  return new RegExp(`"${name}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`, "u").exec(block)?.[1];
};
const blocks = (message) => {
  const found = []; let from = text.indexOf(message);
  while (from !== -1) {
    const next = text.indexOf(message, from + message.length);
    const start = text.lastIndexOf("\n", from) + 1;
    found.push(text.slice(start, next === -1 ? text.length : text.lastIndexOf("\n", next) + 1));
    from = next;
  }
  return found;
};
const receipt = { requestId: want.requestId, kind: want.kind, interval: { from: want.from ?? null, to: want.to ?? null }, captured: text !== "" };
if (want.kind === "invalid-stored-time") {
  receipt.reports = blocks("PDPP read excluded a record: stored consent-time value is not a valid time")
    .map((b) => ({ stream: member(b, "stream"), id: member(b, "recordKey"), field: member(b, "field") }))
    .filter((r) => r.stream && r.id && r.field);
} else {
  const entries = blocks("PDPP resource server error").filter((b) => member(b, "requestId") === want.requestId && member(b, "errorCode") === "api_error");
  receipt.storageFault = entries.some((b) => /malformed|corrupt|not a database|disk i\/o|SQLITE_/iu.test(member(b, "message") ?? ""));
}
process.stdout.write(`${JSON.stringify(receipt)}\n`);
