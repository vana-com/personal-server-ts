// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The ledger notes a kit-made session opening with the number of cases the suite had finished, and changes no request.

import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, it } from "node:test";
import { recordKitOpenedSessions } from "../src/vana-kit-session-ledger.ts";

const saved = { fetch: globalThis.fetch, times: process.env.PDPP_CASE_TIMES_FILE };
after(() => {
  globalThis.fetch = saved.fetch;
  if (saved.times === undefined) delete process.env.PDPP_CASE_TIMES_FILE;
  else process.env.PDPP_CASE_TIMES_FILE = saved.times;
});

it("notes each POST /pdpp/v1/authorize with the finished-case count and passes the call on", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ledger-"));
  const ledger = join(dir, "ledger.jsonl");
  const times = join(dir, "times.tsv");
  writeFileSync(times, "legacy:A/one\t10\nfamily:B/two\t20\n");
  process.env.PDPP_CASE_TIMES_FILE = times;
  const sent: string[] = [];
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${String(input)}`);
    return Promise.resolve(new Response("{}", { status: 201 }));
  }) as typeof fetch;
  recordKitOpenedSessions(ledger);
  await fetch("http://ps.test/pdpp/v1/authorize", { method: "POST" });
  appendFileSync(times, "legacy:C/three\t5\n");
  await fetch("http://ps.test/pdpp/v1/authorize", { method: "POST" });
  await fetch("http://ps.test/pdpp/v1/authorize/s1/review");
  const all = readFileSync(ledger, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { installed?: boolean; blocked: boolean; finishedCases: number });
  assert.deepEqual(all[0] && { installed: all[0].installed, blocked: all[0].blocked }, { installed: true, blocked: false }, "header line first");
  const lines = all.filter((line) => !line.installed);
  assert.deepEqual(lines.map((line) => line.finishedCases), [2, 3]);
  assert.equal(sent.length, 3, "every call went through");
});

it("with block set, stops the kit's own POST /pdpp/v1/authorize as 'not run', names the file, and sends nothing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ledger-block-"));
  const ledger = join(dir, "ledger.jsonl");
  const sent: string[] = [];
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${String(input)}`);
    return Promise.resolve(new Response("{}", { status: 201 }));
  }) as typeof fetch;
  recordKitOpenedSessions(ledger, { block: true });
  await assert.rejects(
    () => fetch("http://ps.test/pdpp/v1/authorize", { method: "POST" }),
    (error: unknown) => {
      const stopped = error as { name?: string; outcome?: { outcome?: string; reason?: { text?: string } } };
      return stopped.name === "CaseStop" && stopped.outcome?.outcome === "not-run" && /Account/u.test(stopped.outcome.reason?.text ?? "");
    }
  );
  await fetch("http://ps.test/pdpp/v1/authorize/s1/review");
  assert.deepEqual(sent, ["GET http://ps.test/pdpp/v1/authorize/s1/review"], "the POST was not sent; the review read was");
  const [header, line] = readFileSync(ledger, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { installed?: boolean; blocked: boolean });
  assert.equal(header?.installed, true);
  assert.equal(header?.blocked, true);
  assert.equal(line?.blocked, true);
});

it("installing with no attempt leaves exactly the header line", () => {
  const dir = mkdtempSync(join(tmpdir(), "ledger-clean-"));
  const ledger = join(dir, "ledger.jsonl");
  globalThis.fetch = (() => Promise.resolve(new Response("{}"))) as typeof fetch;
  recordKitOpenedSessions(ledger, { block: true });
  recordKitOpenedSessions(ledger, { block: true });
  const lines = readFileSync(ledger, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { installed?: boolean; blocked: boolean });
  assert.equal(lines.length, 1, "installed twice, one header");
  assert.equal(lines[0]?.installed, true);
  assert.equal(lines[0]?.blocked, true);
});
