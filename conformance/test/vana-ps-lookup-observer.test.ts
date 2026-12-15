// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { waitLimitMs } from "../src/vana-ps-local-lifetime.ts";
import { recordReplies } from "../src/vana-ps-lookup-observer.ts";

const context = (traceOn: boolean) => {
  const http: typeof fetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === "/pdpp/operator/lookup-trace") return Response.json({}, { status: traceOn ? 200 : 404 });
    const refusing = [...url.searchParams.keys()].some((k) => /^(expand|filter|fields)/u.test(k) && url.searchParams.get(k) !== "id");
    return refusing
      ? Response.json({ error: { code: "invalid_request" } }, { status: 400, headers: traceOn ? { "x-pdpp-request-id": "r" } : {} })
      : Response.json({ data: [{ id: "1", title: "t" }], next: null }, { headers: traceOn ? { "x-pdpp-request-id": "r" } : {} });
  };
  return {
    base: "http://x", http, operatorToken: "op", ownerToken: "ow", clientToken: "cl", stream: "s", recordId: "a",
    sharedRecordId: "b", clientInstance: "i", ownerInstance: "j", buildCommit: "c", fixtureAlias: "f",
    deniedField: "nope", grantedField: "id",
  };
};

test("replies recorded with the trace on and off are the same, and the file says which it was", async () => {
  const dir = mkdtempSync(join(homedir(), ".tmp", "lookup-observer-"));
  try {
    const on = join(dir, "on.json");
    const off = join(dir, "off.json");
    await recordReplies(context(true), on);
    await recordReplies(context(false), off);
    assert.equal(JSON.parse(readFileSync(on, "utf8")).trace, "on");
    assert.equal(JSON.parse(readFileSync(off, "utf8")).trace, "off");
    const script = new URL("../scripts/compare-lookup-replies.mjs", import.meta.url).pathname;
    assert.match(execFileSync("node", [script, on, off], { encoding: "utf8" }), /SAME: \d+ replies equal/u);
    // An answer that changes with the trace is reported and exits non-zero.
    const changed = JSON.parse(readFileSync(off, "utf8"));
    changed.replies[0].status = 200;
    writeFileSync(off, JSON.stringify(changed));
    assert.throws(() => execFileSync("node", [script, on, off], { encoding: "utf8", stdio: "pipe" }), (error: { status?: number; stdout?: string }) => error.status === 1 && /NOT THE SAME/u.test(String(error.stdout)));
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("the wait limit is two minutes by default and covers the product's one-hour token only when asked", () => {
  assert.equal(waitLimitMs({}), 125_000);
  assert.equal(waitLimitMs({ PDPP_VANA_DEFAULT_TOKEN_LIFETIME: "1" }), 3_900_000);
});
