// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { traceRefusal } from "../src/vana-ps-resources.ts";

const refusal = (headers: Record<string, string> = {}) => new Response("RAW-BODY-SECRET", { status: 403, headers });

function capture(trace: string | undefined, response: Response, payload: unknown) {
  const previous = process.env.VANA_TRACE;
  const write = process.stderr.write.bind(process.stderr);
  const lines: string[] = [];
  if (trace === undefined) {
    delete process.env.VANA_TRACE;
  } else {
    process.env.VANA_TRACE = trace;
  }
  process.stderr.write = ((chunk: string) => {
    lines.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  try {
    traceRefusal(response, payload);
  } finally {
    process.stderr.write = write;
    if (previous === undefined) {
      delete process.env.VANA_TRACE;
    } else {
      process.env.VANA_TRACE = previous;
    }
  }
  return lines.join("");
}

test("the trace is off unless VANA_TRACE is exactly 1", () => {
  for (const value of [undefined, "", "0", "true", "yes", "1 "]) {
    assert.equal(capture(value, refusal(), { error: { code: "x" } }), "");
  }
});

test("the trace shows status, code and request id only, bounded, never the body", () => {
  const out = capture("1", refusal({ "x-request-id": "req-1" }), {
    error: { code: `forbidden\u001b[31m${"z".repeat(200)}`, message: "RAW-BODY-SECRET" },
    review: "RAW-BODY-SECRET",
  });
  assert.match(out, / -> 403 code=forbidden\?\?31mz+ request_id=req-1\n$/);
  assert.ok(!out.includes("RAW-BODY-SECRET") && !out.includes("\u001b"));
  assert.ok(out.length < 220);
});

test("the trace cannot throw, whatever the response or payload", () => {
  const hostile = { headers: { get: () => { throw new Error("boom"); } }, ok: false, status: 500 } as unknown as Response;
  assert.equal(capture("1", hostile, null), "");
  assert.equal(capture("1", refusal(), undefined).includes("code=-"), true);
});
