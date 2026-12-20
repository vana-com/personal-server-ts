// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-52 recorded-client-answers gate: a paired flow whose callback arrived with no recorded deny answer
// sending the client there is Not run; the same flow with the recorded deny (its body naming the callback)
// passes. Also pins the privacy fixture's source-scoped owner token: review/decision routes are sent with
// the selection source's alias, as the signed adapter minted its owner token for that source.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { capturedExchangeEvidence, keepingRequestUrl } from "../_suite/src/harness/http.ts";
import { wireTarget } from "../_suite/src/harness/wire-redaction.ts";
import type { Evidence } from "../_suite/src/report/result.ts";
import { explanationWithheld } from "../_suite/src/tests/authorization-review-privacy.ts";

const AS = "https://as.example";
const CALLBACK = "http://127.0.0.1:43123/callback?error=access_denied&state=state-1";
const row = (method: string, url: string, status: number, body: string): Evidence => ({
  request: { method, url, headers: {} },
  response: { status, headers: {}, body },
  wire: { request: { target: wireTarget(url), headers: {} }, response: { body, headers: {} } },
});
const transcript = (recorded: { method: string; url: string }, callback = false) => ({
  status: callback ? 200 : 201,
  body: callback ? null : { request_uri: "urn:example:1" },
  headers: {},
  ...(callback && { callback: { error: "access_denied", state: "state-1" } }),
  requestState: "state-1",
  transactionStates: [],
  recorded,
});
const flow = (explained: boolean) => [
  { kind: "client" as const, transcript: transcript({ method: "POST", url: `${AS}/api/pdpp/par` }) },
  { kind: "owner-authenticated" as const },
  ...(explained ? [{ kind: "owner-eligibility-explained" as const, text: "no eligible instance is connected" }] : []),
  { kind: "owner-interaction-completed" as const },
  { kind: "client" as const, transcript: transcript({ method: "GET", url: CALLBACK }, true) },
];
const fixture = { reviewBoundary: { declined: flow(false), ineligible: flow(true) } };
const receipt = () => row("POST", `${AS}/api/pdpp/par`, 201, "{}");
const delivered = () => row("GET", CALLBACK, 204, "");
const deny = (): Evidence => {
  const url = `${AS}/api/pdpp-consent/as_1/deny`;
  const body = JSON.stringify({ redirect_uri: `https://client.example/callback?error=access_denied&state=state-1` });
  const captured = capturedExchangeEvidence({ request: { method: "POST", url }, status: 200, headers: [], body });
  assert.ok(captured);
  return keepingRequestUrl(captured, { ...captured, wire: { request: { target: wireTarget(url), headers: {} }, response: { body, headers: {} } } });
};

test("AS-52 without a recorded deny exchange is not run (fixture:recorded-client-answers)", () => {
  const verdict = explanationWithheld(fixture as never, [receipt(), delivered(), receipt(), delivered()], new Set([AS]));
  assert.equal(verdict.outcome, "not-run");
  assert.match(JSON.stringify(verdict), /recorded-client-answers/u);
});

test("AS-52 with the recorded deny naming the callback passes the gate", () => {
  const verdict = explanationWithheld(fixture as never, [receipt(), delivered(), receipt(), deny(), delivered()], new Set([AS]));
  assert.equal(verdict.outcome, "pass");
});

test("AS-52 privacy flow mints the owner token for the selection source and denies on the recorded route", () => {
  const privacy = readFileSync(new URL("../_suite/src/harness/families/flip-auth-privacy.ts", import.meta.url), "utf8");
  assert.match(privacy, /selectionSourceAlias\(run\)/u);
  assert.match(privacy, /sourceAlias: selectionSourceAlias\(run\)/gu);
  assert.ok((privacy.match(/sourceAlias: selectionSourceAlias\(run\)/gu) ?? []).length >= 4);
});
