// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The trace builder reads a recording; these tests feed it recordings written by hand and check the suite's own
// evaluator reads the result the way the recording says. They exercise the builder, not the product.

import assert from "node:assert/strict";
import { test } from "node:test";
import { evaluateWire } from "@pdpp/conformance-suite";
import type { RecordedExchange } from "../src/vana-ps-recording-proxy.ts";
import { type KnownCredential, traceFromRecording } from "../src/vana-ps-wire-trace.ts";

const ORIGIN = "http://127.0.0.1:4000";
const EXPECTED = { endpoint: `${ORIGIN}/pdpp/v1/grant-lifecycle`, issuer: ORIGIN, proofWindowMs: 0 };

let clock = 1_000;
let counter = 0;
function lifecycle(fields: readonly (readonly [string, string])[], status: number, answer: unknown): RecordedExchange {
  clock += 10;
  return {
    id: counter++,
    method: "POST",
    path: "/pdpp/v1/grant-lifecycle",
    requestHeaders: { "content-type": "application/x-www-form-urlencoded" },
    requestBody: Buffer.from(new URLSearchParams(fields.map(([k, v]) => [k, v])).toString()),
    receivedAt: clock,
    status,
    responseHeaders: {},
    responseBody: Buffer.from(JSON.stringify(answer)),
    respondedAt: clock + 1,
  };
}
const assessment = (grant: string) => ({ grants: [{ grant_id: grant, read_state: "active", held_data: "permitted" }] });
const refusal = (error: string) => ({ error, error_description: "x" });

const live: KnownCredential = { token: "tok-live", kind: "access", clientId: "c", grantIds: ["g-live"], issuedAt: 1_000 };
const lost: KnownCredential = { token: "tok-lost", kind: "access", clientId: "c", grantIds: ["g-lost"], issuedAt: 1_000, disabledAt: 1_055 };
const recovery: KnownCredential = { token: "tok-rec", kind: "recovery", clientId: "c", grantIds: ["g-lost"], issuedAt: 1_600 };

function recorded(extra: readonly RecordedExchange[] = []) {
  clock = 1_000;
  const exchanges = [
    lifecycle([["token", "tok-live"], ["grant_id", "g-live"]], 200, assessment("g-live")),
    lifecycle([["token", "tok-live"], ["grant_id", "g-live"], ["grant_id", "g-live"]], 400, refusal("invalid_request")),
    lifecycle([["token", "tok-live"]], 400, refusal("invalid_request")),
    lifecycle([["token", "tok-live"], ["grant_id", "g-live"], ["token_type_hint", "x"]], 400, refusal("invalid_request")),
    lifecycle(
      [["token", "tok-live"], ["grant_id", "g-live"], ["report", "received"], ["pdpp_disposition", "delete"], ["instruction_id", "i"], ["reported_at", "1970-01-01T00:00:00.000Z"]],
      400,
      refusal("invalid_request")
    ),
    ...extra,
  ];
  return exchanges;
}

const verdicts = (trace: ReturnType<typeof traceFromRecording>, group: Parameters<typeof evaluateWire>[2]) => {
  const { problems, findings } = evaluateWire(trace, EXPECTED, group);
  return { problems, states: findings.map(({ state }) => state) };
};

test("four isolated malformed requests beside an accepted one verify the invalid_request group", () => {
  const trace = traceFromRecording({ exchanges: recorded(), origin: ORIGIN, credentials: [live], approvals: [] });
  assert.deepEqual(verdicts(trace, "invalid-request"), { problems: [], states: ["verified", "verified", "verified", "verified", "verified"] });
});

test("a malformed request the product answered with another status is reported as it was answered", () => {
  const exchanges = recorded();
  exchanges[2] = lifecycle([["token", "tok-live"]], 500, refusal("server_error"));
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [] });
  assert.ok(verdicts(trace, "invalid-request").states.includes("unobserved"));
});

test("a disabled, never-presented token refused as invalid_token beside an accepted request verifies the disabled-token group", () => {
  const exchanges = recorded([lifecycle([["token", "tok-lost"], ["grant_id", "g-lost"]], 401, refusal("invalid_token"))]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live, lost], approvals: [] });
  assert.deepEqual(verdicts(trace, "disabled-token"), { problems: [], states: ["verified"] });
});

test("a disabled token the product still accepted is a violation", () => {
  const exchanges = recorded([lifecycle([["token", "tok-lost"], ["grant_id", "g-lost"]], 200, assessment("g-lost"))]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live, lost], approvals: [] });
  assert.deepEqual(verdicts(trace, "disabled-token").states, ["violated"]);
});

test("a per-grant invalid_grant answer is not an accepted request", () => {
  const exchanges = recorded([lifecycle([["token", "tok-live"], ["grant_id", "g-live"]], 200, { grants: [{ grant_id: "g-live", error: "invalid_grant" }] })]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [] });
  assert.equal(trace.decisions.at(-1)?.decoded, undefined);
});

function recoveryRecording(approval: { readAuthority: boolean }) {
  const exchanges = recorded([
    lifecycle([["token", "tok-lost"], ["grant_id", "g-lost"]], 401, refusal("invalid_token")),
    lifecycle([["token", "tok-rec"], ["grant_id", "g-lost"]], 200, assessment("g-lost")),
  ]);
  // Times of the hand-written requests run ahead of the control times above; place the approval between them.
  const refusedAt = exchanges.at(-2)?.receivedAt ?? 0;
  const lostAt = { ...lost, disabledAt: refusedAt - 1 };
  const recovered = { ...recovery, issuedAt: refusedAt + 2 };
  return traceFromRecording({
    exchanges,
    origin: ORIGIN,
    credentials: [live, lostAt, recovered],
    approvals: [
      {
        approvalId: "a",
        approvedGrantIds: ["g-lost"],
        clientId: "c",
        dataGrantIdsCreated: [],
        issuedAt: recovered.issuedAt,
        readAuthority: approval.readAuthority,
        recoveryToken: "tok-rec",
        refreshTokenIssued: false,
      },
    ],
  });
}

test("a recovered credential that answered a lifecycle query for the lost grant verifies the recovery group", () => {
  assert.deepEqual(verdicts(recoveryRecording({ readAuthority: false }), "recovery"), { problems: [], states: ["verified"] });
});

test("a recovery credential that could read data is a violation", () => {
  assert.deepEqual(verdicts(recoveryRecording({ readAuthority: true }), "recovery").states, ["violated"]);
});

test("the trace holds digests and identifiers only, never a token", () => {
  const trace = traceFromRecording({ exchanges: recorded(), origin: ORIGIN, credentials: [live], approvals: [] });
  assert.equal(JSON.stringify(trace).includes("tok-live"), false);
});
