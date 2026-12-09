// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The trace builder reads a recording; these tests feed it recordings written by hand and check the suite's own
// evaluator reads the result the way the recording says. They exercise the builder, not the product.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { evaluateWire } from "@pdpp/conformance-suite";
import type { RecordedExchange } from "../src/vana-ps-recording-proxy.ts";
import { type KnownCredential, traceFromRecording, wireTraceFor } from "../src/vana-ps-wire-trace.ts";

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
    forwardedAt: clock + 2,
    status,
    responseHeaders: {},
    responseBody: Buffer.from(JSON.stringify(answer)),
    respondedAt: clock + 3,
  };
}
const assessment = (grant: string) => ({ grants: [{ grant_id: grant, read_state: "active", held_data: "permitted" }] });
const refusal = (error: string) => ({ error, error_description: "x" });

const live: KnownCredential = { token: "tok-live", kind: "access", clientId: "c", clientType: "public", grantIds: ["g-live"], issuedAt: 1_000 };
const lost: KnownCredential = { token: "tok-lost", kind: "access", clientId: "c", clientType: "public", grantIds: ["g-lost"], issuedAt: 1_000, disabledAt: 1_055 };
const recovery: KnownCredential = { token: "tok-rec", kind: "recovery", clientId: "c", clientType: "public", grantIds: ["g-lost"], issuedAt: 1_600 };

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
  const trace = traceFromRecording({ exchanges: recorded(), origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(verdicts(trace, "invalid-request"), { problems: [], states: ["verified", "verified", "verified", "verified", "verified"] });
});

test("a malformed request the product answered with another status is reported as it was answered", () => {
  const exchanges = recorded();
  exchanges[2] = lifecycle([["token", "tok-live"]], 500, refusal("server_error"));
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.ok(verdicts(trace, "invalid-request").states.includes("unobserved"));
});

test("a disabled, never-presented token refused as invalid_token beside an accepted request verifies the disabled-token group", () => {
  const exchanges = recorded([lifecycle([["token", "tok-lost"], ["grant_id", "g-lost"]], 401, refusal("invalid_token"))]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live, lost], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(verdicts(trace, "disabled-token"), { problems: [], states: ["verified"] });
});

test("a disabled token the product still accepted is a violation", () => {
  const exchanges = recorded([lifecycle([["token", "tok-lost"], ["grant_id", "g-lost"]], 200, assessment("g-lost"))]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live, lost], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(verdicts(trace, "disabled-token").states, ["violated"]);
});

test("a per-grant invalid_grant answer is not an accepted request", () => {
  const exchanges = recorded([lifecycle([["token", "tok-live"], ["grant_id", "g-live"]], 200, { grants: [{ grant_id: "g-live", error: "invalid_grant" }] })]);
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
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
    proofWindowMs: 0,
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
  const trace = traceFromRecording({ exchanges: recorded(), origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.equal(JSON.stringify(trace).includes("tok-live"), false);
});

test("a 500 or an authentication refusal is not credited as the decoded answer the cases ask for", () => {
  const exchanges = recorded();
  exchanges[2] = lifecycle([["token", "tok-live"]], 500, refusal("server_error"));
  exchanges[3] = lifecycle([["token", "tok-live"], ["grant_id", "g-live"], ["token_type_hint", "x"]], 401, refusal("invalid_client"));
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(trace.decisions.slice(2, 4).map((decision) => decision.decoded), [undefined, undefined]);
  assert.equal(trace.decisions[1]?.decoded, true);
});

// The driver is exercised against a stand-in server that records what it receives, as the proxy does, and answers each
// route as the scenario says. These tests check what the kit does with a route that fails, not what any product does.
type Route = (fields: URLSearchParams) => { status: number; body: unknown };
async function scenario(options: { disable?: Route; token?: (token: string) => boolean; recover?: { status: number; body: unknown }; transportFailure?: boolean; disabledGrant?: string; disableTwice?: boolean }) {
  const exchanges: RecordedExchange[] = [];
  let id = 0;
  let now = 5_000;
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      const path = request.url ?? "/";
      const fields = new URLSearchParams(body.toString());
      const known = new Set(["tok-live", "tok-lost", "tok-rec"]);
      const reply =
        path === "/pdpp/v1/grant-lifecycle"
          ? known.has(fields.get("token") ?? "") && fields.has("grant_id")
            ? { status: 200, body: assessment(fields.get("grant_id") ?? "") }
            : { status: 400, body: refusal("invalid_request") }
          : path === "/pdpp/v1/owner/lifecycle/disable-tokens"
            ? { status: 200, body: {} }
            : { status: 200, body: { access_token: "tok-rec" } };
      const received = (now += 10);
      exchanges.push({
        id: id++,
        method: request.method ?? "GET",
        path,
        requestHeaders: request.headers,
        requestBody: body,
        receivedAt: received,
        forwardedAt: received,
        status: reply.status,
        responseHeaders: {},
        responseBody: Buffer.from(JSON.stringify(reply.body)),
        respondedAt: received + 1,
      });
      response.statusCode = reply.status;
      response.end(JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const issued = (token: string, grantId: string) => {
    now += 10;
    exchanges.push({
      id: id++,
      method: "POST",
      path: "/pdpp/v1/token",
      requestHeaders: {},
      requestBody: Buffer.from("grant_type=authorization_code"),
      receivedAt: now,
      forwardedAt: now,
      status: 200,
      responseHeaders: {},
      responseBody: Buffer.from(JSON.stringify({ access_token: token, grant_id: grantId })),
      respondedAt: now + 1,
    });
  };
  issued("tok-live", "g-live");
  issued("tok-lost", "g-lost");
  const grants: Record<string, string> = { "tok-live": "g-live", "tok-lost": "g-lost", "tok-rec": "g-lost" };
  let issuedCount = 0;
  const fixture = {
    issue: async () => {
      const [token, grantId] = issuedCount++ === 0 ? ["tok-lost", "g-lost"] : ["tok-live", "g-live"];
      return { accessToken: token, clientId: "c", grantId };
    },
    introspect: async (token: string) => ({ active: true, grant_id: grants[token], client_id: "c" }),
    disableToken: async () => {
      if (options.transportFailure) throw new Error("not used");
      // The disable request reaches the server (and the recording) unless the scenario says it did not.
      const sendDisable = () => fetch(new URL("/pdpp/v1/owner/lifecycle/disable-tokens", origin), { method: "POST", body: JSON.stringify({ client_id: "c", grant_ids: [options.disabledGrant ?? "g-lost"] }) });
      if (options.disable) await sendDisable();
      if (options.disable && options.disableTwice) await sendDisable();
    },
    recoveryProbe: { inventory: async () => ["g-lost"] },
    recover: async () => {
      const answer = options.recover ?? { status: 200, body: { access_token: "tok-rec" } };
      if (answer.status === 200) issued("tok-rec", "g-lost");
      return answer;
    },
    read: async () => 403,
  };
  const trace = wireTraceFor({ baseUrl: options.transportFailure ? "http://127.0.0.1:1" : origin, proxy: { exchanges: () => exchanges } as never }, fixture as never);
  return { trace, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

test("a disable route the recording never saw answer 200 leaves the trace unusable, not empty", async () => {
  const run = await scenario({});
  try {
    await assert.rejects(run.trace(), /disable route/);
  } finally {
    await run.close();
  }
});

test("a recovery that returns no credential leaves the trace unusable instead of dropping the approval", async () => {
  const run = await scenario({ disable: () => ({ status: 200, body: {} }), recover: { status: 500, body: { error: "server_error" } } });
  try {
    await assert.rejects(run.trace(), /recovery did not return a credential \(status 500\)/);
  } finally {
    await run.close();
  }
});

test("a lifecycle request that cannot reach the server leaves the trace unusable", async () => {
  const run = await scenario({ transportFailure: true });
  try {
    await assert.rejects(run.trace(), /did not reach the server/);
  } finally {
    await run.close();
  }
});

test("a complete scenario yields a usable trace whose binding and client type come from the recording and the server's answers", async () => {
  const run = await scenario({ disable: () => ({ status: 200, body: {} }) });
  try {
    const trace = await run.trace();
    assert.ok(trace);
    assert.equal(trace.controls.every((control) => control.clientType === "public"), true);
    const liveControl = trace.controls.find((control) => control.grantIds.includes("g-live"));
    assert.equal(liveControl?.issuedAt, 5_011);
    assert.equal(JSON.stringify(trace.controls).includes("exchange-"), false);
    assert.deepEqual(trace.controls.find((control) => control.kind === "recovery")?.grantIds, ["g-lost"]);
    assert.equal(trace.approvals.length, 1);
  } finally {
    await run.close();
  }
});

// Round 2 review findings.
const ownLeg = (trace: ReturnType<typeof traceFromRecording>) => ({ sent: trace.egress[0]?.sentAt, received: trace.decisions[0]?.receivedAt });

test("the client's send time and the product's receipt time come from different recorded legs", () => {
  const [first] = recorded();
  assert.ok(first);
  const held = { ...first, receivedAt: 2_000, forwardedAt: 2_500, respondedAt: 2_600 };
  const trace = traceFromRecording({ exchanges: [held], origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(ownLeg(trace), { sent: 2_000, received: 2_500 });
});

test("a request with no recorded forward time is left out, never given the ingress time", () => {
  const [first] = recorded();
  assert.ok(first);
  const { forwardedAt: _omitted, ...unforwarded } = first;
  const trace = traceFromRecording({ exchanges: [unforwarded], origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.deepEqual([trace.decisions.length, trace.egress.length], [0, 0]);
});

test("the trace keeps the raw spelling of known query names but no arbitrary names or values", () => {
  const [first] = recorded();
  assert.ok(first);
  const withQuery = {
    ...first,
    path: "/pdpp/v1/grant-lifecycle?access%5ftoken=fixture-value&%67rant_id=fixture-grant&fixture-unknown-name&%zz=test",
  };
  const trace = traceFromRecording({ exchanges: [withQuery], origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  const url = trace.decisions[0]?.claims.url;
  assert.equal(url, `${ORIGIN}/pdpp/v1/grant-lifecycle?access%5ftoken=&%67rant_id=&__redacted__=&__redacted__=`);
  for (const input of ["fixture-value", "fixture-grant", "fixture-unknown-name", "%zz"]) {
    assert.equal(JSON.stringify(trace).includes(input), false);
  }
  assert.ok(evaluateWire(trace, EXPECTED, "invalid-request").problems.length > 0);
});

test("a path that only normalizes to the lifecycle route is not treated as that route", () => {
  const [first] = recorded();
  assert.ok(first);
  const odd = { ...first, path: "/pdpp/v1/x/../grant-lifecycle" };
  const trace = traceFromRecording({ exchanges: [odd], origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.equal(trace.decisions.length, 0);
});

test("the trace distinguishes absent, unrecognized and allow-listed product errors without retaining raw text", () => {
  const token = [["token", "tok-live"]] as const;
  const exchanges = [
    lifecycle(token, 400, {}),
    lifecycle(token, 400, { error: "fixture-private-text", error_description: "fixture-private-detail" }),
    lifecycle(token, 400, { error: null }),
    lifecycle(token, 400, { error: "invalid_request" }),
    lifecycle(token, 403, { error: "insufficient_scope" }),
  ];
  const trace = traceFromRecording({ exchanges, origin: ORIGIN, credentials: [live], approvals: [], proofWindowMs: 0 });
  assert.deepEqual(trace.decisions.map(({ error }) => error), [
    undefined,
    "unrecognized_error",
    "unrecognized_error",
    "invalid_request",
    "insufficient_scope",
  ]);
  assert.equal(JSON.stringify(trace).includes("fixture-private"), false);
});

// Issuance and the owner's action are read from single recorded transactions.
test("text that merely contains a token in a token answer does not issue that credential", async () => {
  const exchanges: RecordedExchange[] = [];
  const proxy = { exchanges: () => exchanges } as never;
  const answer = (body: string): RecordedExchange => ({
    id: exchanges.length, method: "POST", path: "/pdpp/v1/token", requestHeaders: {}, requestBody: Buffer.from(""),
    receivedAt: 1, forwardedAt: 1, status: 200, responseBody: Buffer.from(body), respondedAt: 2,
  });
  exchanges.push(answer(JSON.stringify({ access_token: "other", note: "tok-live" })), answer("tok-live as plain text"));
  const run = wireTraceFor({ baseUrl: "http://127.0.0.1:1", proxy }, { issue: async () => ({ accessToken: "tok-live", clientId: "c", grantId: "g" }), introspect: async () => ({ active: true, grant_id: "g", client_id: "c" }), disableToken: async () => undefined, recoveryProbe: { inventory: async () => [] }, recover: async () => ({ status: 200, body: {} }), read: async () => 403 } as never);
  await assert.rejects(run(), /no token answer that issued a credential/);
});

test("an owner disable answered for a different grant is not the action being judged", async () => {
  const run = await scenario({ disable: () => ({ status: 200, body: {} }), disabledGrant: "g-other" });
  try {
    await assert.rejects(run.trace(), /no single 200 answer from the owner's disable route for this client and grant/);
  } finally {
    await run.close();
  }
});

test("two recorded disable answers for the grant leave the action unproven", async () => {
  const run = await scenario({ disable: () => ({ status: 200, body: {} }), disableTwice: true });
  try {
    await assert.rejects(run.trace(), /no single 200 answer from the owner's disable route/);
  } finally {
    await run.close();
  }
});
