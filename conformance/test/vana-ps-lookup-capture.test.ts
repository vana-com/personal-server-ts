// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { captureFieldLookupOrder, captureFirstLookupOrder, type LookupCaptureContext } from "../src/vana-ps-lookup-capture.ts";

type Trace = readonly Record<string, unknown>[];
const complete = (events: Trace): Trace => events.map((event, sequence) => ({ sequence, ...event }));

/** A fake server: refusals carry the given trace; a request without a refusing query parameter looks up first. */
function server(options: { lateLookupFor?: string; hideTraceFor?: string } = {}) {
  const traces = new Map<string, Trace>();
  let n = 0;
  const http: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    if (url.pathname.startsWith("/pdpp/operator/lookup-trace/")) {
      assert.equal(headers.get("authorization"), "Bearer operator");
      const id = decodeURIComponent(url.pathname.split("/").pop() ?? "");
      const events = traces.get(id);
      return events ? Response.json({ requestId: id, events, contractAttempts: null }) : Response.json({}, { status: 404 });
    }
    const id = `req-${++n}`;
    const refusing = [...url.searchParams.keys()].some((key) => /^(expand|expand_limit|filter)/u.test(key)) ||
      (!url.searchParams.has("instance_id") && url.pathname.endsWith("/records/shared"));
    const lateLookup = options.lateLookupFor !== undefined && url.search.includes(options.lateLookupFor);
    const trace = refusing
      ? complete(lateLookup
          ? [{ kind: "stream" }, { decided: "refused", status: 400 }, { complete: true }]
          : [{ kind: "grant" }, { decided: "refused", status: 400 }, { complete: true }])
      : complete([{ kind: "grant" }, { kind: "stream" }, { kind: "record" }, { decided: "proceeded", status: 200 }, { complete: true }]);
    if (!(options.hideTraceFor && url.search.includes(options.hideTraceFor))) traces.set(id, trace);
    return Response.json(refusing ? { error: { code: "invalid_request" } } : { data: [] }, {
      status: refusing ? 400 : 200,
      headers: { "x-pdpp-request-id": id },
    });
  };
  return http;
}

const context = (http: typeof fetch, extra: Partial<LookupCaptureContext> = {}): LookupCaptureContext => ({
  base: "http://ps.test",
  http,
  operatorToken: "operator",
  ownerToken: "owner",
  clientToken: "client",
  stream: "notes",
  recordId: "shared",
  sharedRecordId: "shared",
  clientInstance: "h1",
  ownerInstance: "i1",
  buildCommit: "a".repeat(40),
  fixtureAlias: "fixture:test",
  ...extra,
});

test("a refusal that decides before any storage lookup is a complete trace with no lookup, beside a control that looks up", async () => {
  const capture = await captureFirstLookupOrder(context(server()));
  assert.ok(capture);
  assert.equal(capture.legs.length, 8);
  for (const leg of capture.legs) {
    assert.equal(leg.refusal.status, 400);
    assert.equal(leg.refusal.code, "invalid_request");
    assert.equal(leg.trace.completeThroughDecision, true);
    assert.equal(leg.trace.firstLookupSequence, null);
    assert.equal(leg.trace.refusalSequence, 1);
    assert.equal(leg.control.status, 200);
    assert.equal(leg.control.observedLookup, true);
    assert.notEqual(leg.refusal.requestAlias, leg.control.requestAlias);
  }
});

test("a declaration read before the refusal is recorded as a lookup at or before the decision", async () => {
  const capture = await captureFirstLookupOrder(context(server({ lateLookupFor: "filter%5Btitle%5D=x" })));
  const leg = capture?.legs.find((candidate) => candidate.category === "list-filter");
  assert.equal(leg?.trace.firstLookupSequence, 0);
  assert.equal(leg?.trace.refusalSequence, 1);
});

test("a lookup by the token check alone does not count as a storage lookup", async () => {
  const capture = await captureFirstLookupOrder(context(server()));
  assert.equal(capture?.legs.every((leg) => leg.trace.firstLookupSequence === null), true);
});

test("a request whose trace cannot be read leaves its leg out, never a guessed one", async () => {
  const capture = await captureFirstLookupOrder(context(server({ hideTraceFor: "filter%5Btitle%5D=x" })));
  const categories = capture?.legs.map((leg) => leg.category) ?? [];
  assert.equal(categories.includes("list-filter"), false);
  assert.equal(categories.includes("list-expand"), true);
});

test("the client selector leg needs a grant that names two instances", async () => {
  const without = await captureFirstLookupOrder(context(server()));
  assert.equal(without?.legs.some((leg) => leg.category === "client-detail-missing-instance"), false);
  const withBoth = await captureFirstLookupOrder(context(server(), { twoInstanceClientToken: "client-two" }));
  assert.equal(withBoth?.legs.some((leg) => leg.category === "client-detail-missing-instance"), true);
});

test("no readable trace at all gives no capture", async () => {
  const none: typeof fetch = async () => Response.json({}, { status: 404 });
  assert.equal(await captureFirstLookupOrder(context(none)), undefined);
});

test("a field denial trace keeps the grant steps in order and no declaration or record read; the granted control has both", async () => {
  const traces = new Map<string, Trace>();
  let n = 0;
  const http: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname.startsWith("/pdpp/operator/lookup-trace/")) {
      const id = decodeURIComponent(url.pathname.split("/").pop() ?? "");
      return Response.json({ requestId: id, events: traces.get(id) });
    }
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer client");
    // The list route refuses any name outside its own set, instance_id included, with a 400 and no field steps.
    const listNames = new Set(["limit", "order", "cursor", "fields", "changes_since", "source"]);
    const stray = [...url.searchParams.keys()].find((key) => !listNames.has(key));
    if (stray) {
      const bad = `field-bad-${++n}`;
      traces.set(bad, complete([{ decided: "refused", status: 400 }, { complete: true }]));
      return Response.json({ error: { code: "invalid_request", message: `Unsupported query parameter '${stray}'` } }, { status: 400, headers: { "x-pdpp-request-id": bad } });
    }
    const id = `field-${++n}`;
    const denied = url.searchParams.get("fields") === "nope";
    traces.set(id, complete(denied
      ? [{ field: "syntax" }, { field: "active-grant" }, { field: "stream-authorized" }, { field: "field-comparison" }, { decided: "refused", status: 403 }, { complete: true }]
      : [{ field: "syntax" }, { field: "active-grant" }, { field: "stream-authorized" }, { field: "field-comparison" }, { field: "source-schema" }, { kind: "record" }, { decided: "proceeded", status: 200 }, { complete: true }]));
    return Response.json(denied ? { error: { code: "field_not_granted" } } : {}, { status: denied ? 403 : 200, headers: { "x-pdpp-request-id": id } });
  };
  const capture = await captureFieldLookupOrder({
    base: "http://ps.test", http, operatorToken: "operator", stream: "notes", clientToken: "client",
    buildCommit: "b".repeat(40), fixtureAlias: "fixture:test", deniedField: "nope", grantedField: "id",
  });
  assert.ok(capture);
  assert.equal(capture.refusal.status, 403);
  assert.equal(capture.refusal.code, "field_not_granted");
  assert.deepEqual(capture.trace.events, ["syntax", "active-grant", "stream-authorized", "field-comparison"]);
  assert.equal(capture.trace.completeThroughDecision, true);
  assert.deepEqual(capture.control?.events, ["syntax", "active-grant", "stream-authorized", "field-comparison", "source-schema", "record-data"]);
});
