// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { captureSessionComparison, type SessionComparisonContext } from "../src/vana-ps-session-comparison.ts";

type Receipt = NonNullable<NonNullable<Awaited<ReturnType<typeof captureSessionComparison>>>["client-grant"]>;
const BASE = "http://127.0.0.1:1";
const STREAM = "notes";
const FIRST = "instance-one";
const SECOND = "instance-two";
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

interface Variant {
  /** How a continuation token is made from the hidden body and a per-call counter. */
  readonly token: (hiddenBody: string, call: number) => string;
  readonly dropSecondWrite?: boolean;
  readonly resumeReturnsRows?: boolean;
  readonly noToken?: boolean;
}

function fixture(variant: Variant) {
  let hiddenBody = "original";
  let secondBody = "original";
  let call = 0;
  const http = (async (input: string | URL) => {
    const url = new URL(String(input));
    const detail = /\/records\/([^/]+)$/u.exec(url.pathname);
    if (detail) {
      const second = url.searchParams.get("instance_id") === SECOND;
      return json(200, { data: { id: detail[1], body: second ? secondBody : hiddenBody } });
    }
    call += 1;
    const resume = url.searchParams.get("changes_since") !== null && url.searchParams.get("changes_since") !== "beginning";
    const rows = resume && !variant.resumeReturnsRows ? [] : [{ instance_id: FIRST, id: "shared", data: { id: "shared", title: "T" } }];
    // A page of one carries a page cursor; the full sync read carries the sync checkpoint.
    const key = url.searchParams.has("changes_since") && url.searchParams.get("limit") !== "1" ? "next_changes_since" : "next_cursor";
    return json(200, variant.noToken ? { data: rows } : { data: rows, [key]: variant.token(hiddenBody, call) });
  }) as typeof fetch;
  const context: SessionComparisonContext = {
    base: BASE, http, stream: STREAM, fullOwnerToken: "full",
    actors: { "client-grant": { token: "client" }, "owner-session": { token: "owner", fields: "id,title" } },
    firstInstance: FIRST, secondInstance: SECOND, sharedId: "shared", secondOnlyId: "second-only",
    write: async (change) => {
      if (change.instanceId === FIRST) hiddenBody = String(change.data.body);
      else if (!variant.dropSecondWrite) secondBody = String(change.data.body);
    },
  };
  return context;
}

const sealed = () => randomBytes(24).toString("base64url");

test("sealed random tokens give quiet legs, a verified hidden change and the same visible rows", async () => {
  const receipts = await captureSessionComparison(fixture({ token: sealed }));
  assert.ok(receipts);
  for (const actor of ["client-grant", "owner-session"] as const) {
    const receipt: Receipt | undefined = receipts[actor];
    assert.ok(receipt, actor);
    for (const pair of [receipt.populated, receipt.empty]) {
      assert.equal(pair.hiddenChangeOutsideScope, true);
      assert.equal(pair.sameVisibleProjection, true);
      assert.equal(pair.unchanged.equalitySignalled, false);
      assert.equal(pair.hiddenChange.equalitySignalled, false);
      assert.equal(pair.hiddenChange.orderingSignalled, pair.unchanged.orderingSignalled);
    }
    assert.ok(receipt.populated.unchanged.visibleRows > 0);
    assert.equal(receipt.empty.unchanged.visibleRows, 0);
    assert.match(receipt.effectiveScopeFingerprint, /^[a-f0-9]{64}$/u);
    assert.ok(!JSON.stringify(receipt).includes("hidden-"));
  }
});

test("a token that follows a hidden change shows up as a signal only after the change", async () => {
  const receipts = await captureSessionComparison(fixture({ token: (body) => `position-${body}` }));
  assert.ok(receipts);
  const pair = receipts["client-grant"]?.populated;
  assert.ok(pair);
  assert.equal(pair.unchanged.equalitySignalled, false);
  assert.equal(pair.hiddenChange.equalitySignalled, true);
});

test("no receipt when a write to the other instance did not happen", async () => {
  assert.equal(await captureSessionComparison(fixture({ token: sealed, dropSecondWrite: true })).then((r) => r?.["client-grant"]?.populated.hiddenChangeOutsideScope), false);
});

test("no receipt when a resumed session returns rows, or when no token is issued", async () => {
  assert.equal(await captureSessionComparison(fixture({ token: sealed, resumeReturnsRows: true })), undefined);
  assert.equal(await captureSessionComparison(fixture({ token: sealed, noToken: true })), undefined);
});
