// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: the owner page's requests never reached a case's evidence, because Account's pages are opened by
// `localhost` while the config names `127.0.0.1`, so the page's own routes were filtered out; and a verdict resting on
// the review the page showed had no request/response row to rest on.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isProductRoute, KeptByRequest, observedApprovalOrNotRun } from "../src/vana-ps-page-exchanges.ts";

const origins = ["http://127.0.0.1:3000", "http://localhost:3000", "http://127.0.0.1:7662"];

describe("owner-page product routes", () => {
  it("includes the name the page is opened by", () => {
    assert.ok(isProductRoute("http://localhost:3000/api/pdpp-consent/as_1/review?x=1", origins));
    assert.ok(isProductRoute("http://127.0.0.1:7662/pdpp/v1/authorize/as_1/approve", origins));
  });
  it("leaves out scripts, styles and other origins", () => {
    assert.ok(!isProductRoute("http://localhost:3000/_next/static/app.js", origins));
    assert.ok(!isProductRoute("https://example.com/api/x", origins));
    assert.ok(!isProductRoute("not a url", origins));
  });
});

describe("page exchanges named for the verdict", () => {
  it("names only the exchange kept for the request it is told of", () => {
    const decided: string[] = [];
    const spy = (name: string) => ({ decides: () => void decided.push(name) });
    const review = {};
    const other = {};
    const kept = new KeptByRequest();
    kept.keep(review, spy("review"));
    kept.keep(other, spy("other"));
    kept.keep({}, undefined); // an exchange the case did not keep (no case running)
    kept.decides(review);
    kept.decides({}); // a request that was not kept
    assert.deepEqual(decided, ["review"]);
  });
});

describe("owner approval evidence", () => {
  it("uses the exact recorded status, body and request", () => {
    const request = { method: "POST" };
    const body = JSON.stringify({ error: "stale_review" });
    assert.deepEqual(observedApprovalOrNotRun({ body, request, status: 409 }, undefined), { kind: "answered", body, request, status: 409 });
  });
  it("keeps an observed page without an approval response as not run", () => {
    assert.deepEqual(observedApprovalOrNotRun(undefined, "0001.decision-approve.txt"), {
      kind: "blocked",
      reason: "not measurable as shipped: no recorded approval response (page: 0001.decision-approve.txt)",
    });
  });
});
