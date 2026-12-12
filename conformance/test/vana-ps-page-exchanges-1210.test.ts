// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: the owner page's requests never reached a case's evidence, because Account's pages are opened by
// `localhost` while the config names `127.0.0.1`, so the page's own routes were filtered out; and a verdict resting on
// the review the page showed had no request/response row to rest on.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isProductRoute, KeptByRequest, recordedOwnerDecision, renderedGrant } from "../src/vana-ps-page-exchanges.ts";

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

describe("owner page decisions", () => {
  it("keeps the actual recorded decision result, including its response and request", () => {
    const answer = { body: JSON.stringify({ error: "stale_review" }), request: { method: "POST" }, status: 409 };
    assert.deepEqual(recordedOwnerDecision(answer), { kind: "answered", ...answer });
  });

  it("does not infer any status when no reply or redirect was captured", () => {
    assert.deepEqual(recordedOwnerDecision(undefined), {
      kind: "blocked",
      reason: "No decision reply or return to the app was observed.",
    });
  });
});

// Protected risk: the date and entry the owner's /apps page shows were paired with a grants answer the entry was not
// rendered from (a failed or malformed answer, or one of two that disagree), and every answer was cited as deciding.
describe("the grants answer the /apps entry was rendered from", () => {
  const spy = (name: string, decided: string[]) => ({ decides: () => void decided.push(name) });
  const body = (grants: unknown) => JSON.stringify({ grants });
  const grant = (due: string) => ({ grant_id: "grt_1", lifecycle: { erasure: { deletion_due_by: due } } });

  it("takes the one 200 answer that lists the grant and names only it", () => {
    const decided: string[] = [];
    const listed = renderedGrant(
      [
        { status: 500, body: body([grant("2027-01-01T00:00:00Z")]), kept: spy("failed", decided) },
        { status: 200, body: "not json", kept: spy("malformed", decided) },
        { status: 200, body: JSON.stringify({ error: "x" }), kept: spy("no-array", decided) },
        { status: 200, body: body([{ grant_id: "grt_2" }]), kept: spy("other-grant", decided) },
        { status: 200, body: body([grant("2027-01-11T07:37:59.346Z")]), kept: spy("rendered", decided) },
      ],
      "grt_1",
    );
    assert.deepEqual(listed, grant("2027-01-11T07:37:59.346Z"));
    assert.deepEqual(decided, ["rendered"]);
  });

  it("is unobserved when two answers disagree about the grant", () => {
    const decided: string[] = [];
    const listed = renderedGrant(
      [
        { status: 200, body: body([grant("2027-01-11T00:00:00Z")]), kept: spy("a", decided) },
        { status: 200, body: body([grant("2027-01-12T00:00:00Z")]), kept: spy("b", decided) },
      ],
      "grt_1",
    );
    assert.equal(listed, undefined);
    assert.deepEqual(decided, []);
  });

  it("accepts repeated answers that agree, naming one", () => {
    const decided: string[] = [];
    const same = body([grant("2027-01-11T00:00:00Z")]);
    const listed = renderedGrant(
      [
        { status: 200, body: same, kept: spy("a", decided) },
        { status: 200, body: same, kept: spy("b", decided) },
      ],
      "grt_1",
    );
    assert.deepEqual(listed, grant("2027-01-11T00:00:00Z"));
    assert.deepEqual(decided, ["b"]);
  });

  it("is unobserved when no answer lists the grant", () => {
    assert.equal(renderedGrant([], "grt_1"), undefined);
    assert.equal(renderedGrant([{ status: 200, body: body([]), kept: undefined }], "grt_1"), undefined);
  });
});

// Protected risk (Muse read conf-c4date3-kit-read-1212): an answer whose body was never read could have disagreed, so
// accepting the one that was read paired the entry with an answer it may not have been rendered from.
describe("the grants answer set must be complete and citable", () => {
  const spy = (name: string, decided: string[]) => ({ decides: () => void decided.push(name) });
  const body = (grants: unknown) => JSON.stringify({ grants });
  const grant = { grant_id: "grt_1", lifecycle: { erasure: { deletion_due_by: "2027-01-11T00:00:00Z" } } };

  it("is unobserved when any answer's body was not read", () => {
    const decided: string[] = [];
    const listed = renderedGrant(
      [{ status: 200 }, { status: 200, body: body([grant]), kept: spy("read", decided) }],
      "grt_1",
    );
    assert.equal(listed, undefined);
    assert.deepEqual(decided, []);
  });

  it("is unobserved when the chosen answer was not kept for the verdict", () => {
    assert.equal(renderedGrant([{ status: 200, body: body([grant]) }], "grt_1"), undefined);
  });

  it("is unobserved when one answer lists the grant twice", () => {
    const decided: string[] = [];
    assert.equal(renderedGrant([{ status: 200, body: body([grant, grant]), kept: spy("twice", decided) }], "grt_1"), undefined);
    assert.deepEqual(decided, []);
  });
});
