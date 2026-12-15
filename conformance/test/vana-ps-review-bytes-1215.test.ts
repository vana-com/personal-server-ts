// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk (record 7.3-4, "the issued result carries every listed term"): the review the owner page showed was used by
// the model, but the exchange log held no usable review body (the recorder's own copy of the response was lost, and the model's
// second fetch was not recorded), so the suite found no single source declaration revision and the record came out not run.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { followReview, handleReviewRoute, keepProductExchange, type CapturedBodies, type PageRequest, type PageResponse } from "../src/vana-ps-review-bytes.ts";
import { KeptByRequest } from "../src/vana-ps-page-exchanges.ts";

const URL_OF = "http://account.test/api/pdpp-consent/as_1/review";
const reviewWith = (revision: string) => JSON.stringify({ data: { source_declaration_version: revision, streams: [] }, review_digest: `d-${revision}` });

const request = (): PageRequest => ({ method: () => "GET", headers: () => ({ cookie: "x" }), postData: () => null });

/** A response whose own body read fails, as when the browser dropped it or the recorder's copy was lost. */
const lostBody = (sent: PageRequest): PageResponse => ({
  url: () => URL_OF,
  status: () => 200,
  headers: () => ({ "content-type": "application/json" }),
  request: () => sent,
  text: () => Promise.reject(new Error("No data found for resource")),
  json: () => Promise.reject(new Error("No data found for resource")),
});

const recorder = () => {
  const log: Record<string, unknown>[] = [];
  const keepExchange = ((exchange: Record<string, unknown>) => {
    log.push(exchange);
    return { decides() {} };
  }) as never;
  return { log, keepExchange };
};

/**
 * The browser for one review request: the route handler sees it first; what the page then holds depends on whether the handler
 * fetched and fulfilled it. The recorder's own copy of the response (`text`) is lost, as under load; the page's `json` works only
 * when the handler fulfilled the response.
 */
async function browserLoads(wire: string, bodies: CapturedBodies, keepExchange: never, read: unknown[], fetched: { again: number }) {
  const sent = request();
  let fulfilled: string | undefined;
  const route = {
    request: () => ({ ...sent, url: () => URL_OF }),
    continue: async () => undefined,
    fetch: async () => ({ text: async () => wire, status: () => 200, headers: () => ({ "content-type": "application/json" }) }),
    fulfill: async (options: { body: string }) => void (fulfilled = options.body),
  };
  // The handler is given the request the response will carry.
  route.request = () => Object.assign(sent, { url: () => URL_OF });
  await handleReviewRoute(route as never, bodies);
  const response: PageResponse = {
    ...lostBody(sent),
    json: () => (fulfilled === undefined ? Promise.reject(new Error("No data found for resource")) : Promise.resolve(JSON.parse(fulfilled))),
  };
  const context = { request: { get: async () => ((fetched.again += 1), { json: async () => JSON.parse(wire) }) } };
  await keepProductExchange(response, bodies, keepExchange, new KeptByRequest());
  await followReview(response, context, bodies, (body) => read.push(body));
}

describe("the review the model used is in the exchange log", () => {
  it("a response whose recorder copy is lost still leaves the review body in the log, and the model reads the same one", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { log, keepExchange } = recorder();
    const read: unknown[] = [];
    const fetched = { again: 0 };
    const wire = reviewWith("rev-1");
    await browserLoads(wire, bodies, keepExchange, read, fetched);
    assert.deepEqual(read, [JSON.parse(wire)], "the model gets the review");
    assert.equal(log.length, 1);
    assert.equal(log[0]?.body, wire, "the log holds the bytes the browser received");
    assert.equal(fetched.again, 0, "no second fetch the log does not hold");
  });

  it("two reviews with two declaration revisions stay two exchanges, in order", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { log, keepExchange } = recorder();
    const read: unknown[] = [];
    for (const revision of ["rev-1", "rev-2"]) await browserLoads(reviewWith(revision), bodies, keepExchange, read, { again: 0 });
    assert.deepEqual(log.map((exchange) => JSON.parse(String(exchange.body)).data.source_declaration_version), ["rev-1", "rev-2"]);
    assert.equal(read.length, 2);
  });
});
